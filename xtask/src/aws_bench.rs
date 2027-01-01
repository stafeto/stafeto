// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask aws bench`: the measurement of HTTP on the stafeto image against Linux on AWS.
//!
//! Three machines of one type in one subnet and one cluster placement group: the stafeto server
//! (the image under test, with its own nginx), a Linux server (Amazon Linux 2023 with nginx that
//! serves the very bytes the stafeto server serves) and the client, a Linux machine whose user
//! data runs the load. The load generator is `h2load` of nghttp2 from the distribution of the
//! client, in HTTP/1.1 and over 64 connections, the tool of the loads W4 and W5 of
//! `docs/net-bench.md`: closed loop for the ceiling, and open loop (`--rps` for each connection,
//! a fixed schedule) for the latencies, which `h2load` writes request by request to a log that a
//! few lines of Python put into an HdrHistogram. The client reads the CPU of each server over SSH
//! (`/proc/stat` before and after a run) and the ENA counters of both sides where the system has
//! `ethtool`. The rounds alternate the two systems, the open-loop rate is half the lower of the
//! two ceilings, and every run comes back on the console of the client as a gzip and base64 record
//! (the form of `neighbour`), so no port is open to the outside: the group of the session has
//! rules for its own members and the way out of the pair's internet session.

#[path = "aws_obj_watch.rs"]
mod obj_watch;

use super::*;
use sha2::{Digest, Sha256};

/// The type of the three machines: a type without credits, so a run does not depend on what an
/// instance did before it.
const BENCH_TYPE: &str = "c6g.medium";
/// Instances of a session: the client and the two servers.
const MACHINES: u32 = 3;
/// Public addresses: the client and the Linux server install packages from the internet.
const PUBLIC_ADDRESSES: u32 = 2;
/// Root volumes of the three machines, in GiB (8 of Amazon Linux twice, the image of stafeto and
/// its data volume about 4 together).
const VOLUME_GIB: u32 = 20;
/// How long the three machines live when `--lifetime-hours` does not say.
const BENCH_LIFETIME_HOURS: u64 = 3;
/// The most bytes of user data EC2 takes.
const USER_DATA_MAX: usize = 16384;
/// The share of the lower ceiling that the open-loop rate takes, the rule of the method.
const OPEN_LOOP_SHARE: f64 = 0.5;
/// The connections of every load, unless `--connections` says otherwise.
const CONNECTIONS: u32 = 64;
/// The most bytes of the stafeto page that the client puts on its console as `page.bin`, the file
/// of a later `--no-stafeto` run.
const PAGE_RECORD_MAX: u64 = 8192;
/// How long the command waits for the end of the run, in seconds, after the client started.
const WAIT_SECS: u64 = 75 * 60;
const END_LINE: &str = "STAFETO-BENCH-DONE";
const FAILED_LINE: &str = "STAFETO-BENCH-FAILED";

/// The cost of a session of `hours` of the three machines, in USD: two servers of the type
/// `server` and the load generator of the type `client`, the two public addresses and the
/// volumes, all billed by the hour at the rates of the table of types.
fn session_cost(server: &str, client: &str, hours: f64) -> f64 {
    let price = |ty| super::price_of(ty).unwrap_or(0.0);
    let instances = f64::from(MACHINES - 1) * price(server) + price(client);
    let addresses = f64::from(PUBLIC_ADDRESSES) * PRICE_IPV4;
    (instances + addresses + volume_rate(&[VOLUME_GIB])) * hours
}

// ---- the scripts ----------------------------------------------------------------------------

/// The user data of the Linux server: nginx with one worker for each CPU and the settings of
/// `tools/nginx/nginx.conf` (the file of the stafeto image: no `sendfile`, `tcp_nodelay`, the same
/// keep-alive and file cache), the page fetched from the stafeto server (the same body) or, with
/// `page` (`--no-stafeto`, the output of `packed`), written from the user data, `ethtool`
/// for the ENA counters, a line on the console when it serves. The machine shuts down after
/// `minutes` (the instance ends then: its shutdown terminates), a limit that needs no AWS call.
#[allow(clippy::too_many_arguments)]
fn linux_server_script(
    stafeto: &str,
    port: u16,
    path: &str,
    minutes: u64,
    mtu: Option<u32>,
    cores: Option<u32>,
    connections: u32,
    page: Option<&str>,
) -> String {
    // With `--cores` the number of workers and their CPUs are said outright: one for each core,
    // each on its own.
    let workers = cores.map_or_else(
        || "worker_processes auto;".to_string(),
        |n| format!("worker_processes {n};\nworker_cpu_affinity auto;"),
    );
    r##"#!/bin/bash
exec 2>/dev/null
O=/dev/console
shutdown -h +@MINUTES@
dnf -y install nginx ethtool > /dev/null
mkdir -p "/usr/share/nginx/html$(dirname @PATH@)"
@GETPAGE@
cat > /etc/nginx/nginx.conf <<'CONF'
user nginx;
@WORKERS@
pid /run/nginx.pid;
events { use epoll; worker_connections @WCONN@; accept_mutex off; multi_accept off; }
http {
  include /etc/nginx/mime.types;
  default_type application/octet-stream;
  access_log off;
  sendfile off;
  tcp_nopush off;
  tcp_nodelay on;
  keepalive_timeout 65;
  keepalive_requests 100000000;
  output_buffers 2 32k;
  # The limit is stafeto's (docs/data.md, open files of one user); Linux gets the same line so
  # that both sides do the same work. Results taken with max=1000 do not compare with later ones.
  open_file_cache max=10 inactive=10s;
  server { listen 80 reuseport; server_name _; root /usr/share/nginx/html; location / { } }
}
CONF
nginx -t && systemctl enable --now nginx
MTU=@MTU@
[ -n "$MTU" ] && ip link set dev "$(ip -o route show to default | awk '{print $5; exit}')" mtu "$MTU"
echo "LINUX-READY nginx $(nginx -v 2>&1 | tr -d '\n') kernel $(uname -r)" > $O
sleep 7200
"##
    .replace("@GETPAGE@", &match page {
        None => r#"for i in $(seq 1 240); do
  curl -sf -m 5 -o "/usr/share/nginx/html@PATH@" http://@STAFETO@:@SPORT@@PATH@ && break
  sleep 5
done"#
            .to_string(),
        Some(page) => {
            format!("echo '{page}' | base64 -d | zcat > \"/usr/share/nginx/html@PATH@\"")
        }
    })
    .replace("@WORKERS@", &workers)
    // A worker counts its listening sockets among its connections, and a service starts with a
    // limit of 1024 open files: the settings of the runs at 64 stay as they were, and a load of
    // many connections gets room for both.
    .replace(
        "@WCONN@",
        if connections <= 256 {
            "512"
        } else {
            "2048"
        },
    )
    .replace(
        "pid /run/nginx.pid;",
        if connections <= 256 {
            "pid /run/nginx.pid;"
        } else {
            "pid /run/nginx.pid;\nworker_rlimit_nofile 4096;"
        },
    )
    .replace("@STAFETO@", stafeto)
    .replace("@SPORT@", &port.to_string())
    .replace("@PATH@", path)
    .replace("@MINUTES@", &minutes.to_string())
    .replace("@MTU@", &mtu.map(|m| m.to_string()).unwrap_or_default())
}

/// The Python that turns the request log of `h2load` (start in microseconds, status, time in
/// microseconds, tab separated) into the keys of a record. `h2load` logs the time a request was
/// actually sent, so a request that waited behind a slow answer on its connection looks as fast
/// as one that did not (coordinated omission). The latency of the record is counted from the time
/// the request was due: the requests sorted by their start are the schedule `t0 + i / rate`, where
/// `t0` is set by the least late request (the rule of `docs/net-bench.md`), the lag of a request is
/// its start less its due time, and its latency is the lag plus the time `h2load` logged. The
/// percentiles of the logged time alone have the prefix `raw_`.
const SUMMARY_PY: &str = r##"import sys, json, os
from collections import Counter
rate = float(sys.argv[2])
rows = []
for line in open(sys.argv[1]):
    f = line.split()
    if len(f) >= 3:
        rows.append((int(f[0]), int(f[1]), int(f[2])))
rows.sort()
# With `--stagger` the connections open one a millisecond, so the first 64 ms offer less than the
# rate, and the connections end one after the other in the same way: the requests of the first
# and of the last SKIP_US microseconds stay out of every number, and out of the choice of `t0`
# (the missing requests of the opening would otherwise show as a lag of 30 ms).
# The opening may stall for longer than SKIP_US. The stall is made of the requests that took
# 20 to 100 ms from their send: it begins with such a request within SKIP_US of the first
# request, and takes in every later one that starts within 100 ms of its end so far. The
# requests of the whole stall stay out, up to 1 s of the run (`skip_head_us`). A request over
# 100 ms is a lost segment or answer and takes no part.
skip = int(os.environ.get("SKIP_US", "0"))
first = rows[0][0] if rows else 0
last = rows[-1][0] if rows else 0


head = skip
if skip:
    end = 0
    for start, _, took in rows:
        at = start - first
        if at >= 1000000 or at > (end + 100000 if end else skip):
            break
        if 20000 < took <= 100000:
            end = max(end, at + took)
    head = max(skip, min(end, 1000000))


def inside(start):
    return head <= start - first <= last - first - skip


step = 1e6 / rate if rate else 0
t0 = min((r[0] - i * step for i, r in enumerate(rows) if inside(r[0])), default=0)
h = Counter()
raw = Counter()
behind = Counter()
bad = lagmax = 0
kept = []
for i, (start, code, took) in enumerate(rows):
    if not inside(start):
        continue
    kept.append(start)
    if not 200 <= code < 300:
        bad += 1
    lag = max(0, int(start - (t0 + i * step))) if rate else 0
    lagmax = max(lagmax, lag)
    raw[took] += 1
    if rate:
        h[lag + took] += 1
        behind[lag] += 1


def report(prefix, counts):
    # Nearest rank: first value with cumulative count >= ceil(n*q/1000).
    n = sum(counts.values())
    seen = 0
    ranks = iter((("p50", 500), ("p90", 900), ("p99", 990), ("p999", 999), ("max", 1000)))
    name, q = next(ranks)
    for value in sorted(counts):
        seen += counts[value]
        while seen * 1000 >= n * q:
            print("%s%s_us=%d" % (prefix, name, value))
            if q == 1000:
                return
            name, q = next(ranks)


gap = max((b - a for a, b in zip(kept, kept[1:])), default=0)
print("count=%d" % len(rows))
print("counted=%d" % len(kept))
print("bad=%d" % bad)
report("", h)
report("raw_", raw)
report("lag_", behind)
print("lag_max_us=%d" % lagmax)
print("max_gap_us=%d" % gap)
print("skip_head_us=%d" % head)
if len(sys.argv) > 3:
    path = sys.argv[3]
    if os.path.exists(path):
        with open(path) as f:
            for dst, src in zip((h, raw), json.load(f)):
                dst.update({int(k): v for k, v in src.items()})
    with open(path, "w") as f:
        json.dump([h, raw], f)
    print("pool_count=%d" % sum(raw.values()))
    report("pool_", h)
    report("pool_raw_", raw)
"##;

/// What the client's script is told besides the addresses: the rounds and the seconds of a run, and
/// what the measurement changes from its default (the comparisons of the cost of an answer): the
/// port of the stafeto server's nginx, the MTU the Linux server is set to, and a shell script the
/// client runs on the stafeto server over SSH before the load (as base64 on one line, empty for
/// none).
#[derive(Debug, Clone)]
struct Setup {
    timeline: bool,
    half: bool,
    rounds: u32,
    seconds: u32,
    stafeto_port: u16,
    linux_mtu: Option<u32>,
    prep_b64: String,
    fixture_gate: String,
    /// The connections of every load (`--connections`, 64 by default).
    connections: u32,
    /// On unless `--no-stagger`: the fixed-rate loads open one connection a millisecond. `h2load` gives each
    /// connection of `--rps` its own timer whose period is at least 10 ms (`max(0.01, 1 / rps)`
    /// in `connection_made`), so above 100 requests a second for each connection the requests
    /// a connection owes come due together every 10 ms, and connections that open in the same
    /// millisecond come due together. Opened 1 ms apart, the 64 timers fall on the ten
    /// milliseconds of the period about evenly. Off by default: the method of every earlier run.
    stagger: bool,
    /// `--rate N`: the fixed-rate loads offer N requests a second whatever the ceilings are, so
    /// that two images are compared at the same rate. `None`: the share of the lower ceiling.
    rate: Option<u32>,
    /// The threads of `h2load` (`--client-threads`, 1 by default).
    threads: u32,
    /// `--cores N`: the run on a server of N cores, whose placement the preparation must report
    /// as done.
    cores: Option<u32>,
    /// `--no-linux`: stafeto alone, with no Linux server and so no comparison.
    no_linux: bool,
    /// `--no-stafeto`: the Linux server alone, with the page of `--page-file`.
    no_stafeto: bool,
    /// `--obj-watch`: the client marks the console of the stafeto server where each load begins
    /// and ends, for the counters of `OBJ` (the image of `aws image --obj-watch`).
    obj_watch: bool,
    /// `--long-ceiling`, and always with `--obj-watch`: the ceiling load lasts 30 s, so that a
    /// whole window of the counters lies inside it; a run without them that is set beside one
    /// with them takes the same length.
    long_ceiling: bool,
}

/// The user data that carries the client's `script`: the script itself passes `USER_DATA_MAX`
/// with a preparation of the server inside, so it travels as `packed` and a few lines unpack it
/// and hand over. The machine's end is set first, in case the unpacking fails.
fn wrapped(script: &str, minutes: u64) -> Result<String, String> {
    Ok(format!(
        "#!/bin/bash\nshutdown -h +{minutes}\numask 077\necho '{}' | base64 -d | zcat > /root/client.sh\nexec bash /root/client.sh\n",
        packed(script.as_bytes())?
    ))
}

/// A file as user data carries it: gzip, then base64 on one line.
fn packed(script: &[u8]) -> Result<String, String> {
    let mut c = Command::new("gzip")
        .args(["-9", "-n", "-c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("gzip: {e}"))?;
    let mut stdin = c.stdin.take().ok_or("gzip has no input")?;
    let data = script.to_vec();
    let feeder = std::thread::spawn(move || stdin.write_all(&data));
    let o = c.wait_with_output().map_err(|e| format!("gzip: {e}"))?;
    feeder
        .join()
        .map_err(|_| "gzip: the writer failed")?
        .map_err(|e| format!("gzip: {e}"))?;
    if !o.status.success() {
        return Err("gzip failed".into());
    }
    Ok(base64(&o.stdout).replace('\n', ""))
}

/// The user data of the client: waits for the servers, plans the rate from the two ceilings, and
/// for each round and each system runs the idle sample, the ceiling and the open-loop run, and puts
/// the record of each on the console. `@KEY@` is the private key of the session in base64 on one
/// line: the only way into the servers, which the group lets nothing else reach.
fn client_script(
    stafeto: &str,
    linux: &str,
    path: &str,
    minutes: u64,
    key_b64: &str,
    setup: &Setup,
) -> String {
    r##"#!/bin/bash
exec 2>/dev/null
O=/dev/console
shutdown -h +@MINUTES@
STAF=@STAFETO@; SPORT=@SPORT@; LIN=@LINUX@; P=@PATH@; ROUNDS=@ROUNDS@; SECS=@SECS@; CSECS=@CSECS@; CONNS=@CONNS@; THREADS=@THREADS@; SHARE=@SHARE@; STAGGER=@STAGGER@
FIXED=@FIXED@
export SKIP_US=0; [ "$STAGGER" = 1 ] && export SKIP_US=200000
emit() { local n="$1"; { echo "STAFETO-BEGIN $n"; gzip -9 -c | base64 -w 160; echo "STAFETO-END $n"; } > $O; sleep 12; }
S=/tmp/step.out
fail() { { echo "$*"; [ -s $S ] && { echo "--- output of the step (last 40 lines)"; tail -n 40 $S; }; } | emit failed.txt; echo STAFETO-BENCH-FAILED > $O; sleep 3600; exit 1; }
umask 077
echo '@KEY@' | base64 -d > /root/key
cat > /root/summary.py <<'PY'
@SUMMARY@
PY
dnf -y install nghttp2 ethtool > $S 2>&1 || fail "dnf install nghttp2 ethtool failed"
{ command -v h2load && h2load --version; command -v python3 && python3 --version; command -v ethtool; } > $S 2>&1 || { dnf -y install nghttp2 >> $S 2>&1; fail "h2load, python3 or ethtool is missing after the install"; }
SSH="ssh -i /root/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o BatchMode=yes -o LogLevel=ERROR"
user_of() { if [ "$1" = "$STAF" ]; then echo user; else echo ec2-user; fi; }
stat_of() { $SSH "$(user_of $1)@$1" 'head -1 /proc/stat' 2> /dev/null; }
busy_of() { awk '{t=0; for (i = 2; i <= 9; i++) t += $i; print t - $5 - $6}'; }
cores_of() { $SSH "$(user_of $1)@$1" 'grep "^cpu[0-9]" /proc/stat' 2> /dev/null; }
# The percent of each CPU that was busy between two readings (user, system, interrupts and steal).
cores_busy() { awk 'NR == FNR {for (i = 2; i <= 9; i++) a[$1] += $i; idle[$1] = $5 + $6; next} {t = 0; for (i = 2; i <= 9; i++) t += $i; d = t - a[$1]; if (d > 0) printf "%d ", (100 * (d - ($5 + $6 - idle[$1])) + d / 2) / d; else printf "0 "}' "$1" "$2" | sed 's/ $//'; }
# The CPU each worker of nginx last ran on. A stafeto server runs two, nginx and nginx-fast,
# whichever of them is measured: both are read, each under its name.
placed_of() {
  if [ "$1" = "$STAF" ]; then
    $SSH "user@$1" 'for s in nginx nginx-fast; do [ -r /var/run/$s.pid ] || continue; m=$(cat /var/run/$s.pid); for p in /proc/[0-9]*; do set -- $(sed "s/.*) //" $p/stat 2> /dev/null); [ "$2" = "$m" ] && echo "$s ${37}"; done; done' 2> /dev/null |
      sort -k1,1 -k2,2n | awk '$1 != s {o = o (o == "" ? "" : "; ") $1; s = $1} {o = o " " $2} END {print o}'
  else
    $SSH "ec2-user@$1" 'ps -C nginx -o psr=,args= | grep "nginx: worker" | awk "{print \$1}"' 2> /dev/null |
      sort -n | tr '\n' ' ' | sed 's/ $//'
  fi
}
own_cores() { grep "^cpu[0-9]" /proc/stat; }
ncpu_of() { $SSH "$(user_of $1)@$1" 'grep -c ^processor /proc/cpuinfo' 2> /dev/null; }
hz_of() { if [ "$1" = "$STAF" ]; then echo 100; else $SSH "$(user_of $1)@$1" 'getconf CLK_TCK' 2> /dev/null; fi; }
ena_local() { ethtool -S "$(ip -o route show to default | awk '{print $5; exit}')" 2> /dev/null | awk -F': *' '/allowance_exceeded/ {gsub(/ /, "", $1); print $1 "=" $2}'; }
ena_remote() { if [ "$1" = "$STAF" ]; then return; fi; $SSH "ec2-user@$1" 'ethtool -S "$(ip -o route show to default | awk "{print \$5; exit}")"' 2> /dev/null | awk -F': *' '/allowance_exceeded/ {gsub(/ /, "", $1); print $1 "=" $2}'; }
# The allowance counters of the client: the time in milliseconds and each counter's value.
allowance_line() { echo "$(date +%s%3N) $(ena_local | sed 's/_allowance_exceeded//' | tr '\n' ' ')"; }
TCP_COUNTERS='TcpRetransSegs TcpExtTCPTimeouts TcpExtTCPLossProbes'
tcp_keys() { awk '$1 !~ /^#/ && NF >= 2 {print $1 "=" $2}'; }
tcp_local() { nstat -az $TCP_COUNTERS 2> /dev/null | tcp_keys; }
tcp_remote() { if [ "$1" = "$STAF" ]; then return; fi; $SSH "ec2-user@$1" "nstat -az $TCP_COUNTERS" 2> /dev/null | tcp_keys; }
delta() { awk -F= 'NR == FNR {a[$1] = $2; next} {print $1 "=" ($2 - a[$1])}' "$1" "$2"; }
url() { if [ "$1" = "$STAF" ]; then echo "http://$1:$SPORT$P"; else echo "http://$1$P"; fi; }
IRQAWK='/(eth|ens|Tx-Rx|ena)/ && !/mgmnt/ {for (i = 2; i <= NF; i++) if ($i ~ /^[0-9]+$/) s += $i} END {print s + 0}'
iface() { ip -o route show to default | awk '{print $5; exit}'; }
eth_local() { ethtool -S "$(iface)" 2> /dev/null | awk -F': *' 'NF == 2 {gsub(/ /, "", $1); print $1 "=" $2}'; }
eth_remote() { if [ "$1" = "$STAF" ]; then return; fi; $SSH "ec2-user@$1" 'ethtool -S "$(ip -o route show to default | awk "{print \$5; exit}")"' 2> /dev/null | awk -F': *' 'NF == 2 {gsub(/ /, "", $1); print $1 "=" $2}'; }
irq_local() { awk "$IRQAWK" /proc/interrupts; }
irq_remote() { if [ "$1" = "$STAF" ]; then return; fi; $SSH "ec2-user@$1" "awk '$IRQAWK' /proc/interrupts" 2> /dev/null; }
mtu_local() { cat "/sys/class/net/$(iface)/mtu" 2> /dev/null; }
mtu_remote() { if [ "$1" = "$STAF" ]; then return; fi; $SSH "ec2-user@$1" 'cat /sys/class/net/$(ip -o route show to default | awk "{print \$5; exit}")/mtu' 2> /dev/null; }
procs_of() { if [ "$1" != "$STAF" ]; then return; fi; $SSH "user@$1" 'for p in /proc/[0-9]*; do cat $p/stat 2> /dev/null; done' 2> /dev/null | awk '{c = $2; gsub(/[()]/, "", c); u[c] += $14; s[c] += $15} END {for (c in u) print c "=" u[c] "," s[c]}'; }
changed() { awk -F= 'NR == FNR {a[$1] = $2; next} ($1 in a) && $2 != a[$1] {print $1 "=" ($2 - a[$1])}' "$1" "$2"; }
wait_http() { for i in $(seq 1 240); do
  [ "$(curl -s -m 3 -o /tmp/page.$1 -w '%{http_code}' $(url $2))" = 200 ] && return 0; sleep 5; done; return 1; }
NOSTAF=@NOSTAF@
if [ $NOSTAF = 0 ]; then
for i in $(seq 1 60); do [ -n "$(stat_of $STAF)" ] && break; sleep 5; done
[ -n "$(stat_of $STAF)" ] || { $SSH user@$STAF true > $S 2>&1; fail "no SSH to the stafeto server (the key of the session)"; }
fi
PREP='@PREP@'
if [ -n "$PREP" ]; then
  echo "$PREP" | base64 -d > /root/prep.sh
  $SSH user@$STAF 'doas sh -s' < /root/prep.sh > /root/prep.out 2>&1
  emit prep.txt < /root/prep.out
  @PLACED@sleep 5
fi
[ $NOSTAF = 1 ] || wait_http stafeto $STAF || { curl -sv -m 5 -o /dev/null $(url $STAF) > $S 2>&1; fail "the stafeto server does not answer 200 for $P"; }
NOLIN=@NOLIN@
if [ $NOLIN = 0 ]; then
wait_http linux $LIN || { curl -sv -m 5 -o /dev/null $(url $LIN) > $S 2>&1; fail "the Linux server does not answer 200 for $P"; }
[ -n "$(stat_of $LIN)" ] || { $SSH ec2-user@$LIN true > $S 2>&1; fail "no SSH to the Linux server"; }
else cp /tmp/page.stafeto /tmp/page.linux; fi
[ $NOSTAF = 1 ] && cp /tmp/page.linux /tmp/page.stafeto
SA=$(sha256sum < /tmp/page.stafeto | cut -d' ' -f1); SB=$(sha256sum < /tmp/page.linux | cut -d' ' -f1)
[ "$SA" = "$SB" ] || { { echo "stafeto $SA"; echo "linux $SB"; head -c 300 /tmp/page.stafeto; echo; head -c 300 /tmp/page.linux; } > $S 2>&1; fail "the two servers serve different bytes for $P"; }
[ $NOSTAF = 0 ] && [ $(stat -c %s /tmp/page.stafeto) -le @PAGEMAX@ ] && emit page.bin < /tmp/page.stafeto
@FIXTURE@ceiling() { h2load --h1 -c$CONNS -t$THREADS -m1 -D $CSECS $(url $1) > /tmp/ceil.out 2>&1; sed -n 's/^finished in [0-9.]*s, \([0-9.]*\) req\/s.*/\1/p' /tmp/ceil.out; }
@PRELUDE@@HALF@if [ $NOSTAF = 0 ]; then CA=$(ceiling $STAF); fi; if [ $NOLIN = 0 ]; then CB=$(ceiling $LIN); else CB=$CA; fi
[ $NOSTAF = 1 ] && CA=$CB
RATE=$(awk -v a="$CA" -v b="$CB" -v s=$SHARE 'BEGIN {m = (a < b) ? a : b; printf "%d", int(m * s / 10000) * 100}')
[ -n "$FIXED" ] && { RATE=$FIXED; SHARE=given; }
[ "$RATE" -gt 0 ] || { { echo "ceilings '$CA' '$CB'"; h2load --h1 -c$CONNS -t$THREADS -m1 -n 100 $(url $([ $NOSTAF = 1 ] && echo $LIN || echo $STAF)); } > $S 2>&1; fail "no rate: the ceilings are '$CA' and '$CB'"; }
{
  echo "rate=$RATE"; echo "seconds=$SECS"; echo "threads=$THREADS"; echo "connections=$CONNS"; echo "share=$SHARE"; echo "stagger=$STAGGER"
  [ $NOSTAF = 0 ] && echo "ceiling_stafeto=$CA"
  echo "bytes=$(stat -c %s /tmp/page.stafeto)"; echo "sha256=$SA"
  echo "h2load=$(h2load --version | head -1)"; echo "client_kernel=$(uname -r)"
  if [ $NOLIN = 0 ]; then
  echo "ceiling_linux=$CB"
  echo "linux_kernel=$($SSH ec2-user@$LIN uname -r)"
  echo "linux_nginx=$($SSH ec2-user@$LIN 'nginx -v 2>&1')"
  echo "linux_settings=$($SSH ec2-user@$LIN "grep -hE '^ *(worker_processes|sendfile|tcp_nodelay|tcp_nopush|keepalive_timeout|keepalive_requests|output_buffers|open_file_cache|worker_connections)' /etc/nginx/nginx.conf" | tr -s ' \n' ' ')"
  echo "linux_cpus=$(ncpu_of $LIN)"
  fi
  [ $NOSTAF = 0 ] && echo "stafeto_cpus=$(ncpu_of $STAF)"
  echo "client_cpus=$(grep -c ^processor /proc/cpuinfo)"
} | emit plan.txt
OBJWATCH=@OBJWATCH@
mark() { [ $OBJWATCH = 1 ] && [ "$1" = "$STAF" ] && $SSH "user@$STAF" "doas sh -c 'echo obj-mark: $2 > /dev/console'" > /dev/null 2>&1; }
measure() {
  local sys=$1 host=$2 round=$3 per k c fin
  per=$(awk -v r=$RATE -v c=$CONNS 'BEGIN {printf "%.4f", r / c}')
  k=$(( (RATE + 999) / 1000 ))
  [ "$STAGGER" = 1 ] && k=1; [ $k -lt $THREADS ] && k=$THREADS
  # h2load takes no more new connections a period than it has connections.
  [ $k -gt $CONNS ] && k=$CONNS
  h2load --h1 -c$CONNS -t$THREADS -m1 -n $((RATE * 5)) --rps=$per $(url $host) > /dev/null 2>&1
  local i0 i1; i0=$(stat_of $host | busy_of); sleep 10; i1=$(stat_of $host | busy_of)
  local c0 c1; c0=$(stat_of $host | busy_of)
  cores_of $host > /tmp/cores.c0
  mark $host "$sys $round ceiling begin"
  own_cores > /tmp/own.c0
  c=$(ceiling $host)
  own_cores > /tmp/own.c1
  mark $host "$sys $round ceiling end"
  c1=$(stat_of $host | busy_of)
  cores_of $host > /tmp/cores.c1
  grep -E '^(finished|requests|status codes|time for request|traffic)' /tmp/ceil.out > /tmp/ceil.keep
  ena_local > /tmp/ena.l0; ena_remote $host > /tmp/ena.r0
  eth_local > /tmp/eth.l0; eth_remote $host > /tmp/eth.r0
  tcp_local > /tmp/tcp.l0; tcp_remote $host > /tmp/tcp.r0
  local q0 q1 w0 w1; q0=$(irq_local); w0=$(irq_remote $host)
  procs_of $host > /tmp/procs.0
  local s0 s1; s0=$(stat_of $host | busy_of)
  cores_of $host > /tmp/cores.o0
  own_cores > /tmp/own.o0
  mark $host "$sys $round open begin"
  local ap; ( while :; do allowance_line; sleep 1; done ) > /tmp/allowance.sec & ap=$!
  rm -f /tmp/lat.tsv
  h2load --h1 -c$CONNS -t$THREADS -m1 -n $((RATE * SECS)) --rps=$per -r $k --rate-period=1ms --log-file=/tmp/lat.tsv $(url $host) > /tmp/h2.out 2>&1
  kill $ap; wait $ap; allowance_line >> /tmp/allowance.sec
  mark $host "$sys $round open end"
  own_cores > /tmp/own.o1
  s1=$(stat_of $host | busy_of)
  cores_of $host > /tmp/cores.o1
  procs_of $host > /tmp/procs.1
  ena_local > /tmp/ena.l1; ena_remote $host > /tmp/ena.r1
  eth_local > /tmp/eth.l1; eth_remote $host > /tmp/eth.r1
  tcp_local > /tmp/tcp.l1; tcp_remote $host > /tmp/tcp.r1
  q1=$(irq_local); w1=$(irq_remote $host)
  echo "system=$sys"; echo "round=$round"; echo "rate=$RATE"; echo "seconds=$SECS"
  echo "placement=$(placed_of $host)"
  echo "ceiling_cpu_busy=$(cores_busy /tmp/cores.c0 /tmp/cores.c1)"; echo "open_cpu_busy=$(cores_busy /tmp/cores.o0 /tmp/cores.o1)"
  echo "client_ceiling_cpu_busy=$(cores_busy /tmp/own.c0 /tmp/own.c1)"; echo "client_open_cpu_busy=$(cores_busy /tmp/own.o0 /tmp/own.o1)"
  echo "ceiling=$c"; echo "ceiling_busy_ticks=$((c1 - c0))"; echo "ceiling_seconds=$CSECS"
  sed -n 's/^requests: \(.*\)/ceiling_requests=\1/p; s/^status codes: \(.*\)/ceiling_status=\1/p; s/^time for request: \(.*\)/ceiling_time_for_request=\1/p' /tmp/ceil.keep
  echo "finished_s=$(sed -n 's/^finished in \([0-9.]*\)s.*/\1/p' /tmp/h2.out)"
  echo "hz=$(hz_of $host)"; echo "busy_ticks=$((s1 - s0))"
  echo "idle_busy_ticks=$((i1 - i0))"; echo "idle_seconds=10"
  python3 /root/summary.py /tmp/lat.tsv $RATE "$POOL/$sys"
  # The requests that took over 20 ms from their send, as start:microseconds, the first 3000 of
  # them: whether they come together on many connections or alone shows in their overlap.
  awk '$3 > 20000 {n++; if (n <= 3000) s = s $1 ":" $3 ";"} END {print "slow_count=" n + 0; print "slow_requests=" s}' /tmp/lat.tsv
  # The lost answers, over 100 ms, as start:microseconds, and the counters once a second.
  awk '$3 > 100000 {n++; if (n <= 1000) s = s $1 ":" $3 ";"} END {print "lost_count=" n + 0; print "lost_requests=" s}' /tmp/lat.tsv
  echo "allowance_seconds=$(tr '\n' ';' < /tmp/allowance.sec)"
  [ -s /tmp/lat.tsv ] || echo "h2load_says=$(tail -n 5 /tmp/h2.out | tr '\n' ' ')"
  sed -n 's/^requests: .* \([0-9]*\) failed, \([0-9]*\) errored.*/failed=\1\nerrored=\2/p' /tmp/h2.out
  delta /tmp/ena.l0 /tmp/ena.l1 | sed 's/^/ena_client./'
  if [ -s /tmp/ena.r0 ]; then delta /tmp/ena.r0 /tmp/ena.r1 | sed 's/^/ena_server./'; fi
  delta /tmp/tcp.l0 /tmp/tcp.l1 | sed 's/^/tcp_client./'
  if [ -s /tmp/tcp.r0 ]; then delta /tmp/tcp.r0 /tmp/tcp.r1 | sed 's/^/tcp_server./'; fi
  changed /tmp/eth.l0 /tmp/eth.l1 | sed 's/^/eth_client./'
  if [ -s /tmp/eth.r0 ]; then changed /tmp/eth.r0 /tmp/eth.r1 | sed 's/^/eth_server./'; fi
  if [ -s /tmp/procs.0 ]; then awk -F'[=,]' 'NR == FNR {u[$1] = $2; s[$1] = $3; next} {du = $2 - u[$1]; ds = $3 - s[$1]; if (du + ds > 0) print "proc." $1 "=" du "," ds}' /tmp/procs.0 /tmp/procs.1; fi
  echo "irq_client=$((q1 - q0))"; [ -n "$w0" ] && echo "irq_server=$((w1 - w0))"
  echo "mtu_client=$(mtu_local)"; m=$(mtu_remote $host); [ -n "$m" ] && echo "mtu_server=$m"
}
POOL=$(mktemp -d) || fail "no directory for latency counts"
for r in $(seq 1 $ROUNDS); do
  if [ $NOLIN = 1 ]; then set -- stafeto $STAF; elif [ $NOSTAF = 1 ]; then set -- linux $LIN; elif [ $((r % 2)) -eq 1 ]; then set -- stafeto $STAF linux $LIN; else set -- linux $LIN stafeto $STAF; fi
  while [ $# -gt 0 ]; do
    sys=$1; host=$2; shift 2
    measure $sys $host $r | emit run-$r-$sys.txt
  done
done
# A server that slept answers the next request at once: one request after a minute with no load.
one() { curl -s -m 5 -o /dev/null -w '%{http_code} %{time_total}' $(url $1); }
sleep 60
{ echo "idle_seconds=60"; [ $NOSTAF = 0 ] && echo "stafeto=$(one $STAF)"; [ $NOLIN = 0 ] && echo "linux=$(one $LIN)"; } | emit idle.txt
echo STAFETO-BENCH-DONE > $O
sleep 3600
"##
    .replace("@STAFETO@", stafeto)
    .replace("@HALF@", if setup.half {
        r#"per=$(awk -v c=$CONNS 'BEGIN {printf "%.4f", @RATE@ / c}')
k=$(((@RATE@ + 999) / 1000)); [ "$STAGGER" = 1 ] && k=1; [ $k -lt $THREADS ] && k=$THREADS; [ $k -gt $CONNS ] && k=$CONNS
for server in "$STAF" "$LIN"; do
  h2load --h1 -c$CONNS -t$THREADS -m1 -n $((@RATE@ * 15)) --rps=$per -r $k --rate-period=1ms --log-file=/tmp/half.$server.tsv $(url $server) > $S 2>&1 || fail 'half trace failed'
  name=stafeto; [ "$server" = "$LIN" ] && name=linux
  python3 /root/summary.py /tmp/half.$server.tsv @RATE@ | emit half-$name.txt
done
echo STAFETO-BENCH-DONE > $O
sleep 3600
exit 0
"#
    } else {""})
    .replace("@RATE@", &trace::timeline::HALF_RATE.to_string())
    .replace("@PRELUDE@", if setup.timeline {
        "h2load --h1 -c$CONNS -t$THREADS -m1 -n 1024 $(url $STAF) > $S 2>&1 || fail 'timeline prelude failed'\nsleep 2\n"
    } else {""})
    .replace("@SPORT@", &setup.stafeto_port.to_string())
    .replace("@NOLIN@", if setup.no_linux { "1" } else { "0" })
    .replace("@NOSTAF@", if setup.no_stafeto { "1" } else { "0" })
    .replace("@PAGEMAX@", &PAGE_RECORD_MAX.to_string())
    .replace("@CSECS@", if setup.long_ceiling { "30" } else { "15" })
    .replace("@OBJWATCH@", if setup.obj_watch { "1" } else { "0" })
    .replace("@PREP@", &setup.prep_b64)
    .replace("@PLACED@", if setup.cores.is_some() && setup.stafeto_port == 8080 {
        "grep -q '^placement: ok' /root/prep.out || { cp /root/prep.out $S; fail 'the workers of nginx-fast are not placed'; }\n  "
    } else {""})
    .replace("@THREADS@", &setup.threads.to_string())
    .replace("@FIXTURE@", &setup.fixture_gate)
    .replace("@LINUX@", linux)
    .replace("@PATH@", path)
    .replace("@ROUNDS@", &setup.rounds.to_string())
    .replace("@SECS@", &setup.seconds.to_string())
    .replace("@MINUTES@", &minutes.to_string())
    .replace("@CONNS@", &setup.connections.to_string())
    .replace("@STAGGER@", if setup.stagger { "1" } else { "0" })
    .replace("@SHARE@", &format!("{:.0}", OPEN_LOOP_SHARE * 100.0))
    .replace("@FIXED@", &setup.rate.map(|r| r.to_string()).unwrap_or_default())
    .replace("@KEY@", key_b64)
    .replace("@SUMMARY@", SUMMARY_PY.trim_end())
}

/// The user data of the client in the diagnostic mode: the stafeto server alone, loaded from one
/// connection, eight and 64 on port 80 (nginx) and port 8080 (nginx-fast), each run with its whole
/// `h2load` output as a record. The records `diag-start.txt` and `diag-load-done.txt` bracket the
/// load, so that the tool saves the console of the server before and after it.
fn diag_script(stafeto: &str, path: &str, minutes: u64) -> String {
    r##"#!/bin/bash
exec 2>/dev/null
O=/dev/console
shutdown -h +@MINUTES@
STAF=@STAFETO@; P=@PATH@
emit() { local n="$1"; { echo "STAFETO-BEGIN $n"; gzip -9 -c | base64 -w 160; echo "STAFETO-END $n"; } > $O; sleep 12; }
S=/tmp/step.out
fail() { { echo "$*"; [ -s $S ] && { echo "--- output of the step (last 40 lines)"; tail -n 40 $S; }; } | emit failed.txt; echo STAFETO-BENCH-FAILED > $O; sleep 3600; exit 1; }
cat > /root/summary.py <<'PY'
@SUMMARY@
PY
dnf -y install nghttp2 python3 > $S 2>&1 || fail "dnf install nghttp2 python3 failed"
command -v h2load > $S 2>&1 || fail "h2load is missing after the install"
for i in $(seq 1 240); do
  [ "$(curl -s -m 3 -o /dev/null -w '%{http_code}' http://$STAF$P)" = 200 ] && break; sleep 5; done
curl -sv -m 5 -o /dev/null http://$STAF$P > $S 2>&1 || fail "the stafeto server does not answer for $P"
for i in $(seq 1 60); do
  [ "$(curl -s -m 3 -o /dev/null -w '%{http_code}' http://$STAF:8080$P)" = 200 ] && break; sleep 5; done
curl -sv -m 5 -o /dev/null http://$STAF:8080$P > $S 2>&1 || fail "the stafeto server does not answer on port 8080 for $P"
echo "h2load=$(h2load --version | head -1)" | emit diag-start.txt
sleep 45
for port in 80 8080; do
  for c in 1 8 64; do
    {
      echo "port=$port connections=$c"
      rm -f /tmp/lat.tsv
      h2load --h1 -t1 -m1 --log-file=/tmp/lat.tsv -D 15 -c$c http://$STAF:$port$P 2>&1
      echo
      python3 /root/summary.py /tmp/lat.tsv 0
    } | emit diag-$port-c$c.txt
  done
done
echo done | emit diag-load-done.txt
sleep 100
echo STAFETO-BENCH-DONE > $O
sleep 3600
"##
    .replace("@STAFETO@", stafeto)
    .replace("@PATH@", path)
    .replace("@MINUTES@", &minutes.to_string())
    .replace("@SUMMARY@", SUMMARY_PY.trim_end())
}

// ---- the records and the report ---------------------------------------------------------------

/// `key=value` lines of a record; a line without `=` is skipped, and a key given twice keeps its
/// last value.
fn key_values(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

#[derive(Debug, Clone, PartialEq)]
struct Latency([Option<f64>; 5]);

impl Latency {
    fn read(kv: &BTreeMap<String, String>, prefix: &str) -> Self {
        Self(["p50", "p90", "p99", "p999", "max"].map(|key| num(kv, &format!("{prefix}{key}_us"))))
    }

    fn md(&self) -> String {
        self.0.map(|v| opt(v, 0)).join(" | ")
    }

    fn json(&self) -> String {
        let [a, b, c, d, e] = self.0.map(json_num);
        format!(r#"{{"p50_us": {a}, "p90_us": {b}, "p99_us": {c}, "p999_us": {d}, "max_us": {e}}}"#)
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Pool {
    count: u64,
    scheduled: Latency,
    measured: Latency,
}

/// The answers of an open-loop run that took over 100 ms, and the allowance counters of the
/// client as it read them once a second during the load.
#[derive(Debug, Clone, PartialEq, Default)]
struct Lost {
    count: u64,
    /// The time each was sent, in microseconds since the epoch, and the microseconds it took;
    /// the first 1000 of them.
    requests: Vec<(u64, u64)>,
    /// The time in milliseconds since the epoch and the value of each counter then.
    samples: Vec<(u64, Vec<(String, i64)>)>,
}

impl Lost {
    /// The record of a run, or none for a record of an older client.
    fn read(kv: &BTreeMap<String, String>) -> Option<Lost> {
        let count = kv.get("lost_count")?.parse().ok()?;
        let entries = |key: &str| {
            kv.get(key)
                .map_or("", String::as_str)
                .split(';')
                .map(str::trim)
                .filter(|e| !e.is_empty())
        };
        let requests = entries("lost_requests")
            .filter_map(|e| {
                let (at, us) = e.split_once(':')?;
                Some((at.parse().ok()?, us.parse().ok()?))
            })
            .collect();
        let samples = entries("allowance_seconds")
            .filter_map(|e| {
                let mut words = e.split_whitespace();
                let at = words.next()?.parse().ok()?;
                let counters = words
                    .filter_map(|w| {
                        let (name, v) = w.split_once('=')?;
                        Some((name.to_string(), v.parse().ok()?))
                    })
                    .collect();
                Some((at, counters))
            })
            .collect();
        Some(Lost {
            count,
            requests,
            samples,
        })
    }

    /// The counters that rose from the last reading before a request was sent to the first one
    /// after its answer, or none when there is no reading to compare.
    fn rose_around(&self, at_us: u64, took_us: u64) -> Option<String> {
        let (sent, done) = (at_us / 1000, (at_us + took_us) / 1000);
        let before = self.samples.iter().rev().find(|(t, _)| *t <= sent);
        let before = before.or_else(|| self.samples.first())?;
        let after = self.samples.iter().find(|(t, _)| *t >= done);
        let after = after.or_else(|| self.samples.last())?;
        let rose: Vec<String> = after
            .1
            .iter()
            .filter_map(|(name, v)| {
                let (_, old) = before.1.iter().find(|(n, _)| n == name)?;
                (v > old).then(|| format!("{name} +{}", v - old))
            })
            .collect();
        Some(if rose.is_empty() {
            "none".to_string()
        } else {
            rose.join(", ")
        })
    }

    fn json(&self) -> String {
        let requests: Vec<String> = self
            .requests
            .iter()
            .map(|(at, us)| format!("[{at}, {us}]"))
            .collect();
        let samples: Vec<String> = self
            .samples
            .iter()
            .map(|(at, counters)| {
                let mut o = format!("{{\"ms\": {at}");
                for (name, v) in counters {
                    let _ = write!(o, ", {}: {v}", json_str(name));
                }
                o + "}"
            })
            .collect();
        format!(
            "{{\"count\": {}, \"requests\": [{}], \"allowance_seconds\": [{}]}}",
            self.count,
            requests.join(", "),
            samples.join(", ")
        )
    }
}

/// The most lost answers of a run the report lists; `bench.json` has the rest.
const LOST_LISTED: usize = 50;

/// The lost answers of the runs, each with its time beside the client's allowance counters.
fn lost_md(runs: &[Run]) -> String {
    let lossy: Vec<(&Run, &Lost)> = runs
        .iter()
        .filter_map(|r| Some((r, r.lost.as_ref().filter(|l| l.count > 0)?)))
        .collect();
    if lossy.is_empty() {
        return String::new();
    }
    let mut o = String::from(
        "\n## Lost answers\n\nAnswers of the open-loop runs that took over 100 ms. `sent at` counts from the first reading of the client's allowance counters in the run; they are read once a second, and the last column names those that rose from the reading before the request was sent to the one after its answer.\n\n| system | round | sent at s | took ms | client counters that rose |\n|---|---|---|---|---|\n",
    );
    for (r, lost) in lossy {
        let first_ms = lost.samples.first().map(|s| s.0);
        for &(at, us) in lost.requests.iter().take(LOST_LISTED) {
            let _ = writeln!(
                o,
                "| {} | {} | {} | {:.1} | {} |",
                r.system,
                r.round,
                opt(first_ms.map(|f| at as f64 / 1e6 - f as f64 / 1e3), 2),
                us as f64 / 1000.0,
                lost.rose_around(at, us)
                    .unwrap_or_else(|| "not read".into())
            );
        }
        let listed = lost.requests.len().min(LOST_LISTED) as u64;
        if lost.count > listed {
            let _ = writeln!(
                o,
                "| {} | {} | {} more | | |",
                r.system,
                r.round,
                lost.count - listed
            );
        }
    }
    o
}

/// One run: a system, a round, and what the client measured.
#[derive(Debug, Clone, PartialEq)]
struct Run {
    system: String,
    round: u32,
    rate: f64,
    seconds: f64,
    ceiling: f64,
    count: u64,
    bad: u64,
    failed: u64,
    p50_us: f64,
    p90_us: f64,
    p99_us: f64,
    p999_us: f64,
    max_us: f64,
    /// The p99 of the time `h2load` logged, without the lag behind the schedule that `p99_us` has.
    raw_p99_us: f64,
    measured: Latency,
    pool: Option<Pool>,
    lag_max_us: f64,
    /// The lag behind the schedule of the rate at the middle and at the 99th of 100 requests;
    /// unknown for a record of an older client.
    lag_p50_us: Option<f64>,
    lag_p99_us: Option<f64>,
    max_gap_us: f64,
    /// The seconds `h2load` says the run took.
    finished_s: Option<f64>,
    /// CPU ticks the server was busy in the run, and the ticks a second of its clock.
    busy_ticks: Option<f64>,
    hz: Option<f64>,
    idle_busy_ticks: Option<f64>,
    idle_seconds: f64,
    /// The ticks the server was busy in the closed-loop ceiling run and the requests it answered.
    ceiling_busy_ticks: Option<f64>,
    ceiling_requests: Option<f64>,
    /// The `*allowance_exceeded` counters of the client and of the server (a stafeto server has
    /// none to read), as `side.name` and the change in the run.
    ena: Vec<(String, i64)>,
    lost: Option<Lost>,
    /// What the wire carried in the run, from the counters of the NIC and of the interrupts the
    /// client read: `eth_client.<name>` and `eth_server.<name>` (the `ethtool -S` counters that
    /// changed; the stafeto server has none), `irq_client` and `irq_server` (the interrupts of the
    /// NIC from `/proc/interrupts`), `mtu_client` and `mtu_server`, and `tcp_client.<name>` and
    /// `tcp_server.<name>` (the change of the TCP counters of `nstat` in the open-loop run; the
    /// stack of the stafeto server counts none).
    wire: BTreeMap<String, f64>,
    /// The longest step of the switch thread of the stafeto server in the session, in
    /// microseconds, from its console; unknown for Linux and without a console.
    switch_max_us: Option<f64>,
    /// The overruns of the budget of the switch thread in the session (`net: cost o`, the last
    /// reading minus the first of the consoles) and the longest charged time of a sampled pass
    /// in microseconds (`net: split`, the CPU field): what marks a run `switch` (#969).
    switch_overruns: Option<u64>,
    switch_charged_us: Option<f64>,
    /// The CPU time of the switch thread for one answer sent in the session, in microseconds,
    /// from its console (`switch_thread_us`).
    switch_thread_us: Option<f64>,
    /// The CPUs the workers of nginx last ran on, and the percent of each CPU that was busy in
    /// the closed-loop and in the open-loop run; empty when the record has none.
    placement: String,
    ceiling_cpu_busy: String,
    open_cpu_busy: String,
    /// The percent of each CPU of the load generator that was busy in the closed-loop and in
    /// the open-loop run; empty when the record has none.
    client_ceiling_cpu_busy: String,
    client_open_cpu_busy: String,
}

/// The longest charged time of a pass of the switch thread, in microseconds, that a run may
/// show; and no overrun of its budget (decision of #969, 2026-12-18). The wall time of the
/// longest pass (`switch_max_us`) stays in the report for information: it holds the wait at
/// the level 1 after an overrun.
const SWITCH_CHARGED_LIMIT_US: f64 = 50.0;

/// The overruns of the budget of the switch thread a console shows: the last `net: cost o`.
fn switch_overruns(console: &str) -> Option<u64> {
    console
        .lines()
        .filter_map(|l| l.split_once("net: cost o ")?.1.trim().parse::<u64>().ok())
        .next_back()
}

/// The longest charged time of a sampled pass of the switch thread, in microseconds: the
/// largest CPU field of the lines `net: split WALL CPU FLAGS VALID` over the clock of
/// `init: cost at`.
fn switch_charged_us(console: &str) -> Option<f64> {
    let hz: f64 = console
        .lines()
        .filter_map(|l| {
            l.split_once("init: cost at ")?
                .1
                .split_once(" hz ")?
                .1
                .trim()
                .parse()
                .ok()
        })
        .next_back()?;
    let max = console
        .lines()
        .filter_map(|l| {
            let mut w = l.split_once("net: split ")?.1.split_whitespace();
            w.next()?;
            w.next()?.parse::<f64>().ok()
        })
        .fold(None, |m: Option<f64>, v| Some(m.map_or(v, |m| m.max(v))))?;
    (hz > 0.0).then(|| max / hz * 1e6)
}

/// The CPU microseconds the switch thread ran for each frame sent in the session, from the lines
/// `net: cost f HZ RX TX` and `net: cost ts RAN SYS` (the ticks of the thread by the count of the
/// kernel): the change between the first and the last record over the change of the frames sent.
/// An error when the records say the thread's time is not read afresh: two records in a row that
/// give the same `RAN` while the frames sent moved by `STALE_FRAMES` or more (this is how the cost
/// of 0.59 us an answer came from a value of an old snapshot, when the true cost was 1.80 us).
pub fn switch_thread_us(console: &str) -> Result<f64, String> {
    const STALE_FRAMES: u64 = 1000;
    let mut hz = 0.0;
    let mut sent = None;
    let mut points: Vec<(u64, u64)> = Vec::new();
    for l in console.lines() {
        if let Some(rest) = l
            .split_once("init: cost at ")
            .and_then(|x| x.1.split_once(" hz "))
        {
            hz = rest.1.trim().parse().unwrap_or(hz);
        } else if let Some(rest) = l.split_once("net: cost f ") {
            let w: Vec<u64> = rest
                .1
                .split_whitespace()
                .filter_map(|x| x.parse().ok())
                .collect();
            if w.len() == 3 {
                sent = Some(w[2]);
            }
        } else if let Some(rest) = l.split_once("net: cost ts ") {
            let ran = rest
                .1
                .split_whitespace()
                .next()
                .and_then(|x| x.parse().ok());
            if let (Some(tx), Some(ran)) = (sent, ran) {
                points.push((tx, ran));
            }
        }
    }
    for pair in points.windows(2) {
        if pair[1].1 == pair[0].1 && pair[1].0.saturating_sub(pair[0].0) >= STALE_FRAMES {
            return Err(format!(
                "the time of the switch thread stayed at {} ticks while {} frames were sent: the value is not read afresh",
                pair[0].1,
                pair[1].0 - pair[0].0
            ));
        }
    }
    let (first, last) = (
        points.first().ok_or("no `net: cost ts` record")?,
        points.last().unwrap(),
    );
    let frames = last.0.saturating_sub(first.0);
    if frames == 0 || hz <= 0.0 {
        return Err("no frames sent between the records, or no clock".into());
    }
    Ok(last.1.saturating_sub(first.1) as f64 / hz * 1e6 / frames as f64)
}

/// The longest step of the switch thread a console of the stafeto server shows: the largest third
/// number of the lines `net: cost s` (ticks of the clock) over the clock of `init: cost at`.
fn switch_max_us(console: &str) -> Option<f64> {
    let hz: f64 = console
        .lines()
        .filter_map(|l| {
            l.split_once("init: cost at ")?
                .1
                .split_once(" hz ")?
                .1
                .trim()
                .parse()
                .ok()
        })
        .next_back()?;
    let max = console
        .lines()
        .filter_map(|l| {
            let mut w = l.split_once("net: cost s ")?.1.split_whitespace();
            w.next()?;
            w.next()?;
            w.next()?.parse::<f64>().ok()
        })
        .fold(None, |m: Option<f64>, v| Some(m.map_or(v, |m| m.max(v))))?;
    (hz > 0.0).then(|| max / hz * 1e6)
}

fn num(kv: &BTreeMap<String, String>, key: &str) -> Option<f64> {
    kv.get(key).and_then(|v| v.parse().ok())
}

/// The run a record `run-<round>-<system>.txt` holds, or why it is no run.
fn parse_run(text: &str) -> Result<Run, String> {
    let kv = key_values(text);
    if let Some(said) = kv.get("h2load_says") {
        return Err(format!(
            "the load made no request; h2load says: {}",
            super::redact(said)
        ));
    }
    let need = |key: &str| num(&kv, key).ok_or_else(|| format!("the record has no {key}"));
    let system = kv
        .get("system")
        .filter(|s| matches!(s.as_str(), "stafeto" | "linux"))
        .ok_or("the record names no system")?
        .clone();
    let ena = kv
        .iter()
        .filter_map(|(k, v)| {
            let name = k
                .strip_prefix("ena_client.")
                .map(|n| format!("client.{n}"))
                .or_else(|| k.strip_prefix("ena_server.").map(|n| format!("server.{n}")))?;
            Some((name, v.parse().ok()?))
        })
        .collect();
    Ok(Run {
        system,
        round: need("round")? as u32,
        rate: need("rate")?,
        seconds: need("seconds")?,
        ceiling: need("ceiling")?,
        count: need("count")? as u64,
        bad: need("bad")? as u64,
        failed: (num(&kv, "failed").unwrap_or(0.0) + num(&kv, "errored").unwrap_or(0.0)) as u64,
        p50_us: need("p50_us")?,
        p90_us: need("p90_us")?,
        p99_us: need("p99_us")?,
        p999_us: need("p999_us")?,
        max_us: need("max_us")?,
        raw_p99_us: need("raw_p99_us")?,
        measured: Latency::read(&kv, "raw_"),
        pool: num(&kv, "pool_count").map(|n| Pool {
            count: n as u64,
            scheduled: Latency::read(&kv, "pool_"),
            measured: Latency::read(&kv, "pool_raw_"),
        }),
        lag_max_us: need("lag_max_us")?,
        lag_p50_us: num(&kv, "lag_p50_us"),
        lag_p99_us: num(&kv, "lag_p99_us"),
        max_gap_us: need("max_gap_us")?,
        finished_s: num(&kv, "finished_s"),
        busy_ticks: num(&kv, "busy_ticks"),
        hz: num(&kv, "hz").filter(|h| *h > 0.0),
        idle_busy_ticks: num(&kv, "idle_busy_ticks"),
        idle_seconds: num(&kv, "idle_seconds").unwrap_or(10.0),
        ceiling_busy_ticks: num(&kv, "ceiling_busy_ticks"),
        ceiling_requests: kv
            .get("ceiling_requests")
            .and_then(|v| v.split_whitespace().next()?.parse().ok()),
        ena,
        lost: Lost::read(&kv),
        wire: kv
            .iter()
            .filter(|(k, _)| {
                k.starts_with("eth_client.")
                    || k.starts_with("eth_server.")
                    || k.starts_with("irq_")
                    || k.starts_with("mtu_")
                    || k.starts_with("tcp_")
            })
            .filter_map(|(k, v)| Some((k.clone(), v.parse().ok()?)))
            .collect(),
        switch_max_us: None,
        switch_overruns: None,
        switch_charged_us: None,
        switch_thread_us: None,
        placement: kv.get("placement").cloned().unwrap_or_default(),
        ceiling_cpu_busy: kv.get("ceiling_cpu_busy").cloned().unwrap_or_default(),
        open_cpu_busy: kv.get("open_cpu_busy").cloned().unwrap_or_default(),
        client_ceiling_cpu_busy: kv
            .get("client_ceiling_cpu_busy")
            .cloned()
            .unwrap_or_default(),
        client_open_cpu_busy: kv.get("client_open_cpu_busy").cloned().unwrap_or_default(),
    })
}

impl Run {
    /// CPU microseconds the server spent on one answer (busy time on all CPUs),
    /// from the ticks of `/proc/stat`; unknown when the server gave no ticks or no answer came.
    fn cpu_us_per_answer(&self) -> Option<f64> {
        let (ticks, hz) = (self.busy_ticks?, self.hz?);
        (self.count > 0 && ticks >= 0.0).then(|| ticks / hz * 1e6 / self.count as f64)
    }

    /// The frames a side's NIC moved in `direction` (`rx` or `tx`) for one answer of the run: the
    /// sum of the queues' `queue_<n>_<direction>_cnt` of `ethtool -S` over the answers. `side` is
    /// `client` or `server`; unknown when the side has no counters.
    fn frames_per_answer(&self, side: &str, direction: &str) -> Option<f64> {
        let (head, tail) = (format!("eth_{side}.queue_"), format!("_{direction}_cnt"));
        let mut found = false;
        let sum: f64 = self
            .wire
            .iter()
            .filter(|(k, _)| k.starts_with(&head) && k.ends_with(&tail))
            .inspect(|_| found = true)
            .map(|(_, v)| *v)
            .sum();
        (found && self.count > 0).then(|| sum / self.count as f64)
    }

    /// CPU microseconds one answer cost in the closed-loop ceiling run (the server is busy all
    /// the time there, so this is the cost of an answer at the ceiling).
    fn ceiling_cpu_us_per_answer(&self) -> Option<f64> {
        let (ticks, hz, n) = (self.ceiling_busy_ticks?, self.hz?, self.ceiling_requests?);
        (n > 0.0 && ticks >= 0.0).then(|| ticks / hz * 1e6 / n)
    }

    /// The segments a side sent again, its retransmission timeouts and its tail loss probes in
    /// the open-loop run, as `r/t/p`; `-` when the side has no counters.
    fn tcp_recovery(&self, side: &str) -> String {
        let get = |name: &str| {
            let v = self.wire.get(&format!("tcp_{side}.{name}"));
            v.map_or_else(|| "-".into(), |v| format!("{v:.0}"))
        };
        let cells = [
            get("TcpRetransSegs"),
            get("TcpExtTCPTimeouts"),
            get("TcpExtTCPLossProbes"),
        ];
        if cells.iter().all(|c| c == "-") {
            return "-".into();
        }
        cells.join("/")
    }

    /// The interrupts of a side's NIC for one answer (`client` or `server`).
    fn irqs_per_answer(&self, side: &str) -> Option<f64> {
        let v = *self.wire.get(&format!("irq_{side}"))?;
        (self.count > 0).then(|| v / self.count as f64)
    }

    /// The share of one CPU the idle server used, in percent.
    fn idle_cpu_percent(&self) -> Option<f64> {
        let (ticks, hz) = (self.idle_busy_ticks?, self.hz?);
        Some(ticks / hz / self.idle_seconds * 100.0)
    }

    /// Why the run stays out of the medians: an answer that failed, a counter of the client's ENA
    /// that says an allowance was exceeded (the client is the one side both systems have; the
    /// counters of the Linux server are recorded and mark nothing), fewer than 95 % of the answers
    /// the rate asks for or `h2load` taking more than 105 % of the asked time (the schedule fell
    /// behind), a longest switch step over `SWITCH_MAX_LIMIT_US`, or a stall of the generator (the largest gap between two starts, less four intervals
    /// of the rate, above `STALL_US`).
    fn marks(&self) -> Vec<&'static str> {
        let mut m = Vec::new();
        if self.bad > 0 || self.failed > 0 {
            m.push("errors");
        }
        if self
            .ena
            .iter()
            .any(|(k, v)| k.starts_with("client.") && *v > 0)
        {
            m.push("throttled");
        }
        if (self.count as f64) < 0.95 * self.rate * self.seconds
            || self.finished_s.is_some_and(|f| f > 1.05 * self.seconds)
        {
            m.push("saturated");
        }
        if self.max_gap_us > self.generator_line() {
            m.push("generator");
        }
        if self.server_loss() {
            m.push("server loss");
        } else if self.missed_schedule() {
            m.push("schedule");
        }
        if self.switch_overruns.is_some_and(|n| n > 0)
            || self
                .switch_charged_us
                .is_some_and(|u| u > SWITCH_CHARGED_LIMIT_US)
        {
            m.push("switch");
        }
        m
    }

    fn generator_line(&self) -> f64 {
        STALL_US + 4e6 / self.rate
    }

    /// Whether the load generator did not send on the schedule of the rate: more than one request
    /// in 100 went out over `LAG_LIMIT_US` late. The server then did not get the asked load, and
    /// no latency from the send is shown.
    fn missed_schedule(&self) -> bool {
        self.lag_p99_us.is_some_and(|lag| lag > LAG_LIMIT_US)
    }

    /// Whether the run missed its schedule while the client sent tail loss probes. A request
    /// or an answer was lost, its connection waited for the probe, and the requests behind it
    /// left late. The latency from the schedule holds that wait and is shown.
    fn server_loss(&self) -> bool {
        let probes = self.wire.get("tcp_client.TcpExtTCPLossProbes");
        self.missed_schedule() && probes.is_some_and(|p| *p > 0.0)
    }

    /// Whether the latency from the schedule of the run is hidden.
    fn schedule_refused(&self) -> bool {
        self.missed_schedule() && !self.server_loss()
    }

    /// The latency from the actual send, in microseconds, unless the run missed its schedule.
    fn latency(&self) -> Option<[Option<f64>; 5]> {
        (!self.missed_schedule()).then_some(self.measured.0)
    }
}

/// The network baseline of each allowed type in Gbit/s, as `describe-instance-types` gives it
/// (`BaselineBandwidthInGbps`). EC2 lets an instance go above it for a time and may queue or
/// drop packets there.
const BASELINE_GBPS: [(&str, f64); 12] = [
    ("t4g.small", 0.128),
    ("t4g.nano", 0.032),
    ("c6g.medium", 0.5),
    ("c6g.large", 0.75),
    ("c6g.xlarge", 1.25),
    ("c6g.2xlarge", 2.5),
    ("c6g.4xlarge", 5.0),
    ("c6g.8xlarge", 12.0),
    ("c6gn.xlarge", 6.3),
    ("c6gn.2xlarge", 12.5),
    ("c6gn.4xlarge", 25.0),
    ("c7g.2xlarge", 3.75),
];

/// The bytes an answer takes on the wire beside its body: the HTTP response headers of nginx and
/// the Ethernet, IP and TCP headers of one frame, rounded down.
const ANSWER_HEAD_BYTES: f64 = 290.0;

/// The warnings about EC2's network allowance: a run in which an `*allowance_exceeded` counter
/// rose, a load above the baseline of the server's or the client's type, and lost answers that the
/// allowance does not explain. The load is the bits of the answers at the highest rate of the
/// runs, the closed-loop ceilings among them; for the lost answers of a run it is the rate of its
/// open loop.
fn allowance_warnings(meta: &Meta, runs: &[Run]) -> Vec<String> {
    let mut o = Vec::new();
    for r in runs {
        let rose: Vec<String> = r
            .ena
            .iter()
            .filter(|(_, v)| *v > 0)
            .map(|(k, v)| format!("{k} +{v}"))
            .collect();
        if !rose.is_empty() {
            o.push(format!(
                "{} round {}: allowance counters rose ({})",
                r.system,
                r.round,
                rose.join(", ")
            ));
        }
    }
    let baseline = [&meta.machine, &meta.client]
        .into_iter()
        .filter_map(|t| BASELINE_GBPS.iter().find(|(n, _)| n == t))
        .min_by(|a, b| a.1.total_cmp(&b.1));
    let bytes = meta.plan.get("bytes").and_then(|v| v.parse::<f64>().ok());
    let rate = runs
        .iter()
        .fold(0.0_f64, |m, r| m.max(r.rate).max(r.ceiling));
    if let (Some(&(ty, gbps)), Some(bytes)) = (baseline, bytes) {
        let load = rate * (bytes + ANSWER_HEAD_BYTES) * 8.0 / 1e9;
        if load > gbps {
            o.push(format!(
                "up to {rate:.0} answers a second of {bytes:.0} bytes are about {load:.1} Gbit/s, above the {gbps} Gbit/s baseline of {ty}: EC2 may hold traffic back"
            ));
        }
        for r in runs {
            let load = r.rate * (bytes + ANSWER_HEAD_BYTES) * 8.0 / 1e9;
            let count = r.lost.as_ref().map_or(0, |l| l.count);
            // Counters that were not read say nothing.
            let still = !r.ena.is_empty() && r.ena.iter().all(|(_, v)| *v == 0);
            if count == 0 || load >= gbps || !still {
                continue;
            }
            let sides = if r.ena.iter().any(|(k, _)| k.starts_with("server.")) {
                "no allowance counter of either side moved"
            } else {
                "no allowance counter of the client moved (those of a stafeto server are on its console, the `ena: eni` lines)"
            };
            o.push(format!(
                "{} round {}: {count} answers took over 100 ms at about {load:.2} Gbit/s, below the {gbps} Gbit/s baseline of {ty}, and {sides}",
                r.system, r.round
            ));
        }
    }
    o
}

/// The stall of the load generator that marks a run, in microseconds. The client is a single
/// vCPU shared by `h2load`, its 64 timers and the network interrupts, and on it the largest gap
/// between two starts of a clean run is 2.5 to 6.7 ms (the runs of 2026-12-17, all of which had
/// a logged p99 below 2.2 ms); the 0.5 ms of the Mac loopback marked every one of them. The runs
/// whose p50 and p99 were lifted by a stall had gaps of 12 to 21 ms, so the line sits at 10 ms.
const STALL_US: f64 = 10_000.0;

/// The lag of the 99th request in 100 behind the schedule above which the generator missed it:
/// one period of the timer `h2load` gives a connection (10 ms).
const LAG_LIMIT_US: f64 = 10_000.0;

/// The middle of the values (the mean of the two middle ones for an even number), `None` for none.
fn median(mut v: Vec<f64>) -> Option<f64> {
    v.sort_by(|a, b| a.total_cmp(b));
    match v.len() {
        0 => None,
        n if n % 2 == 1 => Some(v[n / 2]),
        n => Some((v[n / 2 - 1] + v[n / 2]) / 2.0),
    }
}

/// What the whole session says about its setting, from `plan.txt` and the arguments.
#[derive(Debug, Clone, Default)]
struct Meta {
    date: String,
    machine: String,
    /// A run with no Linux server (`--no-linux`).
    no_linux: bool,
    /// A run with no stafeto server (`--no-stafeto`).
    no_stafeto: bool,
    /// The type of the load generator and the cores of the servers (`--cores`).
    client: String,
    cores: Option<u32>,
    region: String,
    stafeto_image: String,
    linux_image: String,
    path: String,
    plan: BTreeMap<String, String>,
}

/// The runs of a system the medians are taken over: the unmarked ones, and all of them (the
/// flag is true) when every run of the system is marked, so the table is never empty.
fn median_pool<'a>(runs: &'a [Run], system: &str) -> (Vec<&'a Run>, bool) {
    let own: Vec<&Run> = runs.iter().filter(|r| r.system == system).collect();
    let clean: Vec<&Run> = own
        .iter()
        .copied()
        .filter(|r| r.marks().is_empty())
        .collect();
    if clean.is_empty() && !own.is_empty() {
        (own, true)
    } else {
        (clean, false)
    }
}

/// The median of one number over the runs of `median_pool`.
fn system_median(runs: &[Run], system: &str, f: impl Fn(&Run) -> Option<f64>) -> Option<f64> {
    median(
        median_pool(runs, system)
            .0
            .into_iter()
            .filter_map(f)
            .collect(),
    )
}

fn ms(us: f64) -> String {
    format!("{:.2}", us / 1000.0)
}

fn opt(v: Option<f64>, digits: usize) -> String {
    v.map_or("-".to_string(), |v| format!("{v:.digits$}"))
}

/// The median of one latency of the actual send (`at` of p50, p90, p99, p999, max) over the runs
/// of `median_pool` that kept their schedule, in microseconds.
fn latency_median(runs: &[Run], system: &str, at: usize) -> Option<f64> {
    system_median(runs, system, |r| r.latency()?[at])
}

/// Whether no run of `median_pool` of `system` kept its schedule.
fn latency_refused(runs: &[Run], system: &str) -> bool {
    let pool = median_pool(runs, system).0;
    !pool.is_empty() && pool.iter().all(|r| r.missed_schedule())
}

/// The ratio `a / b` as `1.23` or `-`.
fn ratio(a: Option<f64>, b: Option<f64>) -> String {
    match (a, b) {
        (Some(a), Some(b)) if b > 0.0 => format!("{:.2}", a / b),
        _ => "-".to_string(),
    }
}

fn pools(runs: &[Run]) -> impl Iterator<Item = (&str, &Pool)> {
    ["stafeto", "linux"].into_iter().filter_map(|system| {
        let latest = runs
            .iter()
            .filter(|r| r.system == system)
            .max_by_key(|r| r.round)?;
        Some((system, latest.pool.as_ref()?))
    })
}

/// The Markdown of a session: the setting, the table of every run in the order the runs were made,
/// and the medians of the unmarked ones with the ratio of stafeto to Linux.
fn report_md(meta: &Meta, runs: &[Run]) -> String {
    let get = |k: &str| meta.plan.get(k).cloned().unwrap_or_else(|| "-".into());
    let mut o = String::new();
    let _ = writeln!(o, "# AWS bench, {}\n", meta.date);
    let alone = meta.no_linux || meta.no_stafeto;
    let systems: &[&str] = if meta.no_linux {
        &["stafeto"]
    } else if meta.no_stafeto {
        &["linux"]
    } else {
        &["stafeto", "linux"]
    };
    if meta.no_linux {
        let _ = writeln!(
            o,
            "Machines: a {} with stafeto and the load generator in {}, one subnet, one cluster placement group. No Linux server ran: no comparison was made.",
            meta.machine, meta.region
        );
    } else if meta.no_stafeto {
        let _ = writeln!(
            o,
            "Machines: a {} with Linux and the load generator in {}, one subnet, one cluster placement group. No stafeto server ran: no comparison was made. The Linux server serves the page of `--page-file`.",
            meta.machine, meta.region
        );
    } else {
        let _ = writeln!(
            o,
            "Machines: three {} in {}, one subnet, one cluster placement group: the client, the stafeto server and the Linux server.",
            meta.machine, meta.region
        );
    }
    if let Some(n) = meta.cores {
        let _ = writeln!(
            o,
            "{} {n} core(s) of one thread each; the load generator is a {} with {} threads of h2load.",
            if alone {
                "The server runs"
            } else {
                "Both servers run"
            },
            meta.client,
            get("threads")
        );
    }
    if meta.no_stafeto {
        o.push('\n');
    } else {
        let _ = writeln!(o, "\n- stafeto image: {}", meta.stafeto_image);
    }
    if !meta.no_linux {
        let _ = writeln!(
            o,
            "- Linux image: {}, {}, kernel {}, {} CPU(s)",
            meta.linux_image,
            get("linux_nginx"),
            get("linux_kernel"),
            get("linux_cpus")
        );
        let _ = writeln!(o, "- Linux nginx settings: {}", get("linux_settings"));
    }
    if !meta.no_stafeto {
        let _ = writeln!(o, "- stafeto CPUs: {}", get("stafeto_cpus"));
    }
    let _ = writeln!(
        o,
        "- load: {}, client kernel {}, HTTP/1.1, {} connections",
        get("h2load"),
        get("client_kernel"),
        get("connections")
    );
    let _ = writeln!(
        o,
        "- page: `{}`, {} bytes, SHA-256 {}{}",
        meta.path,
        get("bytes"),
        get("sha256"),
        if alone { "" } else { " on both servers" }
    );
    let share = match get("share").as_str() {
        "given" => "given by --rate".to_string(),
        share if alone => format!("{share} % of the ceiling"),
        share => format!("{share} % of the lower ceiling"),
    };
    if alone {
        let _ = writeln!(
            o,
            "- open-loop rate: {} requests a second ({}, {} s a run); ceiling of the calibration: {}\n",
            get("rate"),
            share,
            get("seconds"),
            get(if meta.no_stafeto {
                "ceiling_linux"
            } else {
                "ceiling_stafeto"
            })
        );
    } else {
        let _ = writeln!(
            o,
            "- open-loop rate: {} requests a second ({}, {} s a run); ceilings of the calibration: stafeto {}, Linux {}\n",
            get("rate"),
            share,
            get("seconds"),
            get("ceiling_stafeto"),
            get("ceiling_linux")
        );
    }
    let _ = writeln!(
        o,
        "| round | system | ceiling req/s | answers | p50 ms | p90 ms | p99 ms | p99.9 ms | max ms | behind p50 ms | behind p99 ms | behind max ms | client TCP r/t/p | server TCP r/t/p | CPU us/answer | idle CPU % | ceiling CPU us/answer | switch thread us/answer | marks |"
    );
    let _ = writeln!(
        o,
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"
    );
    let shown = |r: &Run, at: usize| match r.latency() {
        Some(latency) => latency[at].map_or("-".into(), ms),
        None => "refused".to_string(),
    };
    for r in runs {
        let _ = writeln!(
            o,
            "| {} | {} | {:.0} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.round,
            r.system,
            r.ceiling,
            r.count,
            shown(r, 0),
            shown(r, 1),
            shown(r, 2),
            shown(r, 3),
            shown(r, 4),
            r.lag_p50_us.map_or("-".into(), ms),
            r.lag_p99_us.map_or("-".into(), ms),
            ms(r.lag_max_us),
            r.tcp_recovery("client"),
            r.tcp_recovery("server"),
            opt(r.cpu_us_per_answer(), 1),
            opt(r.idle_cpu_percent(), 2),
            opt(r.ceiling_cpu_us_per_answer(), 1),
            opt(r.switch_thread_us, 2),
            r.marks().join(", ")
        );
    }
    if runs.iter().any(|r| !r.placement.is_empty()) {
        o.push_str("\nThe placement behind each number: the CPU each worker of nginx last ran on (on stafeto, of both servers of the image, nginx and nginx-fast, whichever is measured), and the busy percent of each CPU (CPU 0 first). The network service of stafeto and its switch run on CPU 0; its other services on CPUs 0 and 1.\n\n| round | system | ceiling req/s | p99 ms | workers on CPUs | CPU busy %, ceiling run | CPU busy %, open run |\n|---|---|---|---|---|---|---|\n");
        let dash = |s: &str| {
            if s.is_empty() {
                "-".to_string()
            } else {
                s.to_string()
            }
        };
        for r in runs {
            let _ = writeln!(
                o,
                "| {} | {} | {:.0} | {} | {} | {} | {} |",
                r.round,
                r.system,
                r.ceiling,
                shown(r, 2),
                dash(&r.placement),
                dash(&r.ceiling_cpu_busy),
                dash(&r.open_cpu_busy),
            );
        }
    }
    if runs.iter().any(|r| !r.client_ceiling_cpu_busy.is_empty()) {
        let _ = writeln!(
            o,
            "\nThe load generator ({} CPU(s)): the busy percent of each of its CPUs, user, system, interrupts and steal (CPU 0 first).\n\n| round | system | CPU busy %, ceiling run | CPU busy %, open run |\n|---|---|---|---|",
            get("client_cpus")
        );
        for r in runs {
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} |",
                r.round, r.system, r.client_ceiling_cpu_busy, r.client_open_cpu_busy
            );
        }
    }
    let spread = |sys: &str, f: fn(&Run) -> f64| {
        let mut v: Vec<f64> = median_pool(runs, sys).0.iter().map(|r| f(r)).collect();
        v.sort_by(f64::total_cmp);
        match (v.first(), v.last()) {
            (Some(a), Some(b)) => Some((*a, *b)),
            _ => None,
        }
    };
    o.push_str("\nSpread over the runs of the medians (least to most):\n\n| system | ceiling req/s | p99 ms |\n|---|---|---|\n");
    for &sys in systems {
        let ceiling =
            spread(sys, |r| r.ceiling).map_or("-".into(), |(a, b)| format!("{a:.0} to {b:.0}"));
        let mut kept: Vec<f64> = median_pool(runs, sys)
            .0
            .iter()
            .filter_map(|r| r.latency()?[2])
            .collect();
        kept.sort_by(f64::total_cmp);
        let p99 = match (kept.first(), kept.last()) {
            (Some(a), Some(b)) => format!("{} to {}", ms(*a), ms(*b)),
            _ if latency_refused(runs, sys) => "refused".into(),
            _ => "-".into(),
        };
        let _ = writeln!(o, "| {sys} | {ceiling} | {p99} |");
    }
    o.push_str("\nLatency in microseconds (nearest rank). System pools include marked runs. A gap strictly above the line marks the generator. A dash means unavailable.\n\n| system | round | clock | p50 | p90 | p99 | p99.9 | max | longest start gap | generator line |\n|---|---|---|---|---|---|---|---|---|---|\n");
    let refused = ["refused"; 5].join(" | ");
    for r in runs {
        let scheduled = Latency([r.p50_us, r.p90_us, r.p99_us, r.p999_us, r.max_us].map(Some));
        let cells = |latency: &Latency, hidden: bool| {
            if hidden {
                refused.clone()
            } else {
                latency.md()
            }
        };
        let _ = writeln!(
            o,
            "| {} | {} | scheduled | {} | {} | {:.3} |",
            r.system,
            r.round,
            cells(&scheduled, r.schedule_refused()),
            r.max_gap_us,
            r.generator_line()
        );
        let _ = writeln!(
            o,
            "| {} | {} | measured | {} | - | - |",
            r.system,
            r.round,
            cells(&r.measured, r.missed_schedule())
        );
    }
    for (system, p) in pools(runs) {
        // The pool holds the requests of every run, so one run off the schedule spoils it.
        let mut of_system = runs.iter().filter(|r| r.system == system);
        let missed = of_system.clone().any(Run::missed_schedule);
        let unscheduled = of_system.any(Run::schedule_refused);
        for (clock, latency, hidden) in [
            ("scheduled", &p.scheduled, unscheduled),
            ("measured", &p.measured, missed),
        ] {
            let cells = if hidden {
                refused.clone()
            } else {
                latency.md()
            };
            let _ = writeln!(
                o,
                "| {system} | pool ({}) | {clock} | {cells} | - | - |",
                p.count
            );
        }
    }
    let _ = writeln!(
        o,
        "\nWhat the wire carried for one answer in the open-loop run, from the counters of the NICs (`ethtool -S` queue counts and the interrupts of `/proc/interrupts`); the stafeto server has none, its numbers are the client's and its own counters on its console:\n"
    );
    let _ = writeln!(
        o,
        "| round | system | client frames rx | client frames tx | server frames rx | server frames tx | client irq | server irq | MTU client | MTU server |"
    );
    let _ = writeln!(o, "|---|---|---|---|---|---|---|---|---|---|");
    for r in runs {
        let mtu = |k: &str| r.wire.get(k).map_or("-".into(), |v| format!("{v:.0}"));
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.round,
            r.system,
            opt(r.frames_per_answer("client", "rx"), 2),
            opt(r.frames_per_answer("client", "tx"), 2),
            opt(r.frames_per_answer("server", "rx"), 2),
            opt(r.frames_per_answer("server", "tx"), 2),
            opt(r.irqs_per_answer("client"), 2),
            opt(r.irqs_per_answer("server"), 2),
            mtu("mtu_client"),
            mtu("mtu_server"),
        );
    }
    let all_marked: Vec<&str> = ["stafeto", "linux"]
        .into_iter()
        .filter(|s| median_pool(runs, s).1)
        .collect();
    let _ = writeln!(o, "\nMedians of the runs without marks:\n");
    if !all_marked.is_empty() {
        let _ = writeln!(
            o,
            "Every run of {} is marked, so its medians are over all its runs, marks included.\n",
            all_marked.join(" and ")
        );
    }
    let _ = writeln!(
        o,
        "| system | runs | ceiling req/s | p50 ms | p99 ms | p99.9 ms | CPU us/answer |"
    );
    let _ = writeln!(o, "|---|---|---|---|---|---|---|");
    let med = |sys: &str, f: fn(&Run) -> Option<f64>| system_median(runs, sys, f);
    for &sys in systems {
        let n = median_pool(runs, sys).0.len();
        let latency = |at: usize| match latency_median(runs, sys, at) {
            _ if latency_refused(runs, sys) => "refused".to_string(),
            us => opt(us.map(|us| us / 1000.0), 2),
        };
        let _ = writeln!(
            o,
            "| {sys} | {n} | {} | {} | {} | {} | {} |",
            opt(med(sys, |r| Some(r.ceiling)), 0),
            latency(0),
            latency(2),
            latency(3),
            opt(med(sys, Run::cpu_us_per_answer), 1),
        );
    }
    if !alone {
        let _ = writeln!(
            o,
            "| stafeto over linux | | {} | {} | {} | {} | {} |",
            ratio(
                med("stafeto", |r| Some(r.ceiling)),
                med("linux", |r| Some(r.ceiling))
            ),
            ratio(
                latency_median(runs, "stafeto", 0),
                latency_median(runs, "linux", 0)
            ),
            ratio(
                latency_median(runs, "stafeto", 2),
                latency_median(runs, "linux", 2)
            ),
            ratio(
                latency_median(runs, "stafeto", 3),
                latency_median(runs, "linux", 3)
            ),
            ratio(
                med("stafeto", Run::cpu_us_per_answer),
                med("linux", Run::cpu_us_per_answer)
            ),
        );
    }
    let _ = writeln!(
        o,
        "\nLatency is the time `h2load` logged from the actual send; `behind` is how late after its time on the schedule of the rate a request was sent. A run whose generator sent more than one request in 100 over 10 ms late missed its schedule: the server did not get the asked load, the run is marked `schedule` and none of its latencies are shown; with tail loss probes of the client in the run it is marked `server loss` instead and its latency from the schedule is shown. The TCP columns are the segments a side sent again, its retransmission timeouts and its tail loss probes in the open-loop run (`nstat`); the stafeto server counts none. Marks: `errors` (a failed or non-2xx answer), `throttled` (an `*allowance_exceeded` counter of the client's ENA grew), `saturated` (fewer than 95 % of the asked answers, or `h2load` took more than 105 % of the asked time), `generator` (the load generator stalled), `schedule` (it missed its schedule). A marked run is in the table and out of the medians (unless every run of a system is marked: its medians are then over all its runs, and a line says so). Only the bodies of the two servers are compared by SHA-256; their headers differ. The counters of the ENA of the Linux server are in the JSON and mark nothing; the stafeto server has no `ethtool`."
    );
    o
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn json_num(v: Option<f64>) -> String {
    v.map_or("null".to_string(), |v| format!("{v}"))
}

/// The JSON of a session: the setting and every run with its marks and its derived numbers.
fn report_json(meta: &Meta, runs: &[Run]) -> String {
    let mut o = String::from("{\n");
    let _ = writeln!(o, "  \"date\": {},", json_str(&meta.date));
    let _ = writeln!(o, "  \"machine\": {},", json_str(&meta.machine));
    let _ = writeln!(o, "  \"region\": {},", json_str(&meta.region));
    let _ = writeln!(o, "  \"stafeto_image\": {},", json_str(&meta.stafeto_image));
    let _ = writeln!(o, "  \"linux_image\": {},", json_str(&meta.linux_image));
    let _ = writeln!(o, "  \"path\": {},", json_str(&meta.path));
    o.push_str("  \"plan\": {");
    let plan: Vec<String> = meta
        .plan
        .iter()
        .map(|(k, v)| format!("{}: {}", json_str(k), json_str(v)))
        .collect();
    o.push_str(&plan.join(", "));
    o.push_str("},\n  \"percentile_method\": \"nearest-rank\",\n  \"pooled_all_runs\": {");
    let pooled: Vec<_> = pools(runs)
        .map(|(sys, p)| {
            let mut of_system = runs.iter().filter(|r| r.system == sys);
            let missed = of_system.clone().any(Run::missed_schedule);
            let unscheduled = of_system.any(Run::schedule_refused);
            let shown = |latency: &Latency, hidden: bool| {
                if hidden {
                    "null".to_string()
                } else {
                    latency.json()
                }
            };
            format!(
                r#""{sys}": {{"count": {}, "scheduled": {}, "measured": {}}}"#,
                p.count,
                shown(&p.scheduled, unscheduled),
                shown(&p.measured, missed)
            )
        })
        .collect();
    o.push_str(&pooled.join(", "));
    o.push_str("},\n  \"runs\": [\n");
    let rows: Vec<String> = runs
        .iter()
        .map(|r| {
            let marks: Vec<String> = r.marks().iter().map(|m| json_str(m)).collect();
            let ena: Vec<String> = r
                .ena
                .iter()
                .map(|(k, v)| format!("{}: {v}", json_str(k)))
                .collect();
            let wire: Vec<String> = r
                .wire
                .iter()
                .map(|(k, v)| format!("{}: {v}", json_str(k)))
                .collect();
            let kept = |us: f64| json_num((!r.schedule_refused()).then_some(us));
            format!(
                "    {{\"system\": {}, \"round\": {}, \"rate\": {}, \"seconds\": {}, \"ceiling\": {}, \"answers\": {}, \"errors\": {}, \"p50_us\": {}, \"p90_us\": {}, \"p99_us\": {}, \"p999_us\": {}, \"max_us\": {}, \"raw_p99_us\": {}, \"lag_p50_us\": {}, \"lag_p99_us\": {}, \"lag_max_us\": {}, \"max_gap_us\": {}, \"generator_line_us\": {}, \"measured\": {}, \"cpu_us_per_answer\": {}, \"idle_cpu_percent\": {}, \"switch_max_us\": {}, \"switch_thread_us\": {}, \"client_ceiling_cpu_busy\": {}, \"client_open_cpu_busy\": {}, \"ena\": {{{}}}, \"lost\": {}, \"wire\": {{{}}}, \"marks\": [{}]}}",
                json_str(&r.system),
                r.round,
                r.rate,
                r.seconds,
                r.ceiling,
                r.count,
                r.bad + r.failed,
                kept(r.p50_us),
                kept(r.p90_us),
                kept(r.p99_us),
                kept(r.p999_us),
                kept(r.max_us),
                json_num((!r.missed_schedule()).then_some(r.raw_p99_us)),
                json_num(r.lag_p50_us),
                json_num(r.lag_p99_us),
                r.lag_max_us,
                r.max_gap_us,
                r.generator_line(),
                r.latency()
                    .map_or("null".to_string(), |_| r.measured.json()),
                json_num(r.cpu_us_per_answer()),
                json_num(r.idle_cpu_percent()),
                json_num(r.switch_max_us),
                json_num(r.switch_thread_us),
                json_str(&r.client_ceiling_cpu_busy),
                json_str(&r.client_open_cpu_busy),
                ena.join(", "),
                r.lost.as_ref().map_or("null".to_string(), Lost::json),
                wire.join(", "),
                marks.join(", ")
            )
        })
        .collect();
    o.push_str(&rows.join(",\n"));
    o.push_str("\n  ]\n}\n");
    o
}

fn diagnostic_report(records: &BTreeMap<String, Vec<u8>>) -> (String, String) {
    let mut md = String::from(
        "# Diagnostic latency (stafeto)\n\nClosed loop: measured microseconds, nearest rank. No send schedule or generator threshold. Missing request logs leave only the h2load summary in the record.\n\n| port | connections | requests | p50 | p90 | p99 | p99.9 | max | longest start gap | record |\n|---|---|---|---|---|---|---|---|---|---|\n",
    );
    let mut rows = Vec::new();
    for (file, data) in records {
        if !file.starts_with("diag-") || !file.contains("-c") {
            continue;
        }
        let text = String::from_utf8_lossy(data);
        let Some((port, conns)) = text
            .lines()
            .next()
            .and_then(|s| s.strip_prefix("port="))
            .and_then(|s| s.split_once(" connections="))
        else {
            continue;
        };
        let (Ok(port), Ok(conns)) = (port.parse::<u16>(), conns.parse::<u32>()) else {
            continue;
        };
        let kv = key_values(&text);
        let latency = Latency::read(&kv, "raw_");
        let count = num(&kv, "count");
        let gap = num(&kv, "max_gap_us");
        let reason = if latency.0[0].is_none() {
            "\"no per-request log; see h2load summary\""
        } else {
            "null"
        };
        let _ = writeln!(
            md,
            "| {port} | {conns} | {} | {} | {} | {file} |",
            opt(count, 0),
            latency.md(),
            opt(gap, 0)
        );
        rows.push(format!(r#"{{"system":"stafeto","port":{port},"connections":{conns},"answers":{},"measured":{},"scheduled":null,"max_gap_us":{},"generator_line_us":null,"reason":{},"record":{}}}"#, json_num(count), latency.json(), json_num(gap), reason, json_str(file)));
    }
    let json = format!(
        "{{\"mode\":\"closed-loop diagnostic\",\"percentile_method\":\"nearest-rank\",\"runs\":[{}]}}\n",
        rows.join(",")
    );
    (md, json)
}

/// The runs and the plan among the records of a console: the plan has the key `rate`, a run is
/// named `run-<round>-<system>.txt`. A record that is no run is named in the second part.
fn collect(recs: &BTreeMap<String, Vec<u8>>) -> (BTreeMap<String, String>, Vec<Run>, Vec<String>) {
    let mut plan = BTreeMap::new();
    let mut runs = Vec::new();
    let mut bad = Vec::new();
    for (name, bytes) in recs {
        let text = String::from_utf8_lossy(bytes);
        if name == "plan.txt" {
            plan = key_values(&text);
        } else if name.starts_with("run-") {
            match parse_run(&text) {
                Ok(r) => runs.push(r),
                Err(e) => bad.push(format!("{name}: {e}")),
            }
        }
    }
    // The tool prints runs in the order they were made: odd rounds begin with stafeto, even
    // rounds with Linux.
    runs.sort_by_key(|r| (r.round, (r.round % 2 == 1) == (r.system != "stafeto")));
    (plan, runs, bad)
}

/// The runs that brought nothing, with the reason of each, for the report.
fn empty_runs_md(bad: &[String]) -> String {
    let mut o = String::new();
    if !bad.is_empty() {
        o.push_str("\nRuns that brought no result:\n\n");
        for b in bad {
            let _ = writeln!(o, "- {b}");
        }
    }
    o
}

/// The request after a minute with no load (`idle.txt`): the line of the report, and whether the
/// server under test answered 200 (stafeto; Linux when it ran alone). `None` when the record did
/// not come.
fn idle_request(recs: &BTreeMap<String, Vec<u8>>) -> Option<(String, bool)> {
    let kv = key_values(&String::from_utf8_lossy(recs.get("idle.txt")?));
    let answer = |system: &str| {
        let text = kv.get(system)?;
        let (code, seconds) = text.split_once(' ')?;
        let ms = seconds.parse::<f64>().ok()? * 1000.0;
        Some((code.to_string(), format!("{code} in {ms:.1} ms")))
    };
    let stafeto = answer("stafeto");
    let linux = answer("linux");
    let ok = stafeto
        .as_ref()
        .or(linux.as_ref().filter(|_| !kv.contains_key("stafeto")))
        .is_some_and(|(code, _)| code == "200");
    let said = |a: Option<(String, String)>| a.map_or("nothing".to_string(), |a| a.1);
    let line = format!(
        "\nOne request after {} s with no load: stafeto answered {}, Linux {}.\n",
        kv.get("idle_seconds").map_or("-", String::as_str),
        said(stafeto),
        said(linux)
    );
    Some((line, ok))
}

// ---- the command --------------------------------------------------------------------------------

/// The address `host` of the network the subnet's block names: `a.b.c.<host>`.
fn host_in(cidr: &str, host: u8) -> Result<String, String> {
    let base = neighbour_address(cidr)?;
    let head = base.rsplit_once('.').map_or("", |(h, _)| h);
    Ok(format!("{head}.{host}"))
}

/// The name of an image: the stafeto image's own, or Amazon's.
fn image_name(ami: &str) -> String {
    aws(&[
        "ec2",
        "describe-images",
        "--image-ids",
        ami,
        "--query",
        "Images[0].Name",
    ])
    .unwrap_or_else(|_| "unknown".into())
}

/// The cluster placement group of the session: made, tagged and journaled; its id is the
/// journal's, its name has the session in it.
fn placement_group(s: &Session) -> Result<String, String> {
    if s.live().iter().any(|(k, _)| *k == Kind::Placement) {
        return Ok(format!("stafeto-bench-{}", s.id));
    }
    let name = format!("stafeto-bench-{}", s.id);
    s.note("intent", Kind::Placement, &name)?;
    let mut args: Vec<String> = [
        "ec2",
        "create-placement-group",
        "--group-name",
        &name,
        "--strategy",
        "cluster",
    ]
    .map(String::from)
    .to_vec();
    args.extend(s.tag_spec(&["placement-group"]));
    args.extend(["--query", "PlacementGroup.GroupId"].map(String::from));
    let id = aws_s(&args)?;
    s.note("created", Kind::Placement, &id)?;
    Ok(name)
}

/// A path the scripts can take into a URL and a file name: `/` and then letters, digits and
/// `. _ - /`.
fn valid_path(p: &str) -> bool {
    p.starts_with('/')
        && p.len() > 1
        && !p.contains("..")
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
}

/// The unstripped files of the programs of the image of the profile, by the name of the record's
/// program: the linker's files of the services (`target/<triple>/release/<package>`), and the
/// POSIX program the worker is (`nginx-fast`) with the library it loads.
fn profile_elfs() -> Vec<(String, PathBuf)> {
    let target = crate::target_dir();
    let mut out: Vec<(String, PathBuf)> = crate::aws_programs()
        .iter()
        .map(|p| {
            (
                p.0.to_owned(),
                crate::cargo_output(&target, crate::PROGRAM_TARGET, crate::BOOT_PROFILE, p.1),
            )
        })
        .filter(|(_, path)| path.is_file())
        .collect();
    let fast = target.join("libc-so").join("programs").join("nginx-fast");
    if fast.is_file() {
        out.push(("nginx-fast".to_owned(), fast));
        // The shared library of the POSIX programs: linked at its own address (0x4000000), clear
        // of the program's.
        let libc = target.join("libc-so").join("libc.so");
        if libc.is_file() {
            out.push(("nginx-fast+libc.so".to_owned(), libc));
        }
    }
    out
}

/// The program the POSIX processes the init report does not name are read as: the worker of
/// nginx-fast is the only one of them that runs while the ceiling is measured.
const PROFILE_UNNAMED: &str = "nginx-fast";

/// The profile of the record the capture program put on the console of the stafeto server: the
/// flat profile of each image, from the unstripped files of the programs, with the serials the
/// init report names. Written to `profile.txt` in `out` and returned.
fn profile_report(out: &Path, record: &[u8], consoles: &str) -> Result<String, String> {
    let elfs = profile_elfs();
    if elfs.is_empty() {
        return Err("no unstripped file of a program of the image is built".into());
    }
    let mut images = Vec::new();
    for (name, path) in &elfs {
        match crate::pc_profile::symbols_of(name, path) {
            Ok(s) => images.push(s),
            Err(e) => eprintln!("bench: no symbols of {name}: {e}"),
        }
    }
    let text = crate::pc_profile::profile_record(
        record,
        consoles,
        &images,
        &BTreeMap::new(),
        Some(PROFILE_UNNAMED),
        25,
    )?;
    let text = format!(
        "images read: {}\nserials of POSIX processes (no name from init) are read as {PROFILE_UNNAMED}\n{text}",
        images
            .iter()
            .map(|i| i.image.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    );
    std::fs::write(out.join("profile.txt"), &text).map_err(|e| e.to_string())?;
    Ok(text)
}

struct SizeRun {
    path: String,
    bytes: &'static [u8],
    datafs: bool,
}

impl SizeRun {
    fn prep(&self) -> String {
        let root = if self.datafs {
            "/data/bench"
        } else {
            "/etc/nginx/bench"
        };
        let copy = if self.datafs {
            format!(
                "mkdir -p {root}\ncp /etc/nginx/bench{0} {root}{0}\n",
                self.path
            )
        } else {
            String::new()
        };
        format!(
            r#"set -e
{copy}c=/etc/nginx/nginx-fast-try.conf
sed 's#root /www;#root {root};#' "$c" > /tmp/bench.conf
grep -F 'root {root};' /tmp/bench.conf
cat /tmp/bench.conf > "$c"
kill "$(cat /var/run/nginx-fast.pid)"
sleep 12
ls -l {root}{path}
"#,
            path = self.path
        )
    }

    fn gate(&self) -> String {
        let digest = crate::layer_seal::hex(&Sha256::digest(self.bytes).into());
        format!(
            "[ \"$(stat -c %s /tmp/page.stafeto)\" = {} ] && [ \"$SA\" = {digest} ] || fail 'wrong benchmark fixture'\n",
            self.bytes.len()
        )
    }
}

fn sizes(args: &[String]) -> Result<Vec<SizeRun>, String> {
    let datafs = args.iter().any(|x| x == "--datafs");
    if !args.iter().any(|x| x == "--sizes") {
        return if datafs {
            Err("--datafs requires --sizes".into())
        } else {
            Ok(Vec::new())
        };
    }
    if args.iter().any(|a| {
        matches!(
            a.as_str(),
            "--path" | "--stafeto-prep-file" | "--diag" | "--profile" | "--trace" | "--trace-half"
        )
    }) || flag(args, "--stafeto-port").is_some_and(|v| v != "8080")
    {
        return Err(
            "--sizes requires the standard fast worker on port 8080 and its own preparation".into(),
        );
    }
    let mut runs = Vec::new();
    for size in flag(args, "--sizes").ok_or("missing size list")?.split(',') {
        let path = format!("/{size}.bin");
        let (_, bytes) = crate::rootfs::bench_files()
            .into_iter()
            .find(|(p, _)| *p == format!("/etc/nginx/bench{path}"))
            .ok_or_else(|| format!("unknown size {size:?}"))?;
        if runs.iter().any(|r: &SizeRun| r.path == path) {
            return Err(format!("duplicate size {size}"));
        }
        runs.push(SizeRun {
            path,
            bytes,
            datafs,
        });
    }
    Ok(runs)
}

pub(super) fn run(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--latency") {
        return super::latency::run(args);
    }
    let runs = sizes(args)?;
    if runs.is_empty() {
        return run_pair(args, None, flag(args, "--session"));
    }
    let base = Session::open(flag(args, "--session"))?;
    for size in runs {
        let arm = if size.datafs { 2 } else { 1 };
        let id = format!("{}-{arm}-{}", base.id, size.bytes.len() / 1024);
        if aws_dir().join(&id).exists() {
            return Err(format!("session {id} exists; use a fresh --session"));
        }
        println!("bench: {} session {id}", size.path);
        run_pair(args, Some(&size), Some(id))?;
    }
    Ok(())
}

fn run_pair(
    args: &[String],
    size: Option<&SizeRun>,
    session: Option<String>,
) -> Result<(), String> {
    let half = args.iter().any(|a| a == "--trace-half");
    let timeline = half || args.iter().any(|a| a == "--trace");
    if half && args.iter().any(|a| a == "--trace") {
        return Err("choose one trace phase".into());
    }
    if timeline
        && args
            .iter()
            .any(|a| matches!(a.as_str(), "--profile" | "--diag"))
    {
        return Err("trace capture takes a separate run".into());
    }
    let no_stafeto = args.iter().any(|a| a == "--no-stafeto");
    let page = match (no_stafeto, flag(args, "--page-file")) {
        (false, None) => None,
        (false, Some(_)) => return Err("--page-file goes with --no-stafeto".into()),
        (true, None) => return Err("--no-stafeto needs --page-file, the page to serve".into()),
        (true, Some(f)) => Some(packed(
            &std::fs::read(&f).map_err(|e| format!("{f}: {e}"))?,
        )?),
    };
    let stafeto_ami = match flag(args, "--stafeto-ami") {
        Some(a) if !no_stafeto => a,
        Some(_) => return Err("--no-stafeto starts no image: leave --stafeto-ami out".into()),
        None if no_stafeto => String::new(),
        None => return Err("bench needs --stafeto-ami".into()),
    };
    let ty = flag(args, "--type").unwrap_or_else(|| BENCH_TYPE.into());
    let client_ty = flag(args, "--client-type").unwrap_or_else(|| ty.clone());
    let number = |name: &str, default: u64, lo: u64, hi: u64| -> Result<u64, String> {
        match flag(args, name) {
            None => Ok(default),
            Some(v) => v
                .parse::<u64>()
                .ok()
                .filter(|n| (lo..=hi).contains(n))
                .ok_or(format!("{name} takes a whole number from {lo} to {hi}")),
        }
    };
    let rounds = number("--rounds", 5, 1, 10)? as u32;
    let seconds = number("--seconds", 30, 10, 120)? as u32;
    let connections = number("--connections", u64::from(CONNECTIONS), 1, 1024)? as u32;
    let lifetime = number("--lifetime-hours", BENCH_LIFETIME_HOURS, 1, 12)?;
    let stafeto_port = number(
        "--stafeto-port",
        if size.is_some() { 8080 } else { 80 },
        1,
        65535,
    )? as u16;
    if half && stafeto_port != 8080 {
        return Err("--trace-half requires --stafeto-port 8080".into());
    }
    let threads = number("--client-threads", 1, 1, 32)? as u32;
    let rate = match flag(args, "--rate") {
        None => None,
        Some(_) if half => return Err("--trace-half has its own rate".into()),
        Some(_) => Some(number("--rate", 0, 100, 1_000_000)? as u32),
    };
    if connections < threads {
        return Err("--client-threads is above --connections".into());
    }
    let cores = match flag(args, "--cores") {
        None => None,
        Some(_) => Some(number("--cores", 1, 1, 8)? as u32),
    };
    if let Some(n) = cores {
        super::check_cores(&ty, n)?;
        if stafeto_port != 8080 && stafeto_port != 80 {
            return Err("--cores goes with --stafeto-port 8080 (nginx-fast) or 80 (nginx)".into());
        }
    }
    let linux_mtu = match flag(args, "--linux-mtu") {
        None => None,
        Some(_) => Some(number("--linux-mtu", 0, 576, 9001)? as u32),
    };
    // A shell script for the stafeto server, run by the client over SSH before the load.
    let prep_b64 = match flag(args, "--stafeto-prep-file") {
        None => {
            let mut text = size.map(SizeRun::prep).unwrap_or_default();
            if args.iter().any(|a| a == "--wake-counts") {
                if cores.is_none() || stafeto_port != 8080 {
                    return Err("--wake-counts goes with --cores and nginx-fast".into());
                }
                text.push_str("wake_counts=1\n");
            }
            // Plain nginx on port 80 needs no placement: it runs as the image ships it.
            if cores.is_some() && stafeto_port == 8080 && !no_stafeto {
                text.push_str(include_str!("../../tools/aws/prep-fast-cores.sh"));
            }
            base64(text.as_bytes()).replace('\n', "")
        }
        Some(f) => {
            let text = std::fs::read(&f).map_err(|e| format!("{f}: {e}"))?;
            base64(&text).replace('\n', "")
        }
    };
    let setup = Setup {
        timeline,
        half,
        rounds,
        seconds,
        stafeto_port,
        linux_mtu,
        prep_b64,
        fixture_gate: size.map(SizeRun::gate).unwrap_or_default(),
        connections,
        stagger: size.is_some() || !args.iter().any(|a| a == "--no-stagger"),
        rate,
        threads,
        cores,
        no_linux: args.iter().any(|a| a == "--no-linux"),
        no_stafeto,
        obj_watch: args.iter().any(|a| a == "--obj-watch"),
        long_ceiling: args
            .iter()
            .any(|a| a == "--obj-watch" || a == "--long-ceiling"),
    };
    let obj_watch = setup.obj_watch;
    if obj_watch
        && (no_stafeto
            || timeline
            || size.is_some()
            || args.iter().any(|a| a == "--diag" || a == "--profile"))
    {
        return Err("--obj-watch goes with a plain run of the stafeto server".into());
    }
    let no_linux = setup.no_linux;
    if no_linux
        && (timeline
            || half
            || size.is_some()
            || args.iter().any(|a| a == "--diag" || a == "--profile"))
    {
        return Err("--no-linux goes with a plain run".into());
    }
    if no_stafeto
        && (no_linux
            || timeline
            || size.is_some()
            || [
                "--diag",
                "--profile",
                "--wake-counts",
                "--stafeto-prep-file",
            ]
            .iter()
            .any(|f| args.iter().any(|a| a == f)))
    {
        return Err("--no-stafeto goes with a plain run of the Linux server".into());
    }
    // A file given with `--cores` replaces its preparation: it places the workers itself and
    // prints the same `placement: ok` line, which the client script waits for.
    if args.iter().any(|a| a == "--wake-counts") && flag(args, "--stafeto-prep-file").is_some() {
        return Err("--wake-counts goes with the preparation of --cores".into());
    }
    let path = size
        .map(|s| s.path.clone())
        .or_else(|| flag(args, "--path"))
        .unwrap_or_else(|| "/index.html".into());
    if !valid_path(&path) {
        return Err(format!("--path {path:?} is no plain path"));
    }
    for t in [&ty, &client_ty] {
        if !ALLOWED_TYPES.contains(&t.as_str()) {
            return Err(format!(
                "instance type {t} is not allowed (only {ALLOWED_TYPES:?})"
            ));
        }
    }
    let linux_ami = match flag(args, "--linux-ami") {
        Some(a) => a,
        None => neighbour_ami()?,
    };
    let diag = args.iter().any(|a| a == "--diag");
    // The image is the one of `aws image --profile`: the capture program puts the record of the
    // profile of the program counter on the console of the stafeto server after the first
    // ceiling, and the sampler costs time, so the runs stay out of the medians of throughput.
    let profile = args.iter().any(|a| a == "--profile");
    if profile {
        println!(
            "bench: --profile: the runs of this session carry the cost of the sampler and stay out of the medians"
        );
    }
    let s = Session::open(session)?;
    let expires = utc_stamp(now_epoch() + lifetime * 3600);
    let started = Instant::now();
    let mut consoles = String::new();
    let result = (|| {
        let key = try_key(&s)?;
        let group = pair_group(&s, true)?;
        assert_pair(&group, true)?;
        let pg = placement_group(&s)?;
        let cidr = subnet_cidr()?;
        let (client_ip, stafeto_ip, linux_ip) = (
            host_in(&cidr, 200)?,
            host_in(&cidr, 201)?,
            host_in(&cidr, 202)?,
        );
        let key_text = std::fs::read(s.dir.join("try-key")).map_err(|e| format!("key: {e}"))?;
        let linux_script = s.dir.join("bench-linux.sh");
        std::fs::write(
            &linux_script,
            linux_server_script(
                &stafeto_ip,
                setup.stafeto_port,
                &path,
                lifetime * 60,
                setup.linux_mtu,
                setup.cores,
                setup.connections,
                page.as_deref(),
            ),
        )
        .map_err(|e| e.to_string())?;
        let size = std::fs::metadata(&linux_script)
            .map_err(|e| e.to_string())?
            .len();
        if size > USER_DATA_MAX as u64 {
            return Err(format!(
                "the user data of the Linux server is {size} bytes (EC2 takes {USER_DATA_MAX}): a smaller --page-file is needed"
            ));
        }
        let client_file = s.dir.join("bench-client.sh");
        write_private(
            &client_file,
            &if let Some(file) = flag(args, "--client-script-file") {
                // A measurement of its own, with the key of the session, run as a diagnostic:
                // the stafeto server and the client alone.
                if !diag {
                    return Err("--client-script-file goes with --diag".into());
                }
                std::fs::read_to_string(&file)
                    .map_err(|e| format!("{file}: {e}"))?
                    .replace("@STAFETO@", &stafeto_ip)
                    .replace("@MINUTES@", &(lifetime * 60).to_string())
                    .replace("@KEY@", &base64(&key_text).replace('\n', ""))
            } else if diag {
                wrapped(
                    &diag_script(&stafeto_ip, &path, lifetime * 60),
                    lifetime * 60,
                )?
            } else {
                wrapped(
                    &client_script(
                        &stafeto_ip,
                        &linux_ip,
                        &path,
                        lifetime * 60,
                        &base64(&key_text).replace('\n', ""),
                        &setup,
                    ),
                    lifetime * 60,
                )?
            },
        )?;
        let size = std::fs::metadata(&client_file)
            .map_err(|e| e.to_string())?
            .len();
        if size > USER_DATA_MAX as u64 {
            return Err(format!(
                "the user data of the client is {size} bytes (EC2 takes {USER_DATA_MAX})"
            ));
        }
        let launch_one =
            |ami: &str, user_data: Option<&Path>, ip: &str, public: bool, key: Option<&str>| {
                // The load generator is the one machine launched without a key pair.
                let server = key.is_some();
                let (kind, cores) = if server {
                    (&ty, setup.cores)
                } else {
                    (&client_ty, None)
                };
                // The three machines have two images, so they are three calls; a cluster
                // placement group may lack the capacity for the next one at that moment, and the
                // call is made again after a pause (a call that failed made no instance: `launch`
                // removes what a failed call left).
                let mut attempt = 0;
                loop {
                    let made = launch_cores(
                        &s,
                        &Launch {
                            ami,
                            ty: kind,
                            user_data,
                            extra_snapshot: None,
                            group: Some(&group),
                            public_ip: public,
                            private_ip: Some(ip),
                            key_name: key,
                            expires: Some(&expires),
                            placement: Some(&pg),
                            iam_profile: None,
                        },
                        cores,
                    );
                    match made {
                        Err(e) if e.contains("InsufficientInstanceCapacity") && attempt < 3 => {
                            attempt += 1;
                            eprintln!("bench: no capacity in the placement group, again in 30 s");
                            std::thread::sleep(Duration::from_secs(30));
                        }
                        other => return other,
                    }
                }
            };
        // The servers first, the client last: its script waits for them anyway.
        let stafeto_id = if no_stafeto {
            String::new()
        } else {
            launch_one(&stafeto_ami, None, &stafeto_ip, false, Some(&key))?.0
        };
        let linux_id = if diag || no_linux {
            String::new()
        } else {
            launch_one(&linux_ami, Some(&linux_script), &linux_ip, true, Some(&key))?.0
        };
        let (client_id, _) = launch_one(&linux_ami, Some(&client_file), &client_ip, true, None)?;
        println!(
            "bench: machines {}, {}, {} are up; waiting for the client's records (at most {} min)",
            redact(&stafeto_id),
            redact(&linux_id),
            redact(&client_id),
            WAIT_SECS / 60
        );
        let begun = Instant::now();
        let mut got: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let out = s.dir.join("bench");
        std::fs::create_dir_all(out.join("records")).map_err(|e| e.to_string())?;
        // The console of the stafeto server before the load (the plan, or the start of the
        // diagnostic) and after it, for the counters of the network service.
        let save_server_console = |name: &str| {
            if no_stafeto {
                return;
            }
            let _ = std::fs::write(out.join(name), console(&stafeto_id).unwrap_or_default());
        };
        let mut polls = 0u32;
        let mut profile_record: Option<Vec<u8>> = None;
        let mut profile_console = String::new();
        let mut timing = None;
        loop {
            std::thread::sleep(Duration::from_secs(15));
            polls += 1;
            // The record of the profile comes on the console of the stafeto server, which keeps
            // its last 64 KiB; the program puts it out three times, 30 s apart.
            if timeline && timing.is_none() {
                if let Ok(text) = console(&stafeto_id) {
                    timing = records(&text).remove("timeline.tl");
                }
            } else if profile && profile_record.is_none() {
                let text = console(&stafeto_id).unwrap_or_default();
                if let Some(rec) = records(&text).remove("profile.pcf") {
                    let _ = std::fs::write(out.join("records").join("profile.pcf"), &rec);
                    let _ = std::fs::write(out.join("stafeto-console-profile.log"), &text);
                    println!("bench: record profile.pcf ({} bytes)", rec.len());
                    profile_record = Some(rec);
                    profile_console = text;
                }
            }
            // The console of the stafeto server keeps its last 64 KiB: a copy every five
            // minutes, so the counters of the whole run (init's report of the CPU time, the
            // network service's lines) are on disk.
            // The windows of the counters of `OBJ` take more of the console: a copy a minute.
            let every = if obj_watch { 4 } else { 20 };
            if polls.is_multiple_of(every) && !no_stafeto {
                let _ = std::fs::write(
                    out.join(format!("stafeto-console-{}.log", polls / every)),
                    console(&stafeto_id).unwrap_or_default(),
                );
            }
            let text = console(&client_id).unwrap_or_default();
            for (k, v) in records(&text) {
                if got.get(&k) != Some(&v) {
                    let _ = std::fs::write(out.join("records").join(&k), &v);
                    println!("bench: record {k}");
                    if k == "plan.txt" || k == "diag-start.txt" {
                        save_server_console("stafeto-console-before.log");
                    }
                    got.insert(k, v);
                }
            }
            if text.contains(END_LINE) || text.contains(FAILED_LINE) {
                consoles = text;
                break;
            }
            if begun.elapsed() > Duration::from_secs(WAIT_SECS) {
                consoles = text;
                break;
            }
        }
        let _ = std::fs::write(out.join("client-console.log"), &consoles);
        // The console of an instance trails the instance by up to a minute.
        std::thread::sleep(Duration::from_secs(60));
        save_server_console("stafeto-console-after.log");
        if timeline {
            let raw = timing
                .or_else(|| {
                    let text =
                        std::fs::read_to_string(out.join("stafeto-console-after.log")).ok()?;
                    records(&text).remove("timeline.tl")
                })
                .ok_or("missing timeline.tl: check --trace image and load")?;
            std::fs::write(out.join("records/timeline.tl"), &raw).map_err(|e| e.to_string())?;
            let file = if half {
                for name in ["half-stafeto.txt", "half-linux.txt"] {
                    let values = key_values(&String::from_utf8_lossy(
                        got.get(name).ok_or_else(|| format!("missing {name}"))?,
                    ));
                    if num(&values, "count") != Some(f64::from(trace::timeline::HALF_RATE * 15))
                        || num(&values, "bad") != Some(0.0)
                    {
                        return Err(format!("incomplete or failed requests in {name}"));
                    }
                }
                let (report, file) = crate::net_trace::perfetto::tail::analyse(
                    &raw,
                    trace::timeline::HALF_RATE,
                    &[],
                )?;
                std::fs::write(out.join("tail.txt"), &report).map_err(|e| e.to_string())?;
                println!("{report}");
                file
            } else {
                let ceiling = num(&collect(&got).0, "ceiling_stafeto")
                    .ok_or("missing calibration ceiling_stafeto")?;
                crate::net_trace::perfetto::timeline(&raw, ceiling)?
            };
            std::fs::write(out.join("trace.pftrace"), file).map_err(|e| e.to_string())?;
            println!(
                "bench: timeline in {}; instrumented runs excluded from medians",
                out.display()
            );
        }
        if profile {
            let after =
                std::fs::read_to_string(out.join("stafeto-console-after.log")).unwrap_or_default();
            // The last copy of the record on the console after the run, if none came before.
            if profile_record.is_none() {
                profile_record = records(&after).remove("profile.pcf");
            }
            match &profile_record {
                None => eprintln!(
                    "bench: no record profile.pcf came on the console of the stafeto server (is the image the one of `aws image --profile`?)"
                ),
                Some(rec) => {
                    let consoles = format!("{profile_console}\n{after}");
                    match profile_report(&out, rec, &consoles) {
                        Ok(text) => println!("{text}"),
                        Err(e) => eprintln!("bench: the profile: {e}"),
                    }
                }
            }
        }
        if consoles.contains(FAILED_LINE) {
            let why = got
                .get("failed.txt")
                .map(|b| String::from_utf8_lossy(b).trim().to_string())
                .unwrap_or_else(|| "no reason came".into());
            return Err(format!("the client stopped: {why}"));
        }
        if !consoles.contains(END_LINE) {
            return Err(format!(
                "the client did not finish in {} min; the {} records that came are in {}",
                WAIT_SECS / 60,
                got.len(),
                out.display()
            ));
        }
        if diag {
            let (md, json) = diagnostic_report(&got);
            std::fs::write(out.join("bench.md"), &md).map_err(|e| e.to_string())?;
            std::fs::write(out.join("bench.json"), json).map_err(|e| e.to_string())?;
            println!("{md}");
            for (k, v) in &got {
                if k.starts_with("diag-") {
                    println!("---- {k}\n{}", String::from_utf8_lossy(v));
                }
            }
            println!("bench: the records and consoles are in {}", out.display());
            return Ok(());
        }
        if timeline {
            return Ok(());
        }
        let (plan, mut runs, bad) = collect(&got);
        for b in &bad {
            eprintln!("bench: {b}");
        }
        // The longest step of the switch thread over the consoles of the stafeto server: a run of
        // stafeto is marked when it is over `SWITCH_MAX_LIMIT_US`.
        let longest = ["stafeto-console-before.log", "stafeto-console-after.log"]
            .iter()
            .filter_map(|n| switch_max_us(&std::fs::read_to_string(out.join(n)).ok()?))
            .fold(None, |m: Option<f64>, v| Some(m.map_or(v, |m| m.max(v))));
        let consoles: Vec<String> = ["stafeto-console-before.log", "stafeto-console-after.log"]
            .iter()
            .filter_map(|n| std::fs::read_to_string(out.join(n)).ok())
            .collect();
        let overruns = consoles.iter().filter_map(|c| switch_overruns(c)).max();
        let charged = consoles
            .iter()
            .filter_map(|c| switch_charged_us(c))
            .fold(None, |m: Option<f64>, v| Some(m.map_or(v, |m| m.max(v))));
        let thread = consoles
            .iter()
            .rev()
            .map(|c| switch_thread_us(c))
            .find_map(|v| v.map_err(|e| eprintln!("bench: {e}")).ok());
        for r in runs.iter_mut().filter(|r| r.system == "stafeto") {
            r.switch_thread_us = thread;
            r.switch_max_us = longest;
            r.switch_overruns = overruns;
            r.switch_charged_us = charged;
        }
        let meta = Meta {
            date: utc_stamp(now_epoch()),
            machine: ty.clone(),
            client: client_ty.clone(),
            cores: setup.cores,
            region: REGION.into(),
            stafeto_image: if no_stafeto {
                "none".into()
            } else {
                redact(&image_name(&stafeto_ami))
            },
            linux_image: if no_linux {
                "none".into()
            } else {
                redact(&image_name(&linux_ami))
            },
            path: path.clone(),
            plan,
            no_linux,
            no_stafeto,
        };
        let idle = idle_request(&got);
        let server_cpus = meta
            .plan
            .get("stafeto_cpus")
            .and_then(|v| v.parse().ok())
            .unwrap_or(1);
        let windows = obj_watch.then(|| obj_windows(&out, server_cpus));
        let mut md = report_md(&meta, &runs);
        if let Some(windows) = &windows {
            md.push_str(&obj_watch::report(windows, |round, phase| {
                let run = runs
                    .iter()
                    .find(|r| r.system == "stafeto" && r.round == round)?;
                if phase == "ceiling" {
                    Some(run.ceiling)
                } else {
                    // The answers the open load really got over its time.
                    Some(run.count as f64 / run.finished_s?)
                }
            }));
        }
        md.push_str(&lost_md(&runs));
        md.push_str(&empty_runs_md(&bad));
        for w in allowance_warnings(&meta, &runs) {
            eprintln!("bench: warning: {w}");
            let _ = writeln!(md, "\nWarning: {w}.");
        }
        if let Some((line, _)) = &idle {
            md.push_str(line);
        }
        std::fs::write(out.join("bench.json"), report_json(&meta, &runs))
            .map_err(|e| e.to_string())?;
        std::fs::write(out.join("bench.md"), &md).map_err(|e| e.to_string())?;
        println!("{md}");
        println!("bench: the report is in {}", out.display());
        let systems = if no_linux || no_stafeto { 1 } else { 2 };
        if runs.len() != systems * rounds as usize {
            return Err(format!(
                "{} of {} runs came back (see the report and {}/records)",
                runs.len(),
                systems * rounds as usize,
                out.display()
            ));
        }
        if windows.is_some_and(|w| w.is_empty()) {
            return Err("no window of obj-watch came on the console of the stafeto server (is the image the one of `aws image --obj-watch`?)".into());
        }
        if !idle.is_some_and(|(_, answered)| answered) {
            return Err("the server did not answer the request after the idle minute".into());
        }
        Ok(())
    })();
    // The session ends here, whatever came: instances, timer, group, key and placement group.
    let ended = clean(&s, false);
    let hours = started.elapsed().as_secs_f64() / 3600.0;
    // A run with one server is charged here as a full one: an upper bound.
    println!(
        "estimated cost of this session: at most {:.3} USD ({hours:.2} h, {} x {ty} and 1 x {client_ty})",
        session_cost(&ty, &client_ty, hours),
        if no_linux || no_stafeto {
            1
        } else {
            MACHINES - 1
        }
    );
    match (result, ended) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) => Err(e),
        (Ok(()), Err(c)) => Err(c),
        (Err(e), Err(c)) => Err(format!("{e}; and the clean failed: {c}")),
    }
}

/// The windows of the counters of `OBJ` on the copies of the console of the stafeto server.
fn obj_windows(out: &Path, cpus: usize) -> obj_watch::Windows {
    let mut windows = obj_watch::Windows {
        cpus,
        ..Default::default()
    };
    let mut files: Vec<PathBuf> = std::fs::read_dir(out)
        .into_iter()
        .flatten()
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("stafeto-console-") && n.ends_with(".log"))
        })
        .collect();
    files.sort();
    for file in files {
        if let Ok(text) = std::fs::read_to_string(&file) {
            windows.read_console(&text);
        }
    }
    windows
}

/// Writes a file that only its owner reads (it holds the private key of the session).
fn write_private(path: &Path, text: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(text.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The console of a client as `aws ec2 get-console-output` gave it in a session of the
    /// test (numbers made up to fit the shape): kernel text, the records of a plan and of the four
    /// runs of two rounds, and the end line.
    const CONSOLE: &str = include_str!("aws_bench_console.txt");

    fn fixture() -> (Meta, Vec<Run>) {
        let (plan, runs, bad) = collect(&records(CONSOLE));
        assert!(bad.is_empty(), "{bad:?}");
        let meta = Meta {
            client: "c6g.medium".into(),
            cores: None,
            no_linux: false,
            no_stafeto: false,
            date: "2026-12-16T10:00:00Z".into(),
            machine: BENCH_TYPE.into(),
            region: REGION.into(),
            stafeto_image: "stafeto-test".into(),
            linux_image: "al2023-ami-test-arm64".into(),
            path: "/index.html".into(),
            plan,
        };
        (meta, runs)
    }

    #[test]
    fn the_records_of_a_console_become_the_plan_and_the_runs_in_order() {
        let (meta, runs) = fixture();
        assert_eq!(meta.plan["rate"], "4000");
        assert_eq!(meta.plan["ceiling_stafeto"], "9100.5");
        let order: Vec<(u32, &str)> = runs.iter().map(|r| (r.round, r.system.as_str())).collect();
        // Odd rounds begin with stafeto, even rounds with Linux.
        assert_eq!(
            order,
            [(1, "stafeto"), (1, "linux"), (2, "linux"), (2, "stafeto")]
        );
        assert!(CONSOLE.contains(END_LINE));
    }

    #[test]
    fn a_run_gives_its_cpu_per_answer_and_its_idle_load() {
        let (_, runs) = fixture();
        let r = &runs[0];
        assert_eq!(r.count, 120_000);
        // 1 800 ticks of 100 a second on 120 000 answers: 150 us.
        assert_eq!(r.hz, Some(100.0));
        assert!((r.cpu_us_per_answer().unwrap() - 150.0).abs() < 1e-9);
        // 25 ticks in 10 s at 100 a second: 2.5 % of one CPU.
        assert!((r.idle_cpu_percent().unwrap() - 2.5).abs() < 1e-9);
        assert_eq!(r.p99_us, 1_900.0);
        assert!(r.marks().is_empty(), "{:?}", r.marks());
    }

    #[test]
    fn a_run_whose_longest_switch_step_is_over_the_limit_is_marked() {
        let console = "init: cost at 1000 hz 100000000\nnet: cost s 5 300 1000\nnet: cost s 5 300 25000\nnet: cost s 5 300 3000\n";
        // 25 000 ticks at 100 MHz: 250 us.
        assert!((switch_max_us(console).unwrap() - 250.0).abs() < 1e-9);
        assert_eq!(switch_max_us("net: cost s 1 2 3\n"), None);
        let (_, runs) = fixture();
        let mut r = runs[0].clone();
        // The wall time of the longest pass marks nothing now (it holds the wait at level 1).
        r.switch_max_us = Some(483.0);
        assert!(r.marks().is_empty());
        // An overrun of the budget, or a charged pass over 50 us, does.
        r.switch_overruns = Some(0);
        assert!(r.marks().is_empty());
        r.switch_overruns = Some(1);
        assert_eq!(r.marks(), ["switch"]);
        r.switch_overruns = Some(0);
        r.switch_charged_us = Some(50.1);
        assert_eq!(r.marks(), ["switch"]);
        let c = "init: cost at 1000 hz 100000000\nnet: split 9000 1200 4 5\nnet: split 700 5100 0 5\nnet: cost o 3\nnet: cost o 7\n";
        assert_eq!(switch_overruns(c), Some(7));
        assert!((switch_charged_us(c).unwrap() - 51.0).abs() < 1e-9);
    }

    #[test]
    fn the_switch_thread_time_for_an_answer_is_read_from_records_taken_afresh() {
        let at = |frames: u64, ran: u64| {
            format!("net: cost f 100000000 {frames} {frames}\nnet: cost ts {ran} 10\n")
        };
        let head = "init: cost at 1000 hz 100000000\n";
        // 3 000 000 ticks of 100 MHz over 10 000 frames: 3 us.
        let fresh = format!(
            "{head}{}{}{}",
            at(0, 0),
            at(5_000, 1_400_000),
            at(10_000, 3_000_000)
        );
        assert!((switch_thread_us(&fresh).unwrap() - 3.0).abs() < 1e-9);
        // The value of an old snapshot, the same in two records while thousands of frames went:
        // an error and no cost. Fails when the check of the stale value is taken out.
        let stale = format!(
            "{head}{}{}{}",
            at(0, 0),
            at(5_000, 1_400_000),
            at(10_000, 1_400_000)
        );
        let e = switch_thread_us(&stale).unwrap_err();
        assert!(e.contains("not read afresh"), "{e}");
        // A quiet console has the same value twice with no frames between: no complaint.
        let quiet = format!("{head}{}{}{}", at(0, 100), at(10, 100), at(10_000, 300_100));
        assert!(switch_thread_us(&quiet).is_ok());
        assert!(switch_thread_us(head).is_err());
    }

    #[test]
    fn a_counter_that_rose_and_a_load_above_the_baseline_are_warned_about() {
        let (mut meta, runs) = fixture();
        meta.machine = "c6gn.4xlarge".into();
        meta.client = "c6gn.4xlarge".into();
        meta.plan.insert("bytes".into(), "4380".into());
        let mut r = runs[0].clone();
        r.ena = Vec::new();
        r.rate = 40_000.0;
        r.ceiling = 80_000.0;
        assert!(allowance_warnings(&meta, std::slice::from_ref(&r)).is_empty());
        r.ena = vec![
            ("client.bw_in_allowance_exceeded".into(), 12),
            ("server.bw_out_allowance_exceeded".into(), 0),
        ];
        let w = allowance_warnings(&meta, std::slice::from_ref(&r));
        assert_eq!(w.len(), 1);
        assert!(
            w[0].ends_with("(client.bw_in_allowance_exceeded +12)"),
            "{}",
            w[0]
        );
        // The smaller baseline of the two types counts, and the ceiling is part of the load.
        r.ena = Vec::new();
        meta.client = "c6g.xlarge".into();
        let w = allowance_warnings(&meta, std::slice::from_ref(&r));
        assert_eq!(w.len(), 1);
        assert!(
            w[0].contains("about 3.0 Gbit/s") && w[0].contains("c6g.xlarge"),
            "{}",
            w[0]
        );
    }

    /// Lines of the records of the runs of 2026-12-26 (c6g.xlarge, the client's counters read
    /// once a second), with the times moved to the readings around them.
    const LOST_RECORD: &str = "lost_count=2\nlost_requests=1798285161000000:243487;1798285162900000:246388;\nallowance_seconds=1798285160764 bw_in=100 bw_out=0 pps=0 ;1798285161771 bw_in=1634 bw_out=0 pps=0 ;1798285162779 bw_in=1634 bw_out=0 pps=0 ;1798285163787 bw_in=1634 bw_out=0 pps=0 ;\n";

    #[test]
    fn lost_answers_are_listed_beside_the_counters_of_their_second() {
        let lost = Lost::read(&key_values(LOST_RECORD)).unwrap();
        assert_eq!(lost.count, 2);
        assert_eq!(lost.requests[0], (1_798_285_161_000_000, 243_487));
        assert_eq!(lost.samples.len(), 4);
        let (_, runs) = fixture();
        assert_eq!(lost_md(&runs), "");
        let mut r = runs[0].clone();
        r.lost = Some(lost);
        let md = lost_md(std::slice::from_ref(&r));
        assert!(md.contains("| 0.24 | 243.5 | bw_in +1534 |"), "{md}");
        assert!(md.contains("| 2.14 | 246.4 | none |"), "{md}");
        r.lost.as_mut().unwrap().count = 9;
        assert!(lost_md(std::slice::from_ref(&r)).contains("| 7 more |"));
        assert!(Lost::read(&key_values("count=1\n")).is_none());
    }

    #[test]
    fn lost_answers_below_the_baseline_with_still_counters_are_warned_about() {
        let (mut meta, runs) = fixture();
        meta.machine = "c6g.xlarge".into();
        meta.client = "c6g.xlarge".into();
        meta.plan.insert("bytes".into(), "4380".into());
        let mut r = runs[0].clone();
        r.rate = 20_000.0;
        r.ceiling = 20_000.0;
        r.lost = Lost::read(&key_values(LOST_RECORD));
        r.ena = vec![("client.bw_in_allowance_exceeded".into(), 0)];
        let w = allowance_warnings(&meta, std::slice::from_ref(&r));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("2 answers took over 100 ms at about 0.75 Gbit/s")
                && w[0].contains("of the client moved"),
            "{}",
            w[0]
        );
        // A counter that rose, counters not read, and a load above the baseline each say less.
        r.ena = vec![("client.bw_in_allowance_exceeded".into(), 3)];
        assert_eq!(allowance_warnings(&meta, std::slice::from_ref(&r)).len(), 1);
        r.ena = Vec::new();
        assert!(allowance_warnings(&meta, std::slice::from_ref(&r)).is_empty());
        r.ena = vec![("client.bw_in_allowance_exceeded".into(), 0)];
        r.rate = 200_000.0;
        let w = allowance_warnings(&meta, std::slice::from_ref(&r));
        assert!(w.iter().all(|w| !w.contains("took over")), "{w:?}");
    }

    #[test]
    fn every_allowed_type_has_a_baseline() {
        for t in ALLOWED_TYPES {
            assert!(BASELINE_GBPS.iter().any(|(n, _)| *n == t), "{t}");
        }
    }

    #[test]
    fn a_run_with_errors_a_counter_a_shortfall_or_a_stall_is_marked() {
        let (_, runs) = fixture();
        let mut r = runs[0].clone();
        r.bad = 1;
        assert_eq!(r.marks(), ["errors"]);
        let mut r = runs[0].clone();
        r.ena = vec![("client.bw_in_allowance_exceeded".into(), 12)];
        assert_eq!(r.marks(), ["throttled"]);
        // A counter of the Linux server alone marks nothing: the stafeto server has none.
        r.ena = vec![("server.bw_in_allowance_exceeded".into(), 12)];
        assert!(r.marks().is_empty());
        let mut r = runs[0].clone();
        r.finished_s = Some(31.6);
        assert_eq!(r.marks(), ["saturated"]);
        r.finished_s = Some(31.4);
        assert!(r.marks().is_empty());
        let mut r = runs[0].clone();
        r.count = 100_000;
        assert_eq!(r.marks(), ["saturated"]);
        let mut r = runs[0].clone();
        r.max_gap_us = 4.0 * 1e6 / r.rate + STALL_US + 1.0;
        assert_eq!(r.marks(), ["generator"]);
        r.max_gap_us = 4.0 * 1e6 / r.rate + STALL_US - 1.0;
        assert!(r.marks().is_empty());
    }

    /// The run of 2026-12-17 on c6g.medium at 4600 a second: the clean runs had gaps of 2.5 to
    /// 6.7 ms and were all marked by the old line of 0.5 ms; the runs with a stall had 12 to 21 ms.
    #[test]
    fn the_gaps_of_the_clean_aws_runs_are_kept_and_a_real_stall_is_marked() {
        let (_, runs) = fixture();
        let mut r = runs[0].clone();
        r.rate = 4600.0;
        r.seconds = 30.0;
        r.count = 138_000;
        r.finished_s = None;
        for gap in [2536.0, 4169.0, 4540.0, 5131.0, 5602.0, 5664.0, 6742.0] {
            r.max_gap_us = gap;
            assert!(r.marks().is_empty(), "{gap}: {:?}", r.marks());
        }
        for gap in [12160.0, 14180.0, 21121.0] {
            r.max_gap_us = gap;
            assert_eq!(r.marks(), ["generator"], "{gap}");
        }
    }

    #[test]
    fn the_medians_are_over_all_runs_when_every_run_of_a_system_is_marked() {
        let (meta, runs) = fixture();
        let mut runs = runs;
        for r in runs.iter_mut().filter(|r| r.system == "linux") {
            r.bad = 1;
        }
        let md = report_md(&meta, &runs);
        assert!(
            md.contains("Every run of linux is marked, so its medians are over all its runs"),
            "{md}"
        );
        assert!(!md.contains("| linux | 0 |"), "{md}");
        assert!(!md.contains("Every run of stafeto"), "{md}");
        // With a clean run in each system there is no such line.
        let (meta, runs) = fixture();
        assert!(!report_md(&meta, &runs).contains("Every run of"));
    }

    #[test]
    fn the_client_script_of_a_run_on_cores_fits_the_user_data() {
        let mut prep = String::from("wake_counts=1\n");
        prep.push_str(include_str!("../../tools/aws/prep-fast-cores.sh"));
        for no_linux in [false, true] {
            let script = client_script(
                "172.31.255.201",
                "172.31.255.202",
                "/index.html",
                120,
                // The base64 of a private key of the session.
                &"k".repeat(560),
                &Setup {
                    timeline: false,
                    half: false,
                    rounds: 5,
                    seconds: 30,
                    stafeto_port: 8080,
                    linux_mtu: None,
                    prep_b64: base64(prep.as_bytes()),
                    fixture_gate: String::new(),
                    connections: 256,
                    stagger: false,
                    threads: 8,
                    cores: Some(4),
                    rate: None,
                    no_linux,
                    no_stafeto: false,
                    obj_watch: false,
                    long_ceiling: false,
                },
            );
            let data = wrapped(&script, 120).unwrap();
            assert!(data.len() <= USER_DATA_MAX, "{} bytes", data.len());
            // What the machine runs is the script, byte for byte.
            let b64 = data.split('\'').nth(1).unwrap();
            let bytes = super::super::unbase64(b64).unwrap();
            assert_eq!(super::super::gunzip(&bytes).unwrap(), script.as_bytes());
        }
    }

    #[test]
    fn a_run_that_missed_its_schedule_shows_its_lag_and_no_latency() {
        let (meta, mut runs) = fixture();
        for r in &mut runs {
            r.lag_p50_us = Some(100.0);
            r.lag_p99_us = Some(LAG_LIMIT_US);
        }
        assert!(runs.iter().all(|r| !r.marks().contains(&"schedule")));
        assert!(!report_md(&meta, &runs).contains("| refused"));
        for r in runs.iter_mut().filter(|r| r.system == "stafeto") {
            r.lag_p99_us = Some(LAG_LIMIT_US + 1.0);
        }
        assert!(runs[0].marks().contains(&"schedule") || runs[1].marks().contains(&"schedule"));
        let md = report_md(&meta, &runs);
        let medians = &md[md.find("Medians of the runs without marks:").unwrap()..];
        let row = medians
            .lines()
            .find(|l| l.starts_with("| stafeto | "))
            .unwrap();
        assert!(row.contains("| refused | refused | refused |"), "{row}");
        let row = medians
            .lines()
            .find(|l| l.starts_with("| linux | "))
            .unwrap();
        assert!(!row.contains("refused"), "{row}");
        assert!(medians.contains("| stafeto over linux | |"), "{medians}");
        assert!(md.contains("| scheduled | refused | refused |"), "{md}");
        let json = report_json(&meta, &runs);
        assert!(
            json.contains("\"p99_us\": null, \"p999_us\": null"),
            "{json}"
        );
        assert!(json.contains("\"lag_p99_us\": 10001"), "{json}");
    }

    #[test]
    fn a_refused_run_with_loss_probes_is_server_loss_and_shows_its_schedule_latency() {
        let (meta, mut runs) = fixture();
        runs.retain(|r| r.system == "stafeto");
        runs.truncate(1);
        let run = &mut runs[0];
        (run.lag_p99_us, run.p99_us, run.raw_p99_us) =
            (Some(LAG_LIMIT_US + 1.0), 24_928.0, 1_243.0);
        run.wire
            .insert("tcp_client.TcpExtTCPLossProbes".into(), 0.0);
        assert!(run.marks().contains(&"schedule"));
        assert!(!run.marks().contains(&"server loss"));
        assert!(report_json(&meta, &runs).contains("\"p99_us\": null"));
        runs[0]
            .wire
            .insert("tcp_client.TcpExtTCPLossProbes".into(), 511.0);
        assert!(runs[0].marks().contains(&"server loss"));
        assert!(!runs[0].marks().contains(&"schedule"));
        let md = report_md(&meta, &runs);
        assert!(
            md.contains("| scheduled | ") && md.contains("| 24928 | "),
            "{md}"
        );
        assert!(md.contains("| measured | refused |"), "{md}");
        let json = report_json(&meta, &runs);
        assert!(json.contains("\"p99_us\": 24928"), "{json}");
        assert!(json.contains("\"raw_p99_us\": null"), "{json}");
    }

    /// Runs the summary over a log of requests (start, time) with the skip of a staggered run.
    #[test]
    fn the_skip_at_the_start_ends_with_the_opening_stall() {
        let Ok(py) = Command::new("python3").arg("--version").output() else {
            return;
        };
        if !py.status.success() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("stafeto-skip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let head = |slow: &[(u64, u64)]| {
            let log: String = (0..2000u64)
                .map(|ms| {
                    let took = slow.iter().find(|s| s.0 == ms).map_or(1_000, |s| s.1);
                    format!("{}\t200\t{took}\n", 1_000_000 + ms * 1000)
                })
                .collect();
            std::fs::write(dir.join("lat.tsv"), log).unwrap();
            let o = Command::new("python3")
                .args(["-I", "-c", SUMMARY_PY])
                .arg(dir.join("lat.tsv"))
                .arg("1000")
                .env("SKIP_US", "200000")
                .output()
                .unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            let kv = key_values(&String::from_utf8_lossy(&o.stdout));
            (kv["skip_head_us"].clone(), kv["counted"].clone())
        };
        let want = |head: u64, counted: u64| (head.to_string(), counted.to_string());
        // No stall: the fixed skip at both ends, the last request at 1999 ms.
        assert_eq!(head(&[]), want(200_000, 1600));
        // A chain of slow requests from the opening, a lost answer beside it (50 ms, 250 ms),
        // and one slow request more than 100 ms after its end.
        let stall = [
            (0, 40_000),
            (50, 250_000),
            (90, 40_000),
            (180, 60_000),
            (300, 30_000),
            (700, 40_000),
        ];
        assert_eq!(head(&stall), want(330_000, 1470));
        // A first slow request after the fixed skip is no opening stall.
        assert_eq!(head(&[(250, 80_000)]), want(200_000, 1600));
        // A stall that does not end is cut at 1 s.
        let long: Vec<(u64, u64)> = (0..30).map(|i| (i * 50, 60_000)).collect();
        assert_eq!(head(&long), want(1_000_000, 800));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_report_with_no_linux_server_makes_no_comparison() {
        let (mut meta, mut runs) = fixture();
        meta.no_linux = true;
        runs.retain(|r| r.system == "stafeto");
        let md = report_md(&meta, &runs);
        assert!(
            md.contains("No Linux server ran: no comparison was made."),
            "{md}"
        );
        assert!(!md.contains("| linux |"), "{md}");
        assert!(!md.contains("stafeto over linux"), "{md}");
        assert!(!md.contains("Linux image"), "{md}");
    }

    #[test]
    fn a_run_with_no_stafeto_server_serves_the_given_page_and_measures_linux_alone() {
        let page = packed(&[b'x'; 4381]).unwrap();
        let linux = linux_server_script(
            "10.0.0.201",
            80,
            "/index.html",
            60,
            Some(9001),
            Some(4),
            64,
            Some(&page),
        );
        assert!(
            linux.contains(&format!(
                "echo '{page}' | base64 -d | zcat > \"/usr/share/nginx/html/index.html\""
            )),
            "{linux}"
        );
        assert!(!linux.contains("10.0.0.201") && !linux.contains('@'));
        assert!(linux.len() <= USER_DATA_MAX);
        let setup = |no_stafeto| Setup {
            timeline: false,
            half: false,
            rounds: 5,
            seconds: 15,
            stafeto_port: 80,
            linux_mtu: Some(9001),
            prep_b64: String::new(),
            fixture_gate: String::new(),
            connections: 256,
            rate: None,
            stagger: false,
            threads: 4,
            cores: Some(4),
            no_linux: false,
            no_stafeto,
            obj_watch: false,
            long_ceiling: false,
        };
        let alone = client_script("a", "b", "/index.html", 60, "key", &setup(true));
        assert!(alone.contains("\nNOSTAF=1\n"));
        assert!(alone.contains("elif [ $NOSTAF = 1 ]; then set -- linux $LIN;"));
        let both = client_script("a", "b", "/index.html", 60, "key", &setup(false));
        assert!(both.contains("\nNOSTAF=0\n"));
        assert!(both.contains("-le 8192 ] && emit page.bin < /tmp/page.stafeto"));
        for script in [&alone, &both] {
            assert!(!script.contains("@NOSTAF@") && !script.contains("@PAGEMAX@"));
            let shell = Command::new("bash")
                .args(["-n", "-c", script])
                .status()
                .unwrap();
            assert!(shell.success());
        }

        let (mut meta, mut runs) = fixture();
        meta.no_stafeto = true;
        runs.retain(|r| r.system == "linux");
        meta.plan.insert("ceiling_linux".into(), "12345".into());
        let md = report_md(&meta, &runs);
        assert!(
            md.contains("No stafeto server ran: no comparison was made."),
            "{md}"
        );
        assert!(md.contains("ceiling of the calibration: 12345"), "{md}");
        assert!(!md.contains("| stafeto |"), "{md}");
        assert!(!md.contains("stafeto over linux"), "{md}");
        assert!(!md.contains("stafeto image"), "{md}");

        let idle = |text: &str| {
            let recs = BTreeMap::from([("idle.txt".to_string(), text.as_bytes().to_vec())]);
            idle_request(&recs).unwrap().1
        };
        assert!(idle("idle_seconds=60\nlinux=200 0.001\n"));
        assert!(!idle("idle_seconds=60\nlinux=000 5.0\n"));
    }

    #[test]
    fn the_busy_time_of_the_load_generator_stands_in_the_report() {
        let (meta, mut runs) = fixture();
        assert!(!report_md(&meta, &runs).contains("The load generator ("));
        let mut record = String::from("system=linux\nround=1\n");
        record.push_str(
            "rate=4000\nseconds=30\nceiling=1\ncount=1\nbad=0\np50_us=1\np90_us=1\np99_us=1\n\
             p999_us=1\nmax_us=1\nraw_p99_us=1\nlag_max_us=0\nmax_gap_us=0\n\
             client_ceiling_cpu_busy=97 98 99 100\nclient_open_cpu_busy=40 41 42 43\n",
        );
        runs[0] = parse_run(&record).unwrap();
        let mut meta = meta;
        meta.plan.insert("client_cpus".into(), "4".into());
        let md = report_md(&meta, &runs);
        assert!(md.contains("The load generator (4 CPU(s))"), "{md}");
        assert!(
            md.contains("| 1 | linux | 97 98 99 100 | 40 41 42 43 |"),
            "{md}"
        );
        assert!(
            report_json(&meta, &runs).contains("\"client_ceiling_cpu_busy\": \"97 98 99 100\"")
        );
        let client = client_script(
            "a",
            "b",
            "/",
            60,
            "key",
            &Setup {
                timeline: false,
                half: false,
                rounds: 1,
                seconds: 15,
                stafeto_port: 80,
                linux_mtu: None,
                prep_b64: String::new(),
                fixture_gate: String::new(),
                connections: 64,
                rate: None,
                stagger: false,
                threads: 1,
                cores: None,
                no_linux: false,
                no_stafeto: false,
                obj_watch: false,
                long_ceiling: false,
            },
        );
        for key in ["client_ceiling_cpu_busy=", "client_open_cpu_busy="] {
            assert!(client.contains(&format!("echo \"{key}")), "{key}");
        }
        assert!(client.contains(
            "own_cores > /tmp/own.c0\n  c=$(ceiling $host)\n  own_cores > /tmp/own.c1\n"
        ));
    }

    #[test]
    fn the_client_marks_the_console_of_the_stafeto_server_around_each_load() {
        let script = |obj_watch| {
            client_script(
                "a",
                "b",
                "/",
                60,
                "key",
                &Setup {
                    timeline: false,
                    half: false,
                    rounds: 2,
                    seconds: 30,
                    stafeto_port: 80,
                    linux_mtu: None,
                    prep_b64: String::new(),
                    fixture_gate: String::new(),
                    connections: 64,
                    rate: None,
                    stagger: false,
                    threads: 1,
                    cores: None,
                    no_linux: false,
                    no_stafeto: false,
                    obj_watch,
                    long_ceiling: obj_watch,
                },
            )
        };
        let marked = script(true);
        assert!(marked.contains("\nOBJWATCH=1\n") && !marked.contains("@OBJWATCH@"));
        assert!(script(false).contains("\nOBJWATCH=0\n"));
        // A whole window of the counters lies inside a ceiling load of 30 s.
        assert!(marked.contains("; CSECS=30;") && script(false).contains("; CSECS=15;"));
        let at = |text: &str| marked.find(text).unwrap_or_else(|| panic!("{text}"));
        assert!(at("ceiling begin\"") < at("c=$(ceiling $host)"));
        assert!(at("c=$(ceiling $host)") < at("ceiling end\""));
        assert!(at("open begin\"") < at("--log-file=/tmp/lat.tsv"));
        assert!(at("--log-file=/tmp/lat.tsv") < at("open end\""));
        assert!(marked.contains("echo obj-mark: $2 > /dev/console"));
    }

    #[test]
    fn the_counters_of_the_wire_give_frames_and_interrupts_for_one_answer() {
        let (_, runs) = fixture();
        let mut text = String::from("system=linux\nround=1\n");
        let r0 = &runs[0];
        text.push_str(&format!(
            "rate={}\nseconds={}\nceiling=1\ncount=1000\nbad=0\np50_us=1\np90_us=1\np99_us=1\np999_us=1\nmax_us=1\nraw_p99_us=1\nlag_max_us=1\nmax_gap_us=1\n",
            r0.rate, r0.seconds
        ));
        text.push_str("eth_client.queue_0_rx_cnt=2000\neth_client.queue_0_tx_cnt=1000\neth_server.queue_0_rx_cnt=1000\neth_server.queue_0_tx_cnt=3000\nirq_client=1500\nirq_server=1200\nmtu_server=1500\n");
        let r = parse_run(&text).unwrap();
        assert_eq!(r.frames_per_answer("client", "rx"), Some(2.0));
        assert_eq!(r.frames_per_answer("client", "tx"), Some(1.0));
        assert_eq!(r.frames_per_answer("server", "tx"), Some(3.0));
        assert_eq!(r.irqs_per_answer("client"), Some(1.5));
        assert_eq!(r.irqs_per_answer("server"), Some(1.2));
        assert_eq!(r.wire["mtu_server"], 1500.0);
        // A side with no counters says nothing.
        assert_eq!(runs[0].frames_per_answer("server", "rx"), None);
        assert_eq!(runs[0].irqs_per_answer("server"), None);
        let md = report_md(&Meta::default(), &[r]);
        assert!(md.contains("| 1 | linux | 2.00 | 1.00 | 1.00 | 3.00 | 1.50 | 1.20 | - | 1500 |"));
    }

    #[test]
    fn a_record_without_a_number_it_needs_is_no_run() {
        assert!(
            parse_run("system=stafeto\nround=1\n")
                .unwrap_err()
                .contains("rate")
        );
        assert!(
            parse_run("system=bsd\nround=1\n")
                .unwrap_err()
                .contains("system")
        );
    }

    #[test]
    fn the_medians_leave_the_marked_runs_out() {
        assert_eq!(median(vec![]), None);
        assert_eq!(median(vec![3.0, 1.0, 2.0]), Some(2.0));
        assert_eq!(median(vec![4.0, 1.0, 2.0, 3.0]), Some(2.5));
        let (_, mut runs) = fixture();
        let clean = system_median(&runs, "stafeto", |r| Some(r.p99_us)).unwrap();
        for r in runs.iter_mut().filter(|r| r.system == "stafeto").skip(1) {
            r.bad = 5;
        }
        assert_eq!(
            system_median(&runs, "stafeto", |r| Some(r.p99_us)),
            Some(1_900.0)
        );
        assert!(clean > 0.0);
    }

    #[test]
    fn the_report_has_the_machine_the_date_the_images_and_a_row_for_each_run() {
        let (meta, runs) = fixture();
        let md = report_md(&meta, &runs);
        for want in [
            "# AWS bench, 2026-12-16T10:00:00Z",
            "three c6g.medium in eu-central-1",
            "stafeto image: stafeto-test",
            "Linux image: al2023-ami-test-arm64",
            "open-loop rate: 4000 requests a second",
            "| 1 | stafeto | 9100 |",
            "| 2 | linux |",
            "| stafeto over linux |",
        ] {
            assert!(md.contains(want), "{want}\n{md}");
        }
        assert_eq!(
            md.lines()
                .filter(|l| l.starts_with("| 1 | ") || l.starts_with("| 2 | "))
                .count(),
            // The table of the runs and the table of the wire have a row for each run.
            8
        );
        let json = report_json(&meta, &runs);
        assert!(json.contains("\"machine\": \"c6g.medium\""), "{json}");
        assert_eq!(json.matches("\"system\":").count(), 4);
        assert!(json.contains("\"marks\": []"));
        assert!(!md.contains("ami-0") && !json.contains("i-0"));
        println!("{md}");
    }

    #[test]
    fn the_tcp_counters_of_a_run_stand_beside_its_longest_request() {
        let record = "system=linux\nround=1\nrate=4000\nseconds=30\nceiling=9000\ncount=1\n\
            bad=0\np50_us=1\np90_us=1\np99_us=1\np999_us=1\nmax_us=245000\nraw_p99_us=1\nraw_max_us=245000\n\
            lag_max_us=0\nmax_gap_us=0\ntcp_client.TcpRetransSegs=1\n\
            tcp_client.TcpExtTCPTimeouts=0\ntcp_client.TcpExtTCPLossProbes=2\n\
            tcp_server.TcpRetransSegs=3\n";
        let run = parse_run(record).unwrap();
        assert_eq!(run.tcp_recovery("client"), "1/0/2");
        assert_eq!(run.tcp_recovery("server"), "3/-/-");
        let (meta, mut runs) = fixture();
        assert_eq!(runs[0].tcp_recovery("server"), "-");
        runs[0] = run;
        assert!(report_md(&meta, &runs).contains("| 245.00 | - | - | 0.00 | 1/0/2 | 3/-/- |"));
        assert!(report_json(&meta, &runs).contains("\"tcp_client.TcpExtTCPLossProbes\": 2"));
    }

    #[test]
    fn the_cost_is_the_machines_the_addresses_and_the_volumes_by_the_hour() {
        // Three machines at 0.0388, two addresses at 0.005 and 20 GiB of gp3.
        let session_cost = |hours| session_cost(BENCH_TYPE, BENCH_TYPE, hours);
        let hour = 3.0 * 0.0388 + 2.0 * 0.005 + 20.0 * 0.0952 / 730.0;
        assert!((session_cost(1.0) - hour).abs() < 1e-9);
        assert!((session_cost(0.5) - hour / 2.0).abs() < 1e-9);
        // A session of the method, about 40 minutes with the setting, costs under 0.15 USD.
        assert!(session_cost(40.0 / 60.0) < 0.15);
        // The longest session the lifetime allows costs under 2 USD.
        assert!(session_cost(12.0) < 2.0);
    }

    #[test]
    fn size_pairs_validate_both_servers_before_calibration() {
        for datafs in [false, true] {
            let mut args = vec!["--sizes".into(), "1k,10k,256k".into()];
            if datafs {
                args.push("--datafs".into());
            }
            let runs = sizes(&args).unwrap();
            assert_eq!(runs.len(), 3);
            for (run, kib) in runs.iter().zip([1, 10, 256]) {
                assert_eq!(run.bytes.len(), kib * 1024);
                let prep = run.prep();
                assert_eq!(prep.contains("cp /etc/nginx/bench/"), datafs);
                assert!(prep.contains(if datafs {
                    "root /data/bench;"
                } else {
                    "root /etc/nginx/bench;"
                }));
                let linux =
                    linux_server_script("server", 8080, &run.path, 180, None, None, 64, None);
                assert!(linux.contains(&format!("http://server:8080/{kib}k.bin")));
                let script = client_script(
                    "192.168.100.201",
                    "192.168.100.202",
                    &run.path,
                    180,
                    &"A".repeat(600),
                    &Setup {
                        timeline: false,
                        half: false,
                        rounds: 2,
                        seconds: 30,
                        stafeto_port: 8080,
                        linux_mtu: None,
                        prep_b64: base64(prep.as_bytes()),
                        fixture_gate: run.gate(),
                        connections: 64,
                        rate: None,
                        stagger: true,
                        threads: 1,
                        cores: None,
                        no_linux: false,
                        no_stafeto: false,
                        obj_watch: false,
                        long_ceiling: false,
                    },
                );
                let data = wrapped(&script, 180).unwrap();
                assert!(
                    data.len() <= USER_DATA_MAX,
                    "user data: {} bytes",
                    data.len()
                );
                assert!(script.contains(&format!("P=/{kib}k.bin;")));
                assert!(script.contains("STAGGER=1"));
                let gate = script.find("wrong benchmark fixture").unwrap();
                assert!(
                    script.find("different bytes").unwrap() < gate
                        && gate < script.find("CA=$(ceiling").unwrap()
                );
                assert!(script.contains(&format!("= {} ]", kib * 1024)));
            }
        }
        for bad in ["", "1k,1k", "10k,", "2k", "../1k", "1k,10k;"] {
            assert!(sizes(&["--sizes".into(), bad.into()]).is_err());
        }
    }

    #[test]
    fn a_run_on_cores_places_both_servers_and_keeps_the_busy_time_of_each_cpu() {
        let linux =
            linux_server_script("server", 8080, "/index.html", 180, None, Some(4), 64, None);
        assert!(linux.contains("worker_processes 4;\nworker_cpu_affinity auto;"));
        let auto = linux_server_script("server", 8080, "/index.html", 180, None, None, 64, None);
        assert!(auto.contains("worker_processes auto;"));
        let client = client_script(
            "a",
            "b",
            "/index.html",
            180,
            "S0VZ",
            &Setup {
                timeline: false,
                half: false,
                rounds: 5,
                seconds: 30,
                stafeto_port: 8080,
                linux_mtu: None,
                prep_b64: "cHJlcA==".into(),
                fixture_gate: String::new(),
                connections: 256,
                rate: None,
                stagger: false,
                threads: 8,
                cores: Some(4),
                no_linux: false,
                no_stafeto: false,
                obj_watch: false,
                long_ceiling: false,
            },
        );
        assert!(client.contains("grep -q '^placement: ok' /root/prep.out"));
        assert!(client.contains("THREADS=8;") && client.contains("-t$THREADS"));
        for key in ["placement=", "ceiling_cpu_busy=", "open_cpu_busy="] {
            assert!(client.contains(&format!("echo \"{key}")), "{key}");
        }
        // The column names the workers of each server: the image runs both.
        assert!(client.contains("for s in nginx nginx-fast; do [ -r /var/run/$s.pid ]"));
        let prep = include_str!("../../tools/aws/prep-fast-cores.sh");
        assert!(prep.contains("placement: ok:") && prep.contains("taskset -c \"$cpus\""));

        let (mut meta, mut runs) = fixture();
        meta.cores = Some(4);
        meta.client = "c6gn.4xlarge".into();
        for r in &mut runs {
            r.placement = "1 2 3".into();
            r.ceiling_cpu_busy = "90 91 92 93".into();
            r.open_cpu_busy = "40 41 42 43".into();
        }
        let md = report_md(&meta, &runs);
        assert!(md.contains("Both servers run 4 core(s)"), "{md}");
        assert!(md.contains("| 1 2 3 | 90 91 92 93 | 40 41 42 43 |"), "{md}");
        assert!(md.contains("Spread over the runs"));
    }

    /// Which worker the placement ends: a second one of a CPU on any machine, and a worker
    /// on CPU 0, the network service's, from 3 cores on. On 2 cores a worker stays on CPU 0.
    #[test]
    fn the_placement_keeps_a_worker_on_cpu_0_on_2_cores_and_ends_it_from_3_on() {
        let prep = include_str!("../../tools/aws/prep-fast-cores.sh");
        let surplus = prep
            .split_once("# begin surplus\n")
            .and_then(|(_, rest)| rest.split_once("# end surplus\n"))
            .expect("the marks of the function")
            .0;
        let goes = |n: u32, cpu: u32, seen: &str| {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("set -e\n{surplus}surplus {n} {cpu} \"{seen}\""))
                .status()
                .expect("sh")
                .success()
        };
        assert!(!goes(1, 0, ""));
        assert!(!goes(2, 0, "") && !goes(2, 1, " 0") && !goes(2, 0, " 1"));
        assert!(goes(2, 0, " 0") && goes(2, 1, " 0 1"));
        for n in [3, 4, 8] {
            assert!(goes(n, 0, "") && goes(n, 0, " 1 2"), "{n}");
            assert!(!goes(n, 2, " 1") && goes(n, 1, " 1"), "{n}");
        }
    }

    #[test]
    fn the_scripts_carry_what_they_need_and_leave_no_placeholder() {
        let linux = linux_server_script(
            "10.0.0.201",
            8080,
            "/index.html",
            180,
            Some(1500),
            None,
            64,
            None,
        );
        let many =
            linux_server_script("10.0.0.201", 80, "/index.html", 180, None, None, 1024, None);
        assert!(many.contains("worker_connections 2048;"));
        assert!(many.contains("\nworker_rlimit_nofile 4096;\n"));
        assert!(linux.contains("worker_connections 512;"));
        assert!(linux.contains("http://10.0.0.201:8080/index.html"));
        assert!(!linux.contains('@'));
        let counters = "TCP_COUNTERS='TcpRetransSegs TcpExtTCPTimeouts TcpExtTCPLossProbes'";
        let client = client_script(
            "10.0.0.201",
            "10.0.0.202",
            "/index.html",
            180,
            "S0VZ",
            &Setup {
                timeline: false,
                half: false,
                rounds: 5,
                seconds: 30,
                stafeto_port: 8080,
                linux_mtu: None,
                prep_b64: "cHJlcA==".into(),
                fixture_gate: String::new(),
                connections: CONNECTIONS,
                rate: None,
                stagger: false,
                threads: 1,
                cores: None,
                no_linux: false,
                no_stafeto: false,
                obj_watch: false,
                long_ceiling: false,
            },
        );
        assert!(client.contains(counters) && client.contains("tcp_server."));
        assert!(
            !client.contains("@STAFETO@")
                && !client.contains("@KEY@")
                && !client.contains("@SUMMARY@")
        );
        assert!(client.contains("ROUNDS=5; SECS=30; CSECS=15; CONNS=64; THREADS=1; SHARE=50"));
        assert!(!client.contains("timeline prelude"));
        let timed = client_script(
            "a",
            "b",
            "/",
            180,
            "key",
            &Setup {
                timeline: true,
                half: false,
                rounds: 1,
                seconds: 30,
                stafeto_port: 8080,
                linux_mtu: None,
                prep_b64: String::new(),
                fixture_gate: String::new(),
                connections: 64,
                rate: None,
                stagger: false,
                threads: 1,
                cores: None,
                no_linux: false,
                no_stafeto: false,
                obj_watch: false,
                long_ceiling: false,
            },
        );
        assert!(timed.contains(
            "timeline prelude failed'\nsleep 2\nif [ $NOSTAF = 0 ]; then CA=$(ceiling $STAF); fi"
        ));
        let paced = client_script(
            "a",
            "b",
            "/",
            180,
            "key",
            &Setup {
                timeline: true,
                half: true,
                rounds: 1,
                seconds: 30,
                stafeto_port: 8080,
                linux_mtu: None,
                prep_b64: String::new(),
                fixture_gate: String::new(),
                connections: 64,
                rate: None,
                stagger: false,
                threads: 1,
                cores: None,
                no_linux: false,
                no_stafeto: false,
                obj_watch: false,
                long_ceiling: false,
            },
        );
        assert!(
            paced.contains("sleep 2\nper=$(awk -v c=$CONNS 'BEGIN {printf \"%.4f\", 36700 / c}'")
        );
        assert!(paced.contains("for server in \"$STAF\" \"$LIN\""));
        // Without `--stagger` the connections of the fixed-rate loads open 37 a millisecond.
        assert!(client.contains("STAGGER=0\n") && paced.contains("STAGGER=0\n"));
        assert!(paced.contains("k=$(((36700 + 999) / 1000)); [ \"$STAGGER\" = 1 ] && k=1; [ $k -lt $THREADS ] && k=$THREADS; [ $k -gt $CONNS ] && k=$CONNS\n"));
        assert!(paced.contains("--rps=$per -r $k --rate-period=1ms --log-file=/tmp/half."));
        let staggered = client_script(
            "a",
            "b",
            "/",
            180,
            "key",
            &Setup {
                stagger: true,
                threads: 1,
                cores: None,
                no_linux: false,
                no_stafeto: false,
                obj_watch: false,
                long_ceiling: false,
                ..Setup {
                    timeline: true,
                    half: true,
                    rounds: 1,
                    seconds: 30,
                    stafeto_port: 8080,
                    linux_mtu: None,
                    prep_b64: String::new(),
                    fixture_gate: String::new(),
                    connections: 64,
                    rate: None,
                    stagger: false,
                    threads: 1,
                    cores: None,
                    no_linux: false,
                    no_stafeto: false,
                    obj_watch: false,
                    long_ceiling: false,
                }
            },
        );
        assert!(staggered.contains("STAGGER=1\n"));
        assert!(
            staggered.contains("  k=$(( (RATE + 999) / 1000 ))\n  [ \"$STAGGER\" = 1 ] && k=1; [ $k -lt $THREADS ] && k=$THREADS\n")
        );
        assert!(paced.contains("exit 0\nif [ $NOSTAF = 0 ]; then CA=$(ceiling $STAF); fi"));
        assert!(client.contains("echo 'S0VZ' | base64 -d"));
        assert!(
            !client.contains("pip3") && !client.contains("hdrh") && client.contains("h2load --h1")
        );
        // The stafeto image takes the key pair for `user`; root is reached with doas.
        assert!(client.contains("then echo user; else echo ec2-user"));
        assert!(!client.contains("root@"));
        // The log of the latencies is made anew for each run, the stafeto clock is 100 Hz, and the
        // ceiling keeps its own output and reads /proc/stat around it.
        assert!(client.contains("rm -f /tmp/lat.tsv\n  h2load"));
        assert!(client.contains("allowance_line; sleep 1; done ) > /tmp/allowance.sec"));
        assert!(client.contains("echo \"allowance_seconds=") && client.contains("\"lost_count=\""));
        assert!(client.contains("if [ \"$1\" = \"$STAF\" ]; then echo 100;"));
        assert!(client.contains("> /tmp/ceil.out 2>&1"));
        assert!(client.contains("echo \"ceiling_busy_ticks=$((c1 - c0))\""));
        let diag = diag_script("10.0.0.201", "/index.html", 60);
        assert!(!diag.contains('@'));
        assert!(diag.contains("for port in 80 8080") && diag.contains("for c in 1 8 64"));
        assert!(diag.contains("-D 15 -c$c http://$STAF:$port$P"));
        // The rounds alternate: odd begin with stafeto, even with Linux.
        assert!(client.contains("set -- stafeto $STAF linux $LIN"));
        assert!(client.contains("set -- linux $LIN stafeto $STAF"));
        // The connections open a few at a time, the ceiling comes before the run, and the
        // machine ends itself.
        assert!(client.contains("-r $k --rate-period=1ms"));
        assert!(client.contains("shutdown -h +180"));
        assert!(linux.contains("shutdown -h +180"));
        let ceiling_at = client.find("c=$(ceiling $host)").unwrap();
        let load_at = client.find("--log-file=/tmp/lat.tsv").unwrap();
        assert!(ceiling_at < load_at);
        assert!(client.contains("summary.py /tmp/lat.tsv $RATE"));
        // The port of the stafeto server, the preparation and the counters of the wire.
        assert!(client.contains("procs_of()") && client.contains("\"proc.\" $1"));
        assert!(client.contains("SPORT=8080") && client.contains("PREP='cHJlcA=='"));
        assert!(!client.contains("@SPORT@") && !client.contains("@PREP@"));
        assert!(client.contains("eth_client.") && client.contains("irq_client="));
        assert!(linux.contains("MTU=1500") && !linux.contains("@MTU@"));
        // The settings of the Linux server are those of tools/nginx/nginx.conf.
        for line in [
            "sendfile off;",
            "tcp_nodelay on;",
            "keepalive_requests 100000000;",
            "output_buffers 2 32k;",
        ] {
            assert!(linux.contains(line), "{line}");
        }
    }

    #[test]
    fn a_given_rate_and_few_connections_reach_the_client_script() {
        let setup = |connections, rate| Setup {
            timeline: false,
            half: false,
            rounds: 3,
            seconds: 30,
            stafeto_port: 8080,
            linux_mtu: None,
            prep_b64: String::new(),
            fixture_gate: String::new(),
            connections,
            rate,
            stagger: false,
            threads: 1,
            cores: None,
            no_linux: false,
            no_stafeto: false,
            obj_watch: false,
            long_ceiling: false,
        };
        let one = client_script("a", "b", "/", 180, "key", &setup(1, Some(1900)));
        assert!(one.contains("CONNS=1;") && one.contains("\nFIXED=1900\n"));
        assert!(one.contains("[ -n \"$FIXED\" ] && { RATE=$FIXED; SHARE=given; }"));
        // h2load refuses more new connections a period than it has connections.
        assert!(one.contains("[ $k -gt $CONNS ] && k=$CONNS\n"));
        assert!(one.contains("h2load_says="));
        let data = wrapped(&one, 180).unwrap();
        assert!(
            data.len() <= USER_DATA_MAX,
            "user data: {} bytes",
            data.len()
        );
        let plain = client_script("a", "b", "/", 180, "key", &setup(64, None));
        assert!(plain.contains("\nFIXED=\n"));
        let ask = plain.find("emit idle.txt").unwrap();
        assert!(plain.find("emit run-$r-$sys.txt").unwrap() < ask);
        assert!(ask < plain.find("echo STAFETO-BENCH-DONE").unwrap());

        // The shell of the client reads the script.
        let shell = Command::new("bash")
            .args(["-n", "-c", &one])
            .status()
            .unwrap();
        assert!(shell.success());

        let (mut meta, runs) = fixture();
        meta.plan.insert("share".into(), "given".into());
        assert!(report_md(&meta, &runs).contains("(given by --rate, "));
    }

    #[test]
    fn a_load_that_made_no_request_and_the_request_after_idle_are_reported() {
        let record = b"system=stafeto\nround=1\nh2load_says=h2load: -r: too high for 10.0.0.1 \n";
        let recs = BTreeMap::from([("run-1-stafeto.txt".to_string(), record.to_vec())]);
        let (_, runs, bad) = collect(&recs);
        assert!(runs.is_empty());
        let md = empty_runs_md(&bad);
        assert!(
            md.contains("run-1-stafeto.txt: the load made no request; h2load says: h2load: -r")
        );
        assert_eq!(empty_runs_md(&[]), "");

        let idle = |text: &str| {
            let recs = BTreeMap::from([("idle.txt".to_string(), text.as_bytes().to_vec())]);
            idle_request(&recs).unwrap()
        };
        let (line, ok) = idle("idle_seconds=60\nstafeto=200 0.0012\nlinux=200 0.001\n");
        assert!(ok);
        assert!(line.contains(
            "request after 60 s with no load: stafeto answered 200 in 1.2 ms, Linux 200 in 1.0 ms"
        ));
        assert!(!idle("idle_seconds=60\nstafeto=000 5.0\nlinux=200 0.001\n").1);
        assert!(!idle("idle_seconds=60\n").1);
        assert!(idle_request(&BTreeMap::new()).is_none());
    }

    /// The summary counts latency from the time a request was due. Requests due every 1 ms; from
    /// the 11th on every request is sent 50 ms late (the generator stalled and went on from
    /// there) and each logs 1 ms: the time `h2load` logged shows no stall, the corrected latency
    /// carries it.
    #[test]
    fn archived_latency_records_keep_their_gaps_and_missing_fields() {
        // Round one: parity-step1 C-port80, parity-step4a A-nojumbo-64,
        // and aws-bench-2026-12-17 bench2-dir. Their client kept summaries.
        let runs: Vec<_> = include_str!("aws_bench_latency.txt")
            .split("\n\n")
            .map(|s| parse_run(s).unwrap())
            .collect();
        let md = report_md(&Meta::default(), &runs);
        let json = report_json(&Meta::default(), &runs);
        assert_eq!(runs.len(), 3);
        assert!(md.contains("6101 | 9202 | 11608 | 12898 | 22860 | 16336 | 10493.827"));
        assert!(md.contains("14760 | 16490 | 17428 | 17963 | 22806 | 17223 | 10128.205"));
        assert!(md.contains("2521 | 4667 | 6296 | 7000 | 8800 | 6742 | 10869.565"));
        assert!(
            json.contains("\"measured\": {\"p50_us\": null, \"p90_us\": null, \"p99_us\": 2147")
        );
        assert!(runs[0].marks().contains(&"generator"));
        assert!(!runs[2].marks().contains(&"generator"));
    }

    #[test]
    fn nearest_rank_and_pooled_counts_include_the_long_tail() {
        let dir = std::env::temp_dir().join(format!("bench-ranks-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let log = dir.join("lat.tsv");
        let summarize = |rate: &str, pool: bool| {
            let mut cmd = Command::new("python3");
            cmd.args(["-I", "-c", SUMMARY_PY]).arg(&log).arg(rate);
            if pool {
                cmd.arg(dir.join("pool"));
            }
            let result = cmd.output().unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            String::from_utf8(result.stdout).unwrap()
        };
        let rows: String = (1..=1000)
            .rev()
            .map(|i| format!("{}\t200\t{i}\n", i * 1000))
            .collect();
        std::fs::write(&log, &rows).unwrap();
        let first = key_values(&summarize("1000", true));
        for prefix in ["", "raw_", "pool_", "pool_raw_"] {
            assert_eq!(
                Latency::read(&first, prefix).md(),
                "500 | 900 | 990 | 999 | 1000"
            );
        }
        let diag = format!("port=80 connections=8\n{}", summarize("0", false));
        let (md, json) = diagnostic_report(&BTreeMap::from([(
            "diag-80-c8.txt".into(),
            diag.into_bytes(),
        )]));
        assert!(md.contains("80 | 8 | 1000 | 500 | 900 | 990 | 999 | 1000 | 1000"));
        assert!(json.contains("\"scheduled\":null"));
        assert!(json.contains("\"generator_line_us\":null"));
        std::fs::write(&log, "0\t200\t3000\n").unwrap();
        let second = summarize("1000", true);
        let run = parse_run(&format!(
            "system=linux\nround=2\nrate=1000\nseconds=1\nceiling=1000\n{second}"
        ))
        .unwrap();
        let json = report_json(&Meta::default(), std::slice::from_ref(&run));
        assert!(json.contains("\"count\": 1001, \"scheduled\": {\"p50_us\": 501"));
        assert!(
            report_md(&Meta::default(), &[run])
                .contains("pool (1001) | measured | 501 | 901 | 991 | 1000 | 3000")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_summary_counts_latency_from_the_time_a_request_was_due() {
        let Ok(py) = Command::new("python3").arg("--version").output() else {
            return;
        };
        if !py.status.success() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("stafeto-summary-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("summary.py"), SUMMARY_PY).unwrap();
        let mut log = String::new();
        for i in 0..100u64 {
            let late = if i >= 10 { 50_000 } else { 0 };
            log.push_str(&format!("{}\t200\t1000\n", 1_000_000 + i * 1000 + late));
        }
        std::fs::write(dir.join("lat.tsv"), log).unwrap();
        let o = Command::new("python3")
            .arg("-I")
            .arg(dir.join("summary.py"))
            .arg(dir.join("lat.tsv"))
            .arg("1000")
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let kv = key_values(&String::from_utf8_lossy(&o.stdout));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(kv["count"], "100");
        assert_eq!(kv["bad"], "0");
        // What h2load logged: 1 ms for every request.
        assert_eq!(kv["raw_p99_us"], "1000");
        // The schedule is set by the least late request (the first ten), so the others are 50 ms
        // behind it, and 90 of the 100 carry that lag.
        assert_eq!(kv["lag_max_us"], "50000");
        assert_eq!(kv["lag_p50_us"], "50000");
        assert_eq!(kv["lag_p99_us"], "50000");
        assert_eq!(kv["max_us"], "51000");
        assert_eq!(kv["p99_us"], "51000");
        assert_eq!(kv["p50_us"], "51000");
        assert_eq!(kv["p90_us"], "51000");
        assert_eq!(kv["p999_us"], "51000");
        assert_eq!(kv["max_gap_us"], "51000");
    }

    #[test]
    fn addresses_and_paths_are_checked() {
        assert_eq!(host_in("172.31.16.0/20", 201).unwrap(), "172.31.16.201");
        assert!(host_in("172.31.16.0/28", 201).is_err());
        assert!(valid_path("/index.html") && valid_path("/s/0000.bin"));
        for bad in ["index.html", "/", "/a b", "/../x", "/a;b", "/$(x)"] {
            assert!(!valid_path(bad), "{bad}");
        }
    }

    #[test]
    fn the_type_of_the_bench_is_allowed_and_the_limit_holds_three_machines() {
        assert!(ALLOWED_TYPES.contains(&BENCH_TYPE));
        assert!(MACHINES as usize <= MAX_LIVE);
    }
}
