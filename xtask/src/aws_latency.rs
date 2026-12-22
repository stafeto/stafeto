// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask aws bench --latency`: the wake-up latency of stafeto against stock Linux and
//! Linux with PREEMPT_RT in one session (stafeto#997).
//!
//! Three machines of one type, none talking to another: the stafeto image of `aws image --wake`
//! (its program `tests/wake-latency` measures itself and writes its records on the console), an
//! Ubuntu 24.04 arm64 machine and a Debian 13 arm64 machine, each running cyclictest of rt-tests
//! under stress-ng from its user data. The Debian machine measures twice: with its stock kernel,
//! then, after it installs `linux-image-rt-arm64` (the PREEMPT_RT kernel of Debian, in the main
//! archive, no subscription) and reboots, with that kernel, so the two Debian rows share the
//! userland and the kernel version line. Ubuntu's own realtime kernel needs an Ubuntu Pro token
//! on arm64, which the project does not hold. Every result comes back as a gzip and base64
//! record on the console (the framing of `neighbour`), the same text for the three systems
//! (`wake_latency::Rec`), so the group has no port open to the Mac.

use super::*;
use crate::wake_latency::{Rec, STAFETO_PHASES, late_at, table};

const LATENCY_LIFETIME_HOURS: u64 = 2;
const WAIT_SECS: u64 = 60 * 60;
const IDLE_SECS: u64 = 60;
const LOAD_SECS: u64 = 300;
const MACHINES: u32 = 3;
const PUBLIC_ADDRESSES: u32 = 2;
const VOLUME_GIB: u32 = 20;

/// The on-demand price of the type in USD per hour (unverified, like `PRICE_BENCH`: the c6g.large
/// is twice the c6g.medium).
fn price(ty: &str) -> f64 {
    if ty == "c6g.large" { 0.0744 } else { 0.0372 }
}

fn session_cost(ty: &str, hours: f64) -> f64 {
    (f64::from(MACHINES) * price(ty)
        + f64::from(PUBLIC_ADDRESSES) * PRICE_IPV4
        + volume_rate(&[VOLUME_GIB]))
        * hours
}

/// The program of the Linux machines, written to `/usr/local/bin/lat.sh` by their user data and
/// run as `lat.sh <step>`. Its settings are in `/etc/lat.env`.
const LAT_SH: &str = r##"#!/bin/bash
. /etc/lat.env
O=/dev/console
emit() { local n="$1"; { echo "STAFETO-BEGIN $n"; gzip -9 -c | base64 -w 160; echo "STAFETO-END $n"; } > $O; sleep 4; }
fail() { echo "$*" | emit failed-$LABEL.txt; echo "LAT-FAILED $LABEL" > $O; exit 1; }
# The text of a record from the histogram of cyclictest: the lower edge of each bucket in
# microseconds and its count, the keys of the stafeto program.
record() { # label phase file
  awk -v sys="$1" -v ph="$2" -v cpus="$(nproc)" -v kern="$(uname -r)" '
    /^# Min Latencies:/ { min = $NF + 0 }
    /^# Max Latencies:/ { max = $NF + 0 }
    /^# Histogram Overflows:/ { for (i = 4; i <= NF; i++) over += $i }
    /^[0-9]+ +[0-9]+/ { c = 0; for (i = 2; i <= NF; i++) c += $i; if (c > 0) { n += c; sum += ($1 + 0) * c; lines = lines $1 + 0 " " c "\n" } }
    END {
      printf "system=%s\nphase=%s\nkernel=%s\ncpus=%d\nperiod_us=1000\nn=%.0f\nmin_ns=%.0f\nmax_ns=%.0f\nsum_ns=%.0f\nover_10ms=%.0f\nhist=1us<10ms\n%s", sys, ph, kern, cpus, n + over, min * 1000, max * 1000, sum * 1000, over, lines }' "$3"
}
phase() { # phase seconds load
  local ph=$1 secs=$2 load=$3 n sp=""
  n=$(nproc)
  if [ "$load" = 1 ]; then
    stress-ng --cpu $n --fork $n --pthread $n --pthread-max 128 --malloc $n --malloc-bytes 4m --malloc-max 16 --timeout $((secs + 40))s > /tmp/stress-$LABEL-$ph.log 2>&1 &
    sp=$!
    sleep 15
  fi
  cyclictest -t1 -a0 -p80 -i1000 -m -D $secs -h 10000 -q > /tmp/ct-$LABEL-$ph.txt 2> /tmp/ct-$LABEL-$ph.err
  if [ -n "$sp" ]; then kill $sp; sleep 1; kill -9 $sp 2>/dev/null; wait $sp 2>/dev/null; pkill -x stress-ng 2>/dev/null; pkill -9 -x stress-ng 2>/dev/null; fi
  [ -s /tmp/ct-$LABEL-$ph.txt ] || { cat /tmp/ct-$LABEL-$ph.err | emit failed-$LABEL.txt; fail "cyclictest gave no output"; }
  record $LABEL $ph /tmp/ct-$LABEL-$ph.txt | emit $LABEL-$ph.txt
  emit $LABEL-$ph.raw < /tmp/ct-$LABEL-$ph.txt
  sleep 10
}
measure() {
  {
    echo "label=$LABEL"; echo "uname=$(uname -a)"; echo "cmdline=$(cat /proc/cmdline)"; echo "nproc=$(nproc)"
    echo "cyclictest=$(timeout 5 cyclictest --help 2>&1 | head -1)"; echo "stress-ng=$(timeout 5 stress-ng --version 2>&1 | head -1)"
    echo "sched_rt_runtime_us=$(cat /proc/sys/kernel/sched_rt_runtime_us)"
    echo "preempt=$(cat /sys/kernel/debug/sched/preempt 2>/dev/null)"
    echo "config_preempt=$(timeout 5 zcat /proc/config.gz 2>/dev/null | grep -E '^CONFIG_PREEMPT' | tr '\n' ' ')$(grep -hE '^CONFIG_PREEMPT' /boot/config-$(uname -r) 2>/dev/null | tr '\n' ' ')"
    echo "tick=$(grep -hE '^CONFIG_(HZ|NO_HZ)[A-Z_]*=' /boot/config-$(uname -r) 2>/dev/null | tr '\n' ' ')"
    echo "processes_before=$(ps -e --no-headers | wc -l)"; echo "load_before=$(cat /proc/loadavg)"
  } | emit env-$LABEL.txt
  phase idle $IDLE_SECS 0
  phase hostile $LOAD_SECS 1
  echo "LAT-DONE $LABEL" > $O
}
export DEBIAN_FRONTEND=noninteractive
case "$1" in
  stock)
    systemctl stop unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null
    apt-get update > /tmp/apt.out 2>&1
    apt-get install -y rt-tests stress-ng >> /tmp/apt.out 2>&1 || { tail -n 30 /tmp/apt.out | emit apt.txt; fail "apt install rt-tests stress-ng failed"; }
    command -v cyclictest > /dev/null || fail "no cyclictest"
    sleep 60
    LABEL=$DISTRO-stock; measure
    if [ "$DISTRO" = debian ]; then
      apt-get install -y linux-image-rt-arm64 >> /tmp/apt.out 2>&1 || { tail -n 30 /tmp/apt.out | emit apt.txt; fail "apt install linux-image-rt-arm64 failed"; }
      RTK=$(ls /boot/vmlinuz-*-rt-arm64 | sed 's|/boot/vmlinuz-||' | sort -V | tail -n 1)
      [ -n "$RTK" ] || fail "no rt kernel in /boot"
      sed -i 's/^GRUB_DEFAULT=.*/GRUB_DEFAULT=saved/' /etc/default/grub
      grep -q '^GRUB_DEFAULT=saved' /etc/default/grub || echo 'GRUB_DEFAULT=saved' >> /etc/default/grub
      update-grub > /tmp/grub.out 2>&1
      grub-set-default "Advanced options for Debian GNU/Linux>Debian GNU/Linux, with Linux $RTK" || fail "grub-set-default"
      cat > /etc/systemd/system/lat-rt.service <<'UNIT'
[Unit]
Description=wake-up latency on the rt kernel
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/bin/lat.sh rt
[Install]
WantedBy=multi-user.target
UNIT
      systemctl enable lat-rt.service
      echo "LAT-REBOOT rt $RTK" > $O
      sleep 5; reboot
    fi
    ;;
  rt)
    shutdown -h +70
    systemctl stop unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null
    uname -v | grep -q PREEMPT_RT || { uname -a | emit failed-notrt.txt; fail "the running kernel is not PREEMPT_RT"; }
    sleep 90
    LABEL=$DISTRO-rt; measure
    ;;
esac
"##;

/// The user data of a Linux machine: the files, then the first step; the machine ends itself
/// after `minutes`.
fn linux_script(distro: &str, minutes: u64) -> String {
    format!(
        "#!/bin/bash\nexec 2>/dev/null\nshutdown -h +{minutes}\ncat > /etc/lat.env <<'ENV'\nDISTRO={distro}\nIDLE_SECS={IDLE_SECS}\nLOAD_SECS={LOAD_SECS}\nENV\ncat > /usr/local/bin/lat.sh <<'LATSH'\n{LAT_SH}LATSH\nchmod 755 /usr/local/bin/lat.sh\nexec /usr/local/bin/lat.sh stock\n"
    )
}

fn newest_image(owner: &str, pattern: &str) -> Result<String, String> {
    aws(&[
        "ec2",
        "describe-images",
        "--owners",
        owner,
        "--filters",
        &format!("Name=name,Values={pattern}"),
        "Name=architecture,Values=arm64",
        "Name=state,Values=available",
        "--query",
        "sort_by(Images,&CreationDate)[-1].ImageId",
    ])
}

fn image_label(ami: &str) -> String {
    aws(&[
        "ec2",
        "describe-images",
        "--image-ids",
        ami,
        "--query",
        "Images[0].Name",
    ])
    .map(|n| redact(&n))
    .unwrap_or_default()
}

/// The records of a console under their names, the three copies of the stafeto program's
/// folded into one.
fn save(out: &Path, prefix: &str, got: &mut BTreeMap<String, Vec<u8>>, text: &str) {
    for (k, v) in records(text) {
        let name = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}-{}", k.trim_start_matches("wake-"))
        };
        if got.get(&name) != Some(&v) {
            let _ = std::fs::write(out.join("records").join(&name), &v);
            println!("latency: record {name}");
            got.insert(name, v);
        }
    }
}

pub(super) fn run(args: &[String]) -> Result<(), String> {
    let stafeto_ami = flag(args, "--stafeto-ami")
        .ok_or("bench --latency needs --stafeto-ami (an image of `aws image --wake`)")?;
    let ty = flag(args, "--type").unwrap_or_else(|| "c6g.medium".into());
    if !ALLOWED_TYPES.contains(&ty.as_str()) || !ty.starts_with("c6g.") {
        return Err(format!(
            "--latency runs on c6g.medium or c6g.large, not {ty}"
        ));
    }
    let ubuntu_ami = match flag(args, "--ubuntu-ami") {
        Some(a) => a,
        None => newest_image(
            "099720109477",
            "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-arm64-server-*",
        )?,
    };
    let debian_ami = match flag(args, "--debian-ami") {
        Some(a) => a,
        None => newest_image("136693071363", "debian-13-arm64-*")?,
    };
    let s = Session::open(flag(args, "--session"))?;
    let lifetime = LATENCY_LIFETIME_HOURS;
    let expires = utc_stamp(now_epoch() + lifetime * 3600);
    let started = Instant::now();
    let result = (|| {
        let group = pair_group(&s, true)?;
        assert_pair(&group, true)?;
        let out = s.dir.join("latency");
        std::fs::create_dir_all(out.join("records")).map_err(|e| e.to_string())?;
        let launch_one = |ami: &str, user_data: Option<&Path>, public: bool| {
            launch(
                &s,
                &Launch {
                    ami,
                    ty: &ty,
                    user_data,
                    extra_snapshot: None,
                    group: Some(&group),
                    public_ip: public,
                    private_ip: None,
                    key_name: None,
                    expires: Some(&expires),
                    placement: None,
                    iam_profile: None,
                },
            )
            .map(|r| r.0)
        };
        let ubuntu_file = s.dir.join("lat-ubuntu.sh");
        let debian_file = s.dir.join("lat-debian.sh");
        std::fs::write(&ubuntu_file, linux_script("ubuntu", lifetime * 60))
            .map_err(|e| e.to_string())?;
        std::fs::write(&debian_file, linux_script("debian", lifetime * 60))
            .map_err(|e| e.to_string())?;
        let stafeto_id = launch_one(&stafeto_ami, None, false)?;
        let ubuntu_id = launch_one(&ubuntu_ami, Some(&ubuntu_file), true)?;
        let debian_id = launch_one(&debian_ami, Some(&debian_file), true)?;
        println!(
            "latency: machines {}, {}, {} are up ({ty}); waiting for the records (at most {} min)",
            redact(&stafeto_id),
            redact(&ubuntu_id),
            redact(&debian_id),
            WAIT_SECS / 60
        );
        let begun = Instant::now();
        let (mut staf, mut ubu, mut deb) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
        let (mut ct, mut cu, mut cd) = (String::new(), String::new(), String::new());
        let finished = loop {
            std::thread::sleep(Duration::from_secs(20));
            ct = console(&stafeto_id).unwrap_or(ct);
            cu = console(&ubuntu_id).unwrap_or(cu);
            cd = console(&debian_id).unwrap_or(cd);
            save(&out, "stafeto", &mut staf, &ct);
            save(&out, "", &mut ubu, &cu);
            save(&out, "", &mut deb, &cd);
            let done = ct.contains("wake done")
                && cu.contains("LAT-DONE ubuntu-stock")
                && cd.contains("LAT-DONE debian-rt");
            let failed = cu.contains("LAT-FAILED") || cd.contains("LAT-FAILED");
            if done || failed || begun.elapsed() > Duration::from_secs(WAIT_SECS) {
                break done;
            }
        };
        // The console of an instance trails it by up to a minute.
        std::thread::sleep(Duration::from_secs(60));
        for (id, name, got, prefix) in [
            (&stafeto_id, "stafeto-console.log", &mut staf, "stafeto"),
            (&ubuntu_id, "ubuntu-console.log", &mut ubu, ""),
            (&debian_id, "debian-console.log", &mut deb, ""),
        ] {
            let text = console(id).unwrap_or_default();
            save(&out, prefix, got, &text);
            let _ = std::fs::write(out.join(name), redact(&text));
        }
        let mut all: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        all.extend(staf);
        all.extend(ubu);
        all.extend(deb);
        let mut rows: Vec<(String, Rec)> = Vec::new();
        let mut wanted: Vec<(String, String)> = STAFETO_PHASES
            .iter()
            .map(|(ph, _)| ("stafeto".to_string(), ph.to_string()))
            .collect();
        for label in ["ubuntu-stock", "debian-stock", "debian-rt"] {
            for ph in ["idle", "hostile"] {
                wanted.push((label.to_string(), ph.to_string()));
            }
        }
        for (label, ph) in &wanted {
            if let Some(b) = all.get(&format!("{label}-{ph}.txt")) {
                match Rec::parse(&String::from_utf8_lossy(b)) {
                    Ok(r) => {
                        let level = r.kv.get("level").map_or(String::new(), |l| format!(" {l}"));
                        rows.push((format!("{label}{level}"), r));
                    }
                    Err(e) => eprintln!("latency: {label}-{ph}.txt: {e}"),
                }
            }
        }
        let mut late = String::new();
        for (ph, _) in STAFETO_PHASES {
            if let Some(b) = all.get(&format!("stafeto-{ph}.txt")) {
                let at = late_at(&String::from_utf8_lossy(b));
                let list: Vec<String> = at
                    .iter()
                    .map(|(t, us)| format!("{t:.3} s {us} us"))
                    .collect();
                late.push_str(&format!(
                    "- stafeto {ph}: {}\n",
                    if list.is_empty() {
                        "none".into()
                    } else {
                        list.join(", ")
                    }
                ));
            }
        }
        let md = format!(
            "# Wake-up latency (stafeto#997)\n\n{}\n\nmachine type {ty}, region {REGION}, stafeto image {}, Ubuntu image {}, Debian image {}\n\n{}",
            utc_stamp(now_epoch()),
            redact(&image_label(&stafeto_ami)),
            image_label(&ubuntu_ami),
            image_label(&debian_ami),
            table(&rows)
        );
        let md = format!(
            "{md}\nstafeto wake-ups later than 50 us, by the time in the phase (the first 64 of each):\n\n{late}"
        );
        std::fs::write(out.join("latency.md"), &md).map_err(|e| e.to_string())?;
        println!("{md}");
        println!("latency: the records and consoles are in {}", out.display());
        if !finished || rows.len() != wanted.len() {
            return Err(format!(
                "{} of {} rows came back (finished: {finished}); see {}",
                rows.len(),
                wanted.len(),
                out.display()
            ));
        }
        Ok(())
    })();
    let ended = clean(&s, false);
    let hours = started.elapsed().as_secs_f64() / 3600.0;
    println!(
        "estimated cost of this session: {:.3} USD ({hours:.2} h of {MACHINES} x {ty})",
        session_cost(&ty, hours)
    );
    match (result, ended) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) => Err(e),
        (Ok(()), Err(c)) => Err(c),
        (Err(e), Err(c)) => Err(format!("{e}; and the clean failed: {c}")),
    }
}
