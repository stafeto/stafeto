# The placement of nginx-fast for a run on N cores (`cargo xtask aws bench --cores N`, stafeto#1283),
# on an image of `aws image --all-cpus`, run as root on the server over SSH before the load.
#
# The network service and its switch stay on CPU 0 and the other services on CPUs 0 and 1 (init's
# table). On 2 cores nginx-fast gets 2 workers, on CPUs 0 and 1: on a c6g.large that answered
# 173,681 requests a second, one worker on CPU 1 answered 100,918 (4,380-byte page, stafeto#1283).
# From 3 cores on the workers get CPUs 1 to N-1, one each; with one CPU the one worker is on
# CPU 0. A process sets the CPU mask of its own alone here, so the loop of /etc/rc.d/fast is
# ended and a loop like it starts under `taskset`: the master and the workers it forks are placed
# within the mask. The workers still take their places of the grant of memory, which goes by
# descent from the shell's launcher.
set -e
n=$(grep -c ^processor /proc/cpuinfo)
if [ "$n" -gt 2 ]; then
    w=$((n - 1))
    cpus=1-$((n - 1))
elif [ "$n" = 2 ]; then
    w=2
    cpus=0-1
else
    w=1
    cpus=0
fi
conf=/etc/nginx/nginx-fast-try.conf
sed "s/^worker_processes .*/worker_processes $w;/" "$conf" > /tmp/cores.conf
cat /tmp/cores.conf > "$conf"
# `--wake-counts`: the process says every second how its sleeps ended (`fast: wakes`), and how
# many sleeps ran to their deadline with a frame already waiting (`deadline_found`), which is what
# a lost wake looks like (stafeto#786).
if [ "${wake_counts:-0}" = 1 ]; then
    sed '1i\
env STAFETO_FAST_WAKES=1;' "$conf" > /tmp/cores.conf
    cat /tmp/cores.conf > "$conf"
fi
pid=/var/run/nginx-fast.pid
# A field of /proc/PID/stat, counted as proc(5) counts them (the name may hold spaces).
stat_field() { sed 's/.*) //' "/proc/$1/stat" 2> /dev/null | cut -d' ' -f$(($2 - 2)); }
# begin surplus
# Whether a worker on CPU $2 of a machine of $1 CPUs has to go, with workers on the CPUs "$3"
# counted before it: a second worker of a CPU, or one on CPU 0 from 3 cores on.
surplus() {
    case " $3 " in *" $2 "*) return 0 ;; esac
    [ "$1" -gt 2 ] && [ "$2" = 0 ]
}
# end surplus
master=$(cat $pid)
loop=$(stat_field "$master" 4)
kill "$loop" "$master"
sleep 8
taskset -c "$cpus" sh -c 'trap "" HUP; while :; do /bin/nginx-fast -c "$1"; sleep 1; done' fast "$conf" < /dev/null > /dev/console 2>&1 &
sleep 12
# The CPU of a new worker is chosen by load, and among equal CPUs the one after the last choice:
# two workers may land on one CPU. One of such a pair is ended, the master starts another, and so
# on until every worker has a CPU of its own.
# No `seq` on stafeto.
try=0
while [ $try -lt 30 ]; do
    try=$((try + 1))
    master=$(cat $pid)
    on=
    count=0
    extra=
    for p in /proc/[0-9]*; do
        p=${p#/proc/}
        [ "$(stat_field "$p" 4)" = "$master" ] || continue
        c=$(stat_field "$p" 39)
        surplus "$n" "$c" "$on" && extra=$p
        on="$on $c"
        count=$((count + 1))
    done
    echo "placement: try $try: $count worker(s) on CPUs$on"
    if [ "$count" = "$w" ] && [ -z "$extra" ]; then
        echo "placement: ok: $n CPUs, network service on CPU 0, $w worker(s) of nginx-fast, mask $cpus, on CPUs$on"
        exit 0
    fi
    [ "$count" = "$w" ] && kill "$extra"
    sleep 5
done
echo "placement: failed"
exit 1
