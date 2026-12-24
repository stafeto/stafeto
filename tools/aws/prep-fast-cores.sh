# The placement of nginx-fast for a run on N cores (`cargo xtask aws bench --cores N`, stafeto#1283),
# on an image of `aws image --all-cpus`, run as root on the server over SSH before the load.
#
# The network service and its switch stay on CPU 0 and the other services on CPUs 0 and 1 (init's
# table), so the workers of nginx-fast get CPUs 1 to N-1, one each; with one CPU the one worker is
# on CPU 0. The mask goes to the loop of /etc/rc.d/fast (its next nginx-fast and the workers it
# forks are placed within it), and the loop's own grant of memory stays.
set -e
n=$(grep -c ^processor /proc/cpuinfo)
if [ "$n" -gt 1 ]; then
    w=$((n - 1))
    cpus=1
    [ "$n" -gt 2 ] && cpus=1-$((n - 1))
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
loop=$(stat_field "$(cat $pid)" 4)
taskset -p -c "$cpus" "$loop"
for try in 1 2 3; do
    kill "$(cat $pid)"
    sleep 12
    master=$(cat $pid)
    on=
    count=0
    stacked=0
    for p in /proc/[0-9]*; do
        p=${p#/proc/}
        [ "$(stat_field "$p" 4)" = "$master" ] || continue
        c=$(stat_field "$p" 39)
        case " $on " in *" $c "*) stacked=1 ;; esac
        [ "$n" -gt 1 ] && [ "$c" = 0 ] && stacked=1
        on="$on $c"
        count=$((count + 1))
    done
    echo "placement: try $try: $count worker(s) on CPUs$on"
    if [ "$count" = "$w" ] && [ "$stacked" = 0 ]; then
        echo "placement: ok: $n CPUs, network service on CPU 0, $w worker(s) of nginx-fast, mask $cpus, on CPUs$on"
        exit 0
    fi
done
echo "placement: failed"
exit 1
