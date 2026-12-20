# nginx-fast on 8080 with the page from a layer of the image (/etc/nginx/mime.types), the image's
# own count of workers (one), and no counters of the stack on the console (STAFETO_FAST_STATS stays
# unset, so the worker writes nothing to the tty while it serves).
c=/etc/nginx/nginx-fast-try.conf
sed -e 's#root /www;#root /etc/nginx;#' $c > /tmp/f.conf
cat /tmp/f.conf > $c
grep -E 'root|listen|worker_processes|env' $c
fp=$(cat /var/run/nginx-fast.pid 2>/dev/null)
echo "nginx-fast pid: $fp"
kill "$fp"
sleep 12
echo "pid now: $(cat /var/run/nginx-fast.pid 2>/dev/null)"
for p in /proc/[0-9]*; do n=$(cat $p/comm 2>/dev/null); case $n in nginx*) echo "$n ${p#/proc/}";; esac; done
ls -l /etc/nginx/mime.types
