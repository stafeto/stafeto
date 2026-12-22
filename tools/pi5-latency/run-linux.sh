#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
#
# One Linux run of the comparison with stafeto on a board: the phases idle (60 s) and hostile
# (300 s) of tests/wake-latency, the measuring thread of lat-measure.c at SCHED_FIFO 80 on CPU 0
# and, in the hostile phase, the load of lat-load.c at SCHED_OTHER on all CPUs. As root.
#
# With RATES ("HOG_HZ CHURN_HZ", rounds a second on each CPU) the load is paced (lat-load.c).
#
# usage: run-linux.sh DIR [RATES]     (lat-measure and lat-load beside this script)
set -u
BIN=$(dirname "$(readlink -f "$0")")
D=${1:?directory}
RATES=${2:-}
mkdir -p "$D"
temp() { echo "$(date +%s.%N) $(vcgencmd measure_temp 2>/dev/null) $(vcgencmd get_throttled 2>/dev/null) $(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null)"; }
echo performance | tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor > /dev/null
{
  echo "kernel=$(uname -r)"; echo "version=$(uname -v)"; echo "nproc=$(nproc)"
  echo "governors=$(cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor | sort | uniq -c | tr '\n' ' ')"
  echo "freq_khz=$(cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_cur_freq | tr '\n' ' ')"
  echo "sched_rt_runtime_us=$(cat /proc/sys/kernel/sched_rt_runtime_us)"
  echo "config_preempt=$(grep -hE '^CONFIG_PREEMPT' /boot/config-$(uname -r) 2>/dev/null | tr '\n' ' ')"
  echo "tick=$(grep -hE '^CONFIG_(HZ|NO_HZ)[A-Z_]*=' /boot/config-$(uname -r) 2>/dev/null | tr '\n' ' ')"
  echo "load_before=$(cat /proc/loadavg)"; echo "rates=${RATES:-saturating}"
} > "$D/env.txt"
temp > "$D/temp-start.txt"
sleep 20
"$BIN"/lat-measure 60 idle 0 > "$D/rec-idle.txt"
temp > "$D/temp-after-idle.txt"
"$BIN"/lat-load 4 $RATES > "$D/load.txt" &
LOAD=$!
date +%s.%N > "$D/load-start.txt"
"$BIN"/lat-measure 300 hostile 0 mhz > "$D/rec-hostile.txt"
temp > "$D/temp-end-load.txt"
date +%s.%N > "$D/load-stop.txt"
kill -TERM $LOAD
wait $LOAD
sleep 2
temp > "$D/temp-end.txt"
echo "freq_khz_end=$(cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_cur_freq | tr '\n' ' ')" >> "$D/env.txt"
touch "$D/done"
