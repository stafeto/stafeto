# The time of day and NTP

## The calendar

CLOCK_REALTIME starts at the time of the machine's source (`docs/posix-coverage.md`, "Absolute times") and then follows the time page of the clock service: the value at a counter instant plus a rate for the frequency and a rate for the offset being slewed out. A program reads it with no call. CLOCK_MONOTONIC is the counter and is never slewed.

A change of the calendar is one of two kinds. `clock_settime` and `settimeofday` step it, forward or back. `adjtime`, `adjtimex` and `clock_adjtime` change its rate. The frequency and a one-time correction of `adjtime` stay within 500 ppm each. A phase offset of the loop is at most 500 ms and is spread over the time of the loop, `2^(2 + tc)` seconds, at the rate that takes. That rate at the start is the one of Linux, and no bound of 500 ppm holds it, as in the clock discipline of NTPv4 (RFC 5905, appendix A.5.6.1); Linux then takes a share of what remains each second, and here the slew is linear until the next sample. The rate is 7 800 ppm for 500 ms with the constant that `ntpd` starts with (64 s), 125 000 ppm at most (4 s). `ntpd` slews 500 ms of a fresh boot out in some minutes, and a reading never goes back while the calendar is slewed. A change of the rates moves the calendar ahead by at most their difference over 1 ms: 16 us when `ntpd` turns a slew of 500 ms round, 251 us at the largest rates. A wait with a deadline on CLOCK_REALTIME in `sem_timedwait`, `pthread_cond_timedwait`, `mq_timedsend`, `mq_timedreceive` or a timed lock turns the deadline into the counter's scale as it begins; when a slew forward starts or grows during the wait, it can end late by up to 0.8 % of what remained (0.5 s in a minute) with the rates of `ntpd`. A step and a change of the rates need effective user 0. A status of `adjtimex` or `clock_adjtime` with a bit above 15 is refused with EINVAL and changes nothing.

The service publishes a new page with an exclusive store that fails when the service was preempted or 1 ms passed since it took the counter, and then it starts again. A reader takes the counter inside its snapshot of the page, so that a reader on any CPU sees a calendar that goes forward across a publication.

## NTP

The images have BusyBox `ntpd` as the client and it is off. `/etc/rc.d/ntpd` (`tools/rc/ntpd`) starts it at boot when `/etc/ntp.conf` exists:

```
server 169.254.169.123
```

Give three or more independent servers, so that `ntpd` can outvote a wrong one; on AWS the service of the cloud at 169.254.169.123 is at hand on every instance. A server line may name a port (`host:port`).

What `ntpd` does with the answers:

- The first setting of the clock after a boot may move it by any amount. `ntpd` waits until every server has answered twice, or for 20 s, and then applies an offset that more than half of the servers that answered are within 1 s of. With one server that is the server itself. With two that disagree there is no majority and the clock stays. With three servers of which two are silent, the one that answers decides.
- The first setting is remembered by the kernel until a reboot (`STA_PLL`), so a daemon that was started again keeps to what follows.
- After it, an offset over 1000 s is logged and not applied. An offset over 1 s and within 1000 s is a step, forward or back, as in `ntpd` elsewhere. A clock that was set wrong by more than 1000 s is corrected by `date -s` or a reboot.
- A time before 2026-01-01 is never applied.
- A daemon that finds the frequency of the clock at zero measures it once, as `ntpd` of NTPv4 does in the state FREQ (RFC 5905, section 11.3): what the server gained on the calendar over five minutes or more, beyond the slews ordered (`NTPD_FREQUENCY_SECONDS` in the environment of the daemon gives another number of seconds). The measurement starts on a sample with a round trip under 4 ms and ends when the round trips at its two ends bound the error to 3 ppm, after five minutes with round trips of 0.9 ms and later with slower ones. It starts again after a step, an offset of 0.5 s or more, a change of server and an interval that stands apart from the others by more than the round trips allow (a jump of the clock); a figure over 500 ppm is left out. A clock with no such pair of samples is left to the loop alone, which holds the frequency for eleven updates or more and then learns it over hours. Public servers across the internet often answer later than that, and with them a clock that drifts 50 ppm stays more than 10 ms off for hours. In the host model (`lib/posix-time`), with a constant drift of 50 ppm or less and round trips of 2 ms or less, the offset stays within 10 ms from the fifteenth minute; with round trips of 3 ms the measurement ends too late for that (17 ms).
- A reply counts when it comes from the address and port of the server, in the mode of a server, with the cookie of the query (64 bits from `getrandom`). A server that answers nothing, or with a packet `ntpd` refuses, leaves the clock as it was.

These rules are in the build of BusyBox (`tools/build-busybox.py`), whose sources stay GPL-2.0-only. NTP without authentication trusts the network between the guest and its servers: whoever can read the queries can answer in a server's name and move the clock within these limits.

The timestamps of NTP count seconds in 32 bits. After February 2036 a server's time reads as one before 2026 and is left out, so the clock runs on with no correction.

## Probe

`cargo xtask net-ntp` boots the shell image with the network on two CPUs against NTP servers of the host: the boot script with and without the file, the seeds of `rand`, a silent server, a server of 2001, the first setting with two servers that disagree and with three of which one is a year off, the slew, an offset over 1000 s (also after a restart of `ntpd`), the readings under changes of the rates, the absolute waits on a slow and on a stepped clock, and replies that are no answer of the server (another mode or source, a short packet, another cookie, strata 0 and 16), and the measurement of the frequency against a server that runs 200 ppm fast, over one minute. It takes four boots, which `ci` runs as four jobs: `cargo xtask net-ntp first` (the boot script without the file, the cost of a read, the seeds, the silent server and that of 2001, the two first settings, the slew), `far` (the offset over 1000 s), `rest` (the changes of the rates, the absolute waits, the replies, the boot script with the file) and `frequency`. `cargo xtask net-ntp majority` and `cargo xtask net-ntp replies` run those parts alone. `cargo xtask net-ntp breaks` runs both with a BusyBox of its own, built in `target/busybox-utils-break` by `tools/build-busybox.py --ntpd-break` (the first setting from one server alone, a reply from any address in any mode), where each must fail, and then delays each publication of the page by 5 ms and checks that the reading goes back only without the check of the counter. `cargo xtask net-ntp cost [hvf]` measures a read alone, and `cargo xtask net-ntp publish [hvf]` runs two readers for ten minutes under a change of the rates each 500 us.
