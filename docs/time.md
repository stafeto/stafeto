# The time of day and NTP

## The calendar

CLOCK_REALTIME starts at the time of the machine's source (`docs/posix-coverage.md`, "Absolute times") and then follows the time page of the clock service: the value at a counter instant plus a rate for the frequency and a rate for the offset being slewed out. A program reads it with no call. CLOCK_MONOTONIC is the counter and is never slewed.

A change of the calendar is one of two kinds. `clock_settime` and `settimeofday` step it, forward or back. `adjtime`, `adjtimex` and `clock_adjtime` change its rate: each of the two rates stays within 500 ppm (1000 ppm together at most), a phase offset of the loop is at most 500 ms, and a reading never goes back while the calendar is slewed. A step and a change of the rates need effective user 0.

The service publishes a new page with an exclusive store that fails when the service was preempted or 1 ms passed since it took the counter, and then it starts again. A reader takes the counter inside its snapshot of the page, so that a reader on any CPU sees a calendar that goes forward across a publication.

## NTP

The images have BusyBox `ntpd` as the client and it is off. `/etc/rc.d/ntpd` (`tools/rc/ntpd`) starts it at boot when `/etc/ntp.conf` exists:

```
server 169.254.169.123
```

Give three or more independent servers, so that `ntpd` can outvote a wrong one; on AWS the service of the cloud at 169.254.169.123 is at hand on every instance. A server line may name a port (`host:port`).

What `ntpd` does with the answers:

- The first accepted answer may move the clock by any amount. An offset over 1 s is a step; a smaller one is slewed.
- After it, an offset over 1000 s is logged and not applied. An offset over 1 s and within 1000 s is a step, forward or back, as in `ntpd` elsewhere.
- A time before 2026-01-01 is never applied.
- A server that answers nothing, or that answers with a packet `ntpd` refuses, leaves the clock as it was.

The last two limits are in the build of BusyBox (`tools/build-busybox.py`), whose sources stay GPL-2.0-only. NTP without authentication trusts the network between the guest and its servers: whoever can answer in a server's name can move the clock within these limits.

## Probe

`cargo xtask net-ntp` boots the shell image with the network on two CPUs against an NTP server of the host: the boot script with and without the file, a silent server, a server of 2001, the first step, the slew, an offset over 1000 s, the readings under changes of the rates and the absolute waits on a slow and on a stepped clock. `cargo xtask net-ntp breaks` delays each publication of the page by 5 ms and checks that the reading goes back only without the check of the counter.
