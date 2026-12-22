# Booting on a Raspberry Pi 5

`cargo xtask pi5 [--marks] [--watchdog SECONDS] [--limit SECONDS] [--out DIR]` builds the files that boot the shell on a Raspberry Pi 5 (BCM2712, Cortex-A76) from the card of the board: a kernel image, a boot image (the shell image with init's table `table-pi5`), a command line file and a `tryboot.txt`. The files go to the first partition under their own names; `config.txt`, `cmdline.txt` and the files of the board's own system stay. `reboot "0 tryboot"` in the board's own system then boots them once: the firmware reads `tryboot.txt` for that boot and the next reset returns to the normal boot.

The console is the debug UART of the board (the PL011 of the SoC bus), as the firmware left it.

## How a boot ends

- A panic and the exit of init that asks to power off end in PSCI SYSTEM_RESET (kernel feature `stop-reset`, and `stafeto.panic=reset` on the command line). A SYSTEM_OFF leaves this board halted until its power button is pressed, and nothing can reset it from outside. If SYSTEM_RESET returns an error the CPU parks, and the watchdog below resets the board.
- The firmware arms the watchdog of the power manager before it starts the kernel (`kernel_watchdog_timeout` in `tryboot.txt`, 15 s at most: the counter has 20 bits of 1/65536 s). A kernel that hangs ends in a reset.

## The power service

The record `power` of the board's table (program `wdog`, `services/wdog`) is the one init answers SHUTDOWN for. It does three things.

- **It feeds the watchdog** after every notification it takes, about every 250 ms (the heartbeat of its record). The heartbeat to init is a blocking send that runs before the feed, so an init that hangs stops the feed and the board resets within 15 s; this is from reading the code (`lib/rt`), no run has shown it. The service stands at level 45 on CPU 0, above every program of the shell (they end at 31), so no program starves it; a service above 45 or a real-time thread on CPU 0 that keeps the CPU does, and the board then resets. The rule that the feed needs init's answer to be a success is issue #1139.
- **It keeps a time limit.** `/etc/wdog-limit` of the image holds a count of seconds (`--limit`, 600 by default, 0 for none). When that many seconds have passed since the boot it stops feeding, and the board resets within 15 s; a restart of the service does not start the count again. A file that cannot be read or holds no number, and a missing file service, mean 600 s; a missing file means no limit. The count comes from a file of the image, because the kernel passes init no command line; the word `stafeto.wdog-limit` on the command line would need a new call. Images other than this one have no `power` service and no limit.
- **It resets on request.** There is no `reboot` command: a script file started from the shell ends in a segmentation fault in this image (issue #1131), so the request is the file. The shell's `touch /run/reboot` makes the file; a thread of the service at level 20 (below the programs of the shell and below a measuring thread at level 30) looks for it once a second, asks init for SHUTDOWN of kind reset, init stops its records and exits, and the kernel calls SYSTEM_RESET. The board then boots its own system. The look is a call to the file service, which runs above level 30, so it stands apart from the step at the heartbeat: with the look in that step, a measuring thread at level 30 on the board was late by 0.6 to 1.5 ms at every heartbeat under a load of churning processes (issue #1152). When init asks the service to stop, it feeds once more first.
- **The step at the heartbeat** is the clock (a read of the counter) and the store to `PM_WDOG`, about 11 us on the loaded board; the heartbeat itself is the call to init that every service makes. No call to another service stands in it.

The shell starts again when it ends (`exit`): init restarts the launcher.

## Marks

`--marks` builds the kernel with stage marks written straight to the PL011 from the first instruction (`early-marks-pl011`), for a boot that stops before the kernel's own console is up. The letters A to K are the stages of `kernel_main`.

## Planted faults

`cargo xtask pi5 --break-init-hang` and `--break-power-hang` build the images that prove the ends the limit relies on: 40 s after the boot init spins in its answer to a heartbeat (the power service's send blocks, nothing feeds, the board resets within 15 s), or the power service spins in its step and feeds no more (the board resets within 15 s). They are for a board with the first partition's `tryboot.txt` only; never in a shipped image.
