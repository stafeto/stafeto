# Booting on a Raspberry Pi 5

`cargo xtask pi5 [--marks] [--watchdog SECONDS] [--limit SECONDS] [--out DIR]` builds the files that boot the shell on a Raspberry Pi 5 (BCM2712, Cortex-A76) from the card of the board: a kernel image, a boot image (the shell image with init's table `table-pi5`), a command line file and a `tryboot.txt`. The files go to the first partition under their own names; `config.txt`, `cmdline.txt` and the files of the board's own system stay. `reboot "0 tryboot"` in the board's own system then boots them once: the firmware reads `tryboot.txt` for that boot and the next reset returns to the normal boot.

The console is the debug UART of the board (the PL011 of the SoC bus), as the firmware left it.

## How a boot ends

- A panic and the exit of init that asks to power off end in PSCI SYSTEM_RESET (kernel feature `stop-reset`, and `stafeto.panic=reset` on the command line). A SYSTEM_OFF leaves this board halted until its power button is pressed, and nothing can reset it from outside. If SYSTEM_RESET returns an error the CPU parks, and the watchdog below resets the board.
- The firmware arms the watchdog of the power manager before it starts the kernel (`kernel_watchdog_timeout` in `tryboot.txt`, 15 s at most: the counter has 20 bits of 1/65536 s). A kernel that hangs ends in a reset.

## The power service

The record `power` of the board's table (program `wdog`, `services/wdog`) is the one init answers SHUTDOWN for. It does three things.

- **It feeds the watchdog** after every notification it takes, about every 250 ms (the heartbeat of its record). The service runs at a low priority (`levels::POWER`). A program at a higher priority that keeps every CPU for the whole 15 s starves it and the board resets: for an unattended run that is the intended end of a runaway program, and for a long computation at a high priority it is a trap. Init's health does not gate the feed: when init hangs the service goes on feeding and the board stays hung, until the limit below. Gating the feed on init's answer to the heartbeat of the service itself (a record `Watch` that fails) is the next step if a hung init must reset the board before the limit; the choice is open.
- **It keeps a time limit.** `/etc/wdog-limit` of the image holds a count of seconds (`--limit`, 600 by default, 0 for none). When that many seconds have passed since the service started it stops feeding, and the board resets within 15 s whatever the system does. The count comes from a file of the image, because the kernel passes init no command line; the word `stafeto.wdog-limit` on the command line would need a new call. Images other than this one have no `power` service and no limit.
- **It resets on request.** There is no `reboot` command: a script file started from the shell ends in a segmentation fault in this image (issue #1131), so the request is the file. The shell's `touch /run/reboot` makes the file; the service sees the file, asks init for SHUTDOWN of kind reset, init stops its records and exits, and the kernel calls SYSTEM_RESET. The board then boots its own system. When init asks the service to stop, it feeds once more first.

The shell starts again when it ends (`exit`): init restarts the launcher.

## Marks

`--marks` builds the kernel with stage marks written straight to the PL011 from the first instruction (`early-marks-pl011`), for a boot that stops before the kernel's own console is up. The letters A to K are the stages of `kernel_main`.
