# Debugging

## The kernel is silent or crashes

1. Run QEMU with an exception log:

   ```
   qemu-system-aarch64 -M virt,gic-version=2,highmem-ecam=off -cpu cortex-a72 -m 512M -nographic \
     -kernel target/stafeto.img -initrd target/boot.img \
     -d int,cpu_reset,guest_errors -D qemu.log
   ```

2. Find the first `Taking exception` in `qemu.log`. ESR, FAR, and ELR are
   next to it. The exception class is `(ESR >> 26) & 0x3f` (bits above 31
   are used for something else on newer processors). Common values:

   | Class | What happened |
   |---|---|
   | `0x00` | unknown instruction |
   | `0x15` | `svc` call from EL0 |
   | `0x20`, `0x24` | instruction or data fetch error at EL0 |
   | `0x21`, `0x25` | the same at EL1, i.e. in the kernel |
   | `0x26` | stack not aligned to 16 bytes |
   | `0x3c` | `brk` instruction |

   The kernel prints the same thing itself on an exception in the kernel:
   registers x0..x30, the exception class in words, for access faults the
   fault kind and page table level, then a call stack. In the stack, the
   panic-handling functions and `handle_exception` come first, followed by
   the address of the interrupted instruction (equal to ELR) and the
   functions that led to it.

3. The kernel detects an overflow of its own stack by itself: the
   exception entry sees that the frame does not fit on the stack, switches
   to the emergency stack, and prints the line `kernel stack overflow`
   with the stack pointer, followed by the usual report with the real ELR.
   The call stack runs from the emergency stack on into the kernel stack,
   so it shows the function that overflowed the stack.

4. A program fault at EL0 terminates only that process, unless the thread
   asked for faults and its entry is open (the layer's signal entry): then the
   fault enters the entry and nothing is logged. The machine keeps
   running. The kernel writes a single line
   `process fault: <class> (EC 0x..) ESR=0x... FAR=0x... ELR=0x...` into
   its log, which shows it on the console at once while no device window
   covers the console's page, and otherwise leaves it to the console's
   driver (spec 3.2, 16.3); the parent reads the same cause through
   `object_info`. `FAR` in it is taken
   from the processor only where it is valid: instruction and data fetch
   faults and a misaligned program counter (spec 7.9); it is 0 in other
   cases. The addresses in `ELR` and `FAR` here are addresses in the
   program.

   Any end of `init` stops the machine with a panic: `init` lives for
   good. When `init` faults, the `process fault` line is followed by the
   program's registers (x0..x30, `sp_el0`, `elr`, `spsr`, `tpidr_el0`),
   both in the log as well, then the panic
   `init terminated by a fault: ESR=0x... FAR=0x... ELR=0x...`; its call
   stack shows only kernel functions. Killing `init` with `process_kill`
   produces the panic `init terminated: Killed`. A normal `init` exit
   produces the panic `init exited with code N`: the test init ends its
   run this way, and xtask takes that one panic, after `TESTS DONE` and
   with the expected code, as the end of the run.

   Two exit codes of `init` are reserved for a planned end of the system
   (`abi::INIT_END_OFF` and `abi::INIT_END_RESET`). On either, the kernel
   takes the console back, shows the unshown records of its log, prints one
   line, `stafeto: system off` or `stafeto: system reset`, and calls PSCI
   `SYSTEM_OFF` or `SYSTEM_RESET`. A kernel that resets where another would
   power off (the Raspberry Pi 5, or `stafeto.panic=reset`) prints
   `stafeto: power off asked, this kernel resets the machine` where the first
   would stand and calls `SYSTEM_RESET`. No `KERNEL PANIC` line and no backtrace
   come with it. QEMU is not run with `-no-reboot`, so on `INIT_END_RESET` it
   reboots the guest: a second `stafeto <version> booting` follows the
   line. Every other exit code, a fault and a kill of `init` end in
   the panics above, as before.

   An SError or FIQ taken at EL0 stops the machine. The report begins with
   the records of the kernel log that nobody showed, after a wait for the port
   of up to 50 ms. Then comes `system error: EL0 serror, ESR=0x... FAR=0x...
   (FAR is not valid for an SError)`, or, for a FIQ, which writes no syndrome,
   `system error: EL0 fiq, no syndrome: ...`. This line is out before the walk
   of the windows. It is followed by the line
   `device windows mapped in the running process N: M; ...`, where
   N is the number of the process in the order of creation, and up to 16
   lines `window va 0x... pa 0x... len 0x... handle rw` name the windows it had, with the rights of
   the handle each was mapped through (`handle r` or `handle rw`; a window may be mapped for less
   than its handle allows).
   The line `system error at EL0, thread 0x...` follows, with the
   program's registers and a panic naming the entry point. The error is
   asynchronous: it is a system error (for example, an external error while
   the kernel writes to a device) or an access of this or an earlier program
   to a register where nothing answers, so the windows are a hint. In a build with kernel
   tests, a fault that the running test does not expect likewise stops
   the machine, with a report starting with the line
   `program fault at EL0, thread 0x...`: an error in the test program is
   immediately visible.

5. If ELR and FAR keep repeating in a loop, the exception is happening
   inside the handler before it has printed anything.

6. If PC is near zero or garbage, `VBAR_EL1` has not been set yet.

7. A panic, and each report of an exception that ends in one, takes the
   console back from any driver and first prints the records of the
   kernel log that nobody showed or took, once: the last lines of
   programs and faults a driver did not get to show come before the
   report and the line `KERNEL PANIC`. A run ends with PSCI `SYSTEM_OFF`, after up to
   10 ms for the console's transmitter to go idle, and QEMU exits with
   status 0, at a panic, `init`'s end among them, at `init`'s exit with
   `abi::INIT_END_OFF`, and at the end of the
   kernel tests, which print `TESTS DONE total=N failed=M` first. Once the watchdog over init
   is armed (below) a panic ends with `SYSTEM_RESET`. The normal build does
   not end: `init` lives on with the UART driver and the shell, and xtask
   stops a boot on the shell's line
   `shell: connected to uart; type help for the commands`, and talks to
   the shell through a pipe on the console's input in its console
   dialog, which ends with five `crash uart`: four restarts of the driver
   and a broken one, after which the kernel prints the shell's line and
   then what is left of the kernel log, which init's worker shows; it
   stops a run of the image of `init`'s test
   table on init's line of the end of the test client there,
   `init: checker ended: ...`. xtask judges a run of tests by its
   `TESTS DONE` line and fails a run with a `KERNEL PANIC` line
   anywhere, except the one panic of `init`'s exit that ends a run of the
   test init. A panic before the kernel has read the PSCI conduit from
   the device tree parks the processor instead, and the run ends at
   xtask's deadline.

8. Until the kernel has read the device tree it knows no port and
   writes nothing to one (spec 3.2): what it says goes into its log, and
   the line `stafeto <version> booting` and anything after it come out
   once the port of the tree is known. A panic before that, such as
   `no device tree in x0` when the ELF is booted (QEMU gives the Image a device tree),
   stays in the log in RAM. Read it through QEMU's monitor: start QEMU
   with `-monitor tcp:127.0.0.1:4444,server=on,wait=off`, then
   `printf 'pmemsave 0x40200000 0x100000 ram.bin\n' | nc 127.0.0.1 4444`
   saves the kernel's image with its log into `ram.bin` in QEMU's
   working directory. xtask reads the records out of such a file
   (`xtask/src/ring.rs`) and does so in its check of the ELF boot.

## The kernel's watchdog over init

The call `watchdog(resource, period_ns)` needs the right `WATCHDOG` of the system resource, which is the right to reset the machine; `init` alone holds it, and the copies of the resource it hands out leave it out. A period is 1 to 60 seconds. The first call arms the watchdog and each call feeds it; no call disarms it. A call that answers WOULD_BLOCK stored nothing and is made again.

A period without a feed gets a quarter more, so that a jump of the counter does not reset a sound machine. The next expiry prints `stafeto: watchdog: no feed for N ms, resetting` and asks PSCI `SYSTEM_RESET`. If another quarter passes, because the report stuck, a CPU resets without printing. Every CPU looks at the deadline in its timer interrupt. From the arming on, a panic ends in a reset (`INIT_END_OFF` still powers off), and a panic inside a panic on the same CPU resets without a report. Another CPU that panics, during the report of a panic or of an exception of the kernel, waits for the first report, and ends it by the deadline if it sticks. The deadline is kept with up to 3 ticks of the counter of error. `stafeto.watchdog=off` on the kernel's command line takes the call and arms nothing. The call answers in x1 whether the watchdog is armed: 0 under that word and on a machine whose device tree names no PSCI, where init prints `init: the kernel armed no watchdog`. On a machine without PSCI a silent init brings neither the line of the watchdog nor a reset: the other services keep running, and a panic ends with the CPU parked. Such a machine needs a hardware watchdog whose feed depends on the answers of init, as the service `power` does on a Raspberry Pi 5.

Out of its reach: a hang before the first call; every CPU stuck with interrupts masked, or the single CPU of a one-CPU machine; a CPU that has run no thread since the arming, which looks only after its first scheduling decision; a kernel whose timer path is broken. A board's hardware watchdog covers these.

### Who arms it

Init arms it in every image that ships, once its table is checked and before the first service starts: a table init refuses powers the machine off, once. The period is 30 seconds and the feed comes every 6 seconds from a timer of init's main loop, at init's own level, so the feed comes exactly while that loop takes what comes to its channel. It keeps coming while init stops the system. Init's worker thread, which loads, kills and tears down the services, is watched by the main loop: at each feed it reads the worker's state and run time, and when the worker has waited (`Sending`, `AwaitingReply` or `Receiving`) in one job without running for five feeds in a row, init prints `init: the worker has not run in its job (...) for 5 feeds, ...: the watchdog is not fed` and withholds the feed, so the machine starts again about a minute after the worker stopped. A long teardown runs and a starved worker is ready to run, so neither is taken for a hung one, and no bound is put on the age of a job. A worker that spins is not seen. From the hang to the reset is 55 to 62 s: five feeds of 6 s and the period of the watchdog with its quarter. On the VPN image a network service that does not answer the request for the boot data can lead here as well. A stop of the system ends the way it was asked: init goes on feeding while it stops, and with a worker still stuck once the 30 s of the whole stop are over (33 s after the last heartbeat of a file service that writes out, 120 s at most) it prints `the stop ends without it` and powers off or resets as asked. The same holds with no watchdog armed when the worker is held in the kill of a service that has not ended for a second. One exception to the way asked: in an image with the kernel's watchdog armed (the Raspberry Pi 5 and EC2 images among them) a CPU other than init's that is held resets the machine 12 to 24 s later, before the 30 s of the stop are over, so a requested power-off becomes a restart (A CPU that is held, below). What depends on a held service cannot be stopped cleanly: its callers stay blocked and init's worker stands in the kill until the reset, and an unarmed image stays so until someone restarts it. The probe images arm nothing. xtask builds init with the feature `watchdog` for every image whose table is no probe's and for the base, full and Raspberry Pi 5 images of the release (`xtask/src/armed.rs`), and QEMU runs such an image with `-no-reboot`, so that a panic ends the run at its report.

An init or a kernel that fails therefore starts the machine again. An EC2 instance whose kernel or init fails starts again and goes on billing (stafeto#998); the loader counts such starts and slows the loop down (Starts in a row, below). The console of EC2 keeps the last 64 KB, so a loop of boots overwrites the report of the first.

`stafeto.watchdog=off` turns it off where the machine has a command line (QEMU `-append`, `cmdline.txt` of the Raspberry Pi). The loader of the EFI images has none: `cargo xtask --no-watchdog ...` builds an image that arms nothing. The commands that build or stage an image others may run (`release-build`, `dist`, `pi5 --release-image`, the staging of the EC2 disks and `aws image --kind vpn`) refuse it. `aws image` of the other kinds takes it: init of such an image carries the mark `stafeto-debug-no-watchdog`, the AMI is named `stafeto-no-watchdog-S`, and `aws release` refuses a disk with the mark (docs/release.md, step 10, for the disk attached by hand).

A debugger that stops init stops the feed, and the machine starts again. The same holds on a Raspberry Pi 5 for the service `power` (program `wdog`), whose feed is the hardware watchdog's. A debug service has to refuse a session of either.

`cargo xtask watchdog` runs the probes on QEMU, and `cargo xtask watchdog breaks` checks that each planted break fails its probe or test.

### A CPU that is held

A CPU held with interrupts masked, for example by a load from a device that never ends, takes no timer interrupt, and the feed of init on another CPU goes on. The kernel therefore asks every CPU for a sign of life (stafeto#1905). A CPU stamps a word of its own in each timer interrupt and in the turn of an interrupt from another CPU. At a feed, every 6 seconds, the kernel sends one interrupt to each other CPU that gave no stamp since the feed before, and the next feed judges the answers. A first missing answer leaves the deadline of the watchdog where it stands, and the kernel asks all other CPUs anew, so that a CPU held right after its stamp is found as well. An idle CPU is woken for this about once in 12 seconds. When the first CPU is still silent at the feed after that, the kernel prints `stafeto: watchdog: silent CPUs 1 (mask 0x2), resetting`, naming all CPUs silent by then, and resets the machine: 12 to 24 seconds after the hang with the period of 30 seconds. A CPU that answers late is taken back, and an ask younger than one second is not judged.

These 12 to 24 seconds hold for a CPU other than init's. A held CPU of init takes the older path, since its feed stops with it: the reset comes 30 to 37.5 seconds after the last feed, and 15 seconds after it on a Raspberry Pi 5, whose hardware watchdog `power` stops feeding.

A held CPU that keeps the lock of the kernel's objects stops the other CPUs at their next call, init and its feed among them; no report comes then. On a Raspberry Pi 5 the hardware watchdog ends the machine. On EC2 we arm no hardware watchdog: such an instance hangs until someone restarts it. Where the firmware's call that resets never returns, the kernel tries again a quarter of the period later and feeds nobody; the retry may come later than that quarter, as an idle CPU keeps its timer at the older deadline. The held CPU may also be the one that a `mem_unmap` elsewhere waits for in `dsb ish`.

`cargo xtask cpu-held` shows these cases on QEMU with a kernel built to hold a CPU (`hold-cpu-probe`), and `cargo xtask cpu-held breaks` checks that each planted break is caught.

### Starts in a row

The EFI loader (EC2 and every other machine it boots) counts the starts that did not last. It keeps the number of the start and its time in the UEFI variable `StafetoStarts` (vendor `bfca387e-d694-4ebc-98c2-b865077d9658`, 16 bytes, read by the boot services alone), so nothing is written to a disk. A start more than 10 minutes after the one before it is number 1 again. The count needs no help from the running system. A restart by hand counts like a failure: the loader has no way to tell them apart.

| Start in a row | What happens |
|---|---|
| 1 to 3 | a normal start |
| 4 | a normal start after 30 s |
| 5 | a normal start after 60 s |
| 6 to 8 | the loader asks for the safe mode |
| 9, 11, ... | after 120 s, the loader asks for the console alone |
| 10, 12, ... | after 120 s, the loader asks for the safe mode |

The loader prints `efi-loader: start N in a row, mode M`, with a line before each pause, and writes the mode into the file `boot-mode` of the boot image. In the safe mode init starts the console, the RAM files, the process, terminal, pipe, clock and entropy services, the shell, the network and the power button; with the console alone, those without the network. No data volume, no packages, no layers and no reports start, and the SSH host key is new (its fingerprint is on the console). The power service restarts the machine by itself after an hour in the safe mode and after 11 minutes with the console alone, and says so a minute before; `touch /run/stay-safe` within 55 s of that line cancels it, and the machine is then restarted with `reboot` or from outside (EC2, or the power button). A file service that does not answer does not cancel it. `reboot` and `poweroff` of root work in both modes; from the fourth start in a row and in these modes `reboot` first prints the line that `/etc/rc` wrote for it (`/run/reboot-note`): the number of the start, and that the machine has to have run for 10 minutes before a restart gives a normal one. The note never holds the stop back: with nobody to read it the machine restarts all the same. `/etc/boot-mode` shows the mode to programs; `/etc/rc` prints the number of the start from the fourth on, and a login shell over SSH shows it after the login. The VPN image gets the count and the pauses alone: from the sixth start in a row on, its tunnel comes up 120 s later. It writes nothing to its disk; the count is the one thing its loader writes, and it lies in the store of the firmware.

To start the count again, let the system run for more than 10 minutes and restart it. Where you cannot get in, stop the instance, wait more than 10 minutes and start it; this works also where the firmware does not keep the variable, since the count is 1 then anyway. In the safe mode, do not restart more often than that either: the start after a ninth or later safe one asks for the console alone, which has no network. With the console alone, the system restarts by itself after 11 minutes, so that the next start is a normal one.

A failure that comes less often than once in 10 minutes is never counted. A clock that does not move over a pause makes that start number 1. Without a time from the firmware, with a variable of another shape, or with a store that refuses the write, the start is a normal one. A machine that boots the kernel directly (`-kernel`, the Raspberry Pi 5) has no count. `cargo xtask efi-ladder` runs the ladder under edk2 with a short window and short pauses, and `cargo xtask efi-ladder break` checks that each planted break is caught.

## The digests of the files on the ESP

Before the start the loader checks the bytes of `\stafeto\Image` and `\stafeto\boot.img` against `\stafeto\sha256`, which the builder of the disk writes beside them in the form of `sha256sum`. A read of the firmware can answer with success and wrong bytes (stafeto#1849, stafeto#1874). A look at the files can fail on a good disk after a short stall: a stale page of the firmware's cache gives wrong bytes, a size that is too small or a file that is not there, each with no time-out (stafeto#1874, stafeto#1886). So at the first failure of any of these (a size, a file that is not found or ends early, another error of a read, a digest that differs or a list with no line for a file) the loader connects the drivers of the volume again and looks once more, from the sizes, with buffers of the new sizes when they changed. The second failure refuses the start with the words of that failure, for example `efi-loader: refused: stafeto\boot.img: its SHA-256 differs from the line in stafeto\sha256` or `efi-loader: refused: cannot open stafeto\boot.img: UEFI Error NOT_FOUND`. A file that the disk does not have therefore refuses after one reconnect and one more look. A second look that succeeds says `efi-loader: the files are right at the second look`. The count of starts and the choice of the place of the kernel come after the looks. The looks come after the ACPI tables are read, so a refusal for a size or a file that is not found powers the machine off where the tables name PSCI, as the other refusals do. Time-outs of the disk keep their own repeats. A file changed by hand needs its line written again: `sha256sum Image boot.img > sha256` in that directory. The check is against accidents: whoever can write the ESP writes the list too.

Nothing checks `\EFI\BOOT\BOOTAA64.EFI` itself, which the firmware reads through the same cache. A refused start comes before the count of the starts, so the boot counter leaves it out.

## A service is reported silent

Init keeps a watchdog for each service: the service sends HEARTBEAT every period of its record, and init finds it silent when two expiries in a row (one window apart) pass with no heartbeat. The watchdog counts from the start of the service until its REGISTER, and from the REGISTER on. The line `init: NAME silent service at T ms, ...` says what init knew at that moment. Its fields:

- `registered at T ms` and `held connect answered at T ms` (or `never`): the instant of the service's REGISTER and of the last answer to a CONNECT that init held back because the target had not registered yet. A service that waits for that answer cannot send a heartbeat, so init pauses its watchdog while it holds such a CONNECT (and the thread that sends the heartbeats waits for the answer) and gives the service a full deadline from the answer. The pause looks again every period and lasts four deadlines of the record at most, counted from the first CONNECT held: a target that never registers does not leave the service unwatched for good. A service found silent after the bound has `connect held N ms` in its line. When the loop of a service starts, it sends one heartbeat at once, before the first receive.
- `heartbeats refused R, last accepted at T ms|never`: the HEARTBEATs answered BAD_STATE since the REGISTER, and the instant of the last one accepted.
- the thread's state, its levels and budgets, the queue of its channel, and what each CPU did while the service was silent.

The window after an expiry: init arms it from the end of its own handling. Its width is the period of the record, or four times the watched services times what that handling took where this is more, and 10 s at most. At normal speed it is the period. On a machine where the calls of one expiry take milliseconds, the watch takes about a quarter of init's CPU and leaves the rest to the services (`watch-slow`, stafeto#1632). The second expiry is on time when it comes within a quarter of the window; a late one gives the window again, up to 3 times in a row.

Busy rule: a second expiry whose window gave the service less spare time than a quarter of it (the sleep of the CPU where the beating thread stands plus the run time of that thread) counts as a miss of a busy machine: the service gets the window again, up to deadline/period times in a row, and init prints `init: NAME missed its heartbeat while others held its CPUs: one period more (N in a row)`. Work at any level counts as taking the CPU, including work below the service's own and other threads of the service, so it triggers the excuse too; the bound keeps it finite. A service whose beating thread spins uses the time itself and is judged as before. A window in which init itself ran on that CPU for three quarters or more is given again and counts nothing, and init prints `init: NAME is not judged: init itself held its CPU` at the first such window; after 30 s of such windows since the last heartbeat the service is judged whatever init did.

A hung service is found silent 1.25 s after its last heartbeat (a period of 250 ms, a deadline of 1000 ms) when its CPU is otherwise free, and in up to 2.25 s when other work holds that CPU. The worst case from the first missing heartbeat to the silent line is: deadline + (1 + LATE_MAX + deadline/period) windows + init's lateness, plus 30 s and one window for the windows that init itself held (LATE_MAX is 3 in `services/init/src/watch.rs`). With every window at its cap of 10 s a record of 250 ms and 1000 ms takes 81 s, besides the windows init held; a record with a period of 1 s and a deadline of 30 s has 30 busy windows. On the AWS image the 30 s of silence before the reset are looked at once a window, so the reset can come up to a window later. A service that went silent before the windows init held added up to 30 s is not looked at in those that follow until they do, so there the reset can come up to the rest of those 30 s and one window later. A first miss snapshots the machine for the silence line only while no other service is suspect; the line of the others says `place at the nudge: unknown`.

A silent service whose record is restarted is killed and started again on every image. Init stops its device and starts the next instance only once the killed one has ended, which the line `init: NAME ended N ms after its kill` reports. An instance that has not ended after a second gets `init: NAME has not ended, not restarted until it does`: a thread of it is held, on a CPU that does not answer, so its memory and its device stay as they are, and the record stays stopped. Read the lines of the kernel's watchdog for the held CPU; restarting the machine is the way back. A record that is never restarted is killed on the test images, which the probes of init rely on (`mute`, `quiet`, `layerd`), and a record that is not essential is kept for the same time and then killed: `datakey`, `pkgd` and the memory disk of the packages, whose loss costs one facility. Such a record is killed once it was silent for 30 s in a row, counted from its last heartbeat, on the AWS image and on the other images that ship. On the images that ship, for an essential record, init prints the line once, marks the service silent and goes on waiting: the next heartbeat ends the mark, with the line `init: NAME recovered after N ms`. On the AWS image and its QEMU stand, 30 s of silence in a row end with the line `init: NAME silent for N ms and never restarted: resetting the system` and an orderly stop of the system with a reset.

The first heartbeat of each service stands at its own phase of the period (`ServiceArgs::phase_us`, bytes 20..24 of the start data): the number of the record among the services of the table times its period over their count, from the start of the period on the grid of the clock. The services of one period then do not beat at the same instant (services of different periods can still coincide). On the Raspberry Pi 5 with the wake-up load of `pi5-pilat` (hogs and churn threads at level 5) and ten shifts of the load past the beats, two rounds of four images (neither change, the change of the power service #1167 alone, the phases alone, both) gave a worst wake-up of a thread at level 30 about a third as long with both changes as with neither; with the phases alone the worst stayed as long as with neither, at other shifts of the load. In the traces of the late wake-ups two or three services stand in the window with both changes, where there were chains of four before (issue #1152). The quiet shifts of the load got worse: every shift now meets some beat. The period, the deadlines and the watchdog of init are those of the record; every deadline is t0 + k * period of the grid, never the instant of a start or of a late expiry, so the instants do not drift together again. A late start, a restart and a new registration find the same instant of the period, and the first gap after the immediate sign of life at the start is shorter than one period. A host test of the tables (`no_two_services_of_a_period_share_a_phase_window_in_any_table`) holds the spacing of at least 1 ms for every table of every image.

`cargo xtask late-connect` is the probe of the pause, its bound and the first heartbeat: services whose loops start more than their deadline after their REGISTER must not be found silent, and a service that waits for ever in a CONNECT must be, after the bound. `cargo xtask late-connect breaks` runs it with each of the three fixes undone. `cargo xtask never-policy` runs a table with the image kind of AWS and a reset window of 3 s (feature `never-policy-probe`, which no shipped image builds): an essential service that is never restarted is kept and recovers, one that stays silent resets the machine, a restarted one is killed, and one that is not essential is kept and then killed.

## On Apple VZ

`cargo xtask vz` boots the image that ships with a boot image whose
`init` starts `services/virtio-console`, the driver of the Virtio PCI
console, under the console's name `uart`. VZ gives the machine no PL011,
so the kernel never has a port there: its boot report and its log reach
the terminal through the driver, as the PL011's driver shows them on
QEMU. A kernel panic shows nothing and powers the machine off; the
runner says `guest stopped: the kernel powered off (end of run or
panic)` on its output, and a VZ probe that sees it before its end fails
with a hint. The same kernel image shows the panic under HVF (`cargo
xtask run --hvf`, `cargo xtask hvf`), and an early panic also stays in
the log in RAM, which QEMU's monitor can save (item 8 above). VZ cannot
keep the log across a reset: at PSCI `SYSTEM_RESET` it starts the
machine again with RAM cleared. The runner keeps the guest's input open
when its own stdin ends; a receive of no bytes, the end of the host's
input, leaves the driver going with output alone.

The console is device 5 of bus 0, its INTA is SPI 0x25 (INTID 69,
level) through the tree's `interrupt-map`, and the driver checks the
function's ID before it writes there. `cargo xtask console-restart-vz`
crashes the driver: `init` resets the Virtio device (`device_status`
0, read back until 0) and clears the function's command word through
windows of its own before it lets the driver's DMA object go; VZ keeps
a device's DMA going with bus mastering off, so the reset is what stops
it. The reset goes only while the function decodes its BARs: without
decoding BAR 0 reads 0xff and drops writes, and no queue runs then
(`cargo xtask console-early-exit-vz` ends a driver there). Init's `dma-watch` build then reads the old object for 300 ms while
xtask types, and says it stayed unchanged. A stop that does not settle
leaves the object with init for good and the driver broken. The new
instance resets the device again before it turns bus mastering on and
reports the command word it found, 0.

## Address from a panic

A panic prints the call stack as addresses. lldb gives the function name
and line for an address:

```
lldb -b -o 'image lookup -a 0xffffffffc0001234' target/stafeto.elf
```

xtask places the ELF next to the image: `target/stafeto.elf` for a normal
build, `target/stafeto-ktest.elf` for a build with kernel tests,
`target/stafeto-ktest-icount.elf` for a build with kernel tests under
`-icount` (adds to the regular kernel tests the ones that need
instruction-counted time), `target/stafeto-ktest-el0.elf` and
`target/stafeto-ktest-icount-el0.elf` for the second image of each of those,
which holds the EL0 tests (the kernel tests run in two images to stay under
the size a test image may have), and `target/stafeto-probe.elf` and
`target/stafeto-overflow.elf` for the fault probes (unknown instruction
and stack overflow) from `cargo xtask test`. The right file is named by
the `backtrace (look up: ...)` line itself in the panic output. With
`CARGO_TARGET_DIR` set, the images, the ELFs and the boot images are
in that directory.

`cargo xtask run`, `test` and `hvf` also pass each panic frame to
`llvm-symbolizer` with that run's ELF and print its function and source
line. When the tool is unavailable, the original addresses stay in the
output and xtask prints how to enable symbolization.

## Under HVF

`cargo xtask hvf` runs the boot checks, the console dialog with the
shell, the test init and the kernel tests under HVF on a Mac with Apple
silicon, on two machines:
`-machine virt,gic-version=3,highmem-ecam=off -accel hvf,kernel-irqchip=on -cpu host`, with
Apple's GICv3 in the macOS kernel, and
`-machine virt,gic-version=2,highmem-ecam=off -accel hvf,kernel-irqchip=off -cpu host`,
with QEMU's GICv2. On any other host it prints why it skips and succeeds;
`cargo xtask ci` does not run it. `cargo xtask run --hvf` boots the
normal build on the first machine with the console on the terminal, and
fails with the reason on any other host. To run one by hand, after
`cargo xtask test` has built the images (under `target/`, or
`CARGO_TARGET_DIR` when it is set):

~~~
qemu-system-aarch64 -machine virt,gic-version=3,highmem-ecam=off -accel hvf,kernel-irqchip=on \
  -cpu host -m 512M -display none -serial stdio -monitor none \
  -kernel target/stafeto-ktest.img -initrd target/boot.img
~~~

A machine with a disk gets it from `qemu::store` (`xtask/src/qemu.rs`): a
modern virtio-blk-pci at device 1 of bus 0 over a raw file, with
`cache=writeback`, no legacy interface and no MSI-X. With
`highmem-ecam=off` the ECAM is at 0x3f00_0000, so the disk is the function
at 0x3f00_8000, its BAR 4 sits at 0x1000_0000, and its INTx is line 36 (the
swizzle of the tree's `interrupt-map`). `cargo xtask pci-walk [--hvf]`
boots a probe that prints the functions of the bus with the disk attached
and checks them; run it first when a disk driver sees no device.
`cargo xtask blk-probe` runs the disk service on that disk (docs/packages.md).

What differs from QEMU's own emulation:

- The counter runs at 24 MHz. A fast round trip takes a few ticks, so
  times under HVF mean something only as averages over many turns. The
  PMU's cycle counter is emulated (`PMCCNTR_EL0` is `CNTVCT_EL0` times
  128, and every read traps): measure with the counter instead.
- An address with no device reads as 0, and a write to it vanishes: there
  is no external abort. The test init's
  `window_over_a_hole_faults_only_its_process` fails with
  `the child read the hole and did not fault`; xtask accepts this one
  failure and no other.
- QEMU emulates a device register from the syndrome of the access. An
  access that has none, a load or store pair or one with writeback,
  stops QEMU with `Assertion failed: (isv)` and status 134. Device
  registers are reached through `arch::mmio` (`ldr` or `str`) and
  `rt::mmio` (`ldar` or `str`), one instruction each.
- `ID_AA64PFR0_EL1.GIC` reads 0 though the GICv3 system registers work;
  the kernel takes the GIC's version from the device tree.
- The processor has no AArch32 at EL0 and holds `SCTLR_EL1.ITD` and
  `SED` at 1; the kernel writes them 1 on every machine.

## Chance failures in ci

Every guest probe of `cargo xtask ci` has a kind (`xtask/src/ci.rs`, `TIMING` and `kind`). A `Correct` probe, the default, fails the run when it fails and is never run again. A step past its bound under `-icount` is a defect the step probes exist to catch, so all of them are `Correct`.

A `Timing` probe (`lvgl-probe`, `posix-lock-pages`, `fast-switch-saturate`, `fast-switch-share`, `frame-probe`, `window-poll`, `nvme-persist steps` and `smp 4 window`) has checks that the pace of the runner decides: the seconds of a run, a rate in a window, a late frame, a console line that the kernel log lost. Such a check marks its error with the text `TIMING: ` (`TIMING_MARK`). Only a marked error is run again; a wrong line, a panic, a bad checksum or a failure of the 4-CPU init tests of `smp 4 window` fails the run at once. The marked probe that failed runs once more alone on the runner (the lane `SOLO`, after the other lanes, in every group), and the second run decides. Before the second run xtask compares the time left to the job (`CI_DEADLINE_S`, the epoch second the workflow sets at the start of the group job: its 60 minutes less 5) with 1.3 times the weight of the probe plus 120 s; a retry that does not fit is skipped and the probe fails with `TIMING-RETRY skipped: <probe>: N s left, needs about M s`. A group or a share makes two retries at most; one more marked failure fails it with `TIMING-RETRY cap`. A whole run of GitHub makes two for each group that boots probes (`retry_limit` in `xtask/src/ci_shares.rs`), and the job `ci` fails over that.

A check that needs only ordering or counts takes no mark and no retry: `data-fast` judges the disk reads, writes, flushes and jobs of the service for 64 MiB (the times are printed), `fast-nginx` judges the wakes of the worker by the notification for each answer after a pause, and `nvme-persist stop-handlers` runs under `-icount` on one CPU, so init's deadline for a service to stop is a count of instructions. Each keeps a deliberate break that its count catches: `data-posix fast-break` (a flush after every 16th write), `STAFETO_FAST_BREAK_NO_IRQ=1 cargo xtask fast-probe nginx` (the device's interrupt closed in every sleep) and `nvme-persist stop-handlers breaks` (a stop notice that nothing answers).

The retries are reported and not limited by a rule. The log has `TIMING-DEFERRED` for a first failure that waits for the second run (the job ends as `deferred`, never as `ok`), `TIMING-RETRY: <probe>: first run failed: <message>` before the second run and `TIMING-RETRY-RESULT: <probe>: passed|failed` after it. Each retry is one annotation `::warning title=ci <group>: TIMING-RETRY::<probe>: <message>`, and the step summary of the group has the lines `retries: N (names)` and `quarantined: N (names)`. A probe that needs retries often is the one to clean up; nothing enforces a count.

A new probe is `Correct` until it is added to `TIMING`; add it only when its message names a limit in time, and mark that message with `TIMING_MARK` at the place of the check.

The list `QUARANTINE` (`probe, issue, day added, last day`) holds the probes whose failure does not fail the run while the issue is open. A quarantined probe runs, and its result is in the log: `QUARANTINED: <probe> (#<issue>, until <date>): <message>`. An entry lives 14 days from the day added. The host test `the_quarantine_list_of_the_repository_has_no_bad_entry` fails on an entry past its day, on one longer than 14 days and on a name that is no probe; an expired entry therefore fails the host tests of every run on that date, until the probe is fixed or the entry is removed. At run time an entry past its day no longer quarantines.

The file `xtask/flaky-probes.txt` lists the probes that fail by chance, one per line: the number of the issue that tracks the flake, a space and the name of the probe. A probe on the list that fails runs once more in the same job (when the time left to the job fits it, as for a `Timing` retry). A pass on the retry leaves the job green and is reported loudly: the log line `FLAKY: <probe> (#<issue>) failed once and passed on its retry: <message>`, one annotation `::warning title=ci <group>: FLAKY::...` on the run and the line `FLAKY (passed on retry, see the issues): N (names)` in the step summary of the group. A second failure fails the job and says that the first failed too. A deliberate break (a name with the word `break` or `breaks`) is never listed and never run again: a break that escapes once is the defect it exists to show, and the host test `the_flaky_list_of_the_repository_has_no_bad_entry` fails on a break, an unknown name and a twin. Remove a line when its issue is closed.

### What a pull request runs

A pull request is a short tier, and the merge batch (`merge-batch-*`, the merge queue) is the only full gate. `cargo xtask ci-scope` in the job `build` decides, and its log and the step summary of the run print the tier (`short`, `draft` or `full`) and say that the merge batch is the gate. The short tier runs the job `build`, the host group (lint and host tests), the group `kernel` (the kernel boots and init tests), the job `smoke` (`posix-procs`, `net-try` and `data-posix`, about 12 minutes, `SMOKE` in `xtask/src/ci.rs`), the groups its changed paths reach and the probes its diff adds or edits. The map is `GROUP_RULES` in `xtask/src/ci_scope.rs`: the first rule whose prefix starts a changed path decides that path, and a path that no rule names reaches every group. The kernel (`kernel/`, `kcore/`, `karch/`, `kboot/`, `boot/`), `lib/abi/`, `lib/rt/`, init, the pin of relibc (`tools/build-relibc*`), the toolchain files and the workflow run every group once on the request, because a failure there is costly inside a batch; so does the label `full-ci` (read when the run starts: add the label before a push, or re-run the jobs). `xtask/`, `tools/`, `tests/`, `fuzz/`, `Cargo.toml` and `Cargo.lock` reach the host, kernel and smoke jobs only, and the probes of the diff: a changed `xtask/src/<name>.rs` is the probe `<name>` (underscores as hyphens) and the probes that start with it, a changed `tests/<dir>/...` the probes that start with `<dir>`; those that no group of the run holds run in the job `smoke` (`CI_SMOKE_PROBES`). A crate of `lib/` or `proto/` that has no row reaches the groups of the programs that link it, directly or through other crates (`World` in `xtask/src/ci_scope.rs` reads the path dependencies of the workspace manifests, the dev ones left out), plus the host and kernel jobs and the smoke; a crate that so many programs link that every group is among them (`lib/abi`, `lib/rt`, `lib/posix-abi`, anything init links) runs every group. A file of `packages/`, the source of a port and the script `tools/build-<name>.py` reach the package job and the groups of what uses the package, by its recipe (`needs`, `image`, `depends` and `build_depends`, followed to the packages that build on it); a package of the base that every image holds reaches everything. A path no row and no graph explains still runs everything, and the host test `every_crate_service_app_package_and_port_has_a_rule` fails for a service, an app or a crate nothing links that has no row, so a new one cannot slip through. Documents reach the host group only; a service reaches the host group, the kernel boots, the smoke, the eight `guests-N` groups and `budgets`, and the network, package, graphics and storage services add or drop the groups and jobs that belong to them. A draft runs `build`, lint and the host tests only (`ready_for_review` runs it again). A job that a request adds to `tests/ci/full-run.txt` runs in its own run, drafts included: a probe that the run would leave out joins the job `smoke` (which brings its three fixed probes), and a step brings its group; the scope log says `new in the full run` for each.

The deliberate breaks (`BREAK_FAMILIES`) run for a family when a changed path is one of its own, on the request and in the batch alike; a change of `xtask/`, `tools/` or the workflow reaches every break. The jobs of the matrix receive the choice as `CI_BREAK_FAMILIES` and print the break probes they left out (`BREAKS skipped`). The merge queue and the requests of a merge batch pass `--groups-full`: every group and job, and the breaks of the features their paths can reach. A merge into main starts no run of its own (the batch before it ran on the same tree); the nightly run calls this workflow on main with `--full` (every group, job and break), and a push to a `release-*` branch runs it in full. The matrix starts the longest shares first. `ci` accepts a `skipped` job on a short request only. A change that cannot be read (the base is not fetched) is a full run. The host test `the_merged_requests_of_21_december_cost_less_under_the_short_tier` runs the map over the 29 requests merged on 21 December (`xtask/ci-scope-fixtures.txt`) and prints what each would have cost.

The groups hand the build to each other as the artifact `ci-build-tree` of the run (a tar compressed with zstd of `~/.cargo/registry`, `~/.cargo/git`, `~/.rustup/toolchains` and `target`, kept 1 day; the action `.github/actions/fetch-build` unpacks it; the registry cache stays in, because Cargo downloads every crate again without it). "Re-run failed jobs" finds the artifact for as long as it lives. A download has five minutes and three tries (`.github/actions/fetch-build/download.sh`: the first two read the artifact in eight ranges at once, `parts.sh`, the last as one stream), and the archive is read to its end before it is used. A share of `ci` starts it in the background before it installs its packages.

The job `build` gives every tracked file and directory of its checkout one date before it compiles, and each share sets the same date on its own checkout (`.github/actions/fetch-build/date.sh`), so that Cargo takes the restored build as fresh. The directories matter: a build script that watches one (`lib/datafs` watches `csrc`) reads its date, and a checkout makes it new. When none succeeds the job stops with `the build of this run did not download: use Re-run failed jobs, or Re-run all jobs when the artifact expired`, and no test job builds anything. The job `build` starts from a cache that `.github/workflows/build-cache.yml` saves on main (about 2.9 GiB); pull requests and merge queue runs only restore it and hand their build on by the artifact. That workflow runs on every merge into main and builds only when the key is new: the toolchain, `Cargo.lock`, the build scripts, the version of clang and the sources of the C packages. It builds from an empty tree. A request that changes one of these finds the newest older cache, and the stamps of the build scripts decide what is built again: a new pin of relibc builds relibc and everything that links it, about 20 minutes. It also saves swtpm and the source archives of the GPL packages there once, so that requests restore them and save no copy of their own. A request that changes the workflow builds as the proof that it works and saves no build cache.

A tree that one run built goes to another under the key of its inputs (`.github/actions/tree-key`), so that the same build is not made twice. The job `build` of `ci` uploads an empty marker `ci-tree-key.<key>` beside `ci-build-tree`. After the merge of a batch, the job `hand` of `build-cache.yml` takes the tree of the batch's run, whose head tree is the tree now on main, and saves it under `ci3h-<key>` in minutes, while the job `save` builds from an empty tree as before. When `save` has stored `ci3-<key>`, the job `drop` deletes the `ci3h-<key>` cache of the same key. For a request that moves a pin, `gh workflow run build-cache.yml --ref BRANCH` builds its tree and uploads it for one day; the job `build` of a merge batch takes it when its own cache holds no tree of that key. `tools/handed-tree.py` accepts a run of this repository only, never of a fork, by its workflow and event; the stamps still decide what is stale, so a tree that does not fit costs time only; a download that fails leaves the build as it was. Requests and the merge queue restore `ci3h-` caches; a release, the nightly run and a release branch do not.

## The groups of ci and the nightly run

`cargo xtask ci --list-groups` names the groups of a request, the areas that `ci-scope` chooses from. On GitHub their probes, steps and the jobs of their own are packed into shares by recorded times; see [CI shares and probe groups](ci.md). `cargo xtask ci --plan --jobs 2` prints every share with its units, and every group with its probes, lanes and weights. Allow about 2 to 3 minutes more per job for setup and the download of the build.

### A full run on one machine

A deliberate break counts as caught when the check that it aims at refuses the run for the expected reason: a probe fails with the words of that check, and a break of host tests fails the one named test with the words of its row (`xtask/src/caught.rs`, `DATAFS_BREAKS` and the other tables). A failed build, a boot that never came up, a failure of another test or check and a run that passes are errors of the job.

`cargo xtask ci` with no `--group` runs the whole request on one machine, as the groups do on GitHub, with one pool of guests. The builds that every probe needs run first, one after the other. Then the pool starts: every probe of the first lane, the boots of os-test and of Open POSIX, `--jobs` guests at a time (6 by default, the width measured clean on 13 December; 8 gained 2 % over 6), the longest first by `WEIGHTS`. Beside the pool runs the stream of the host in the background class of macOS (the efficiency cores): the host steps, the builds of packages (the games, the LVGL reference, dEQP, Wayland), `nginx-bench images` and the host tests of `budget-breaks`. A probe that links a package builds it itself and waits when the stream is at it. When the pool and the stream have ended, the lanes of the probes that judge the host's time follow, as in a group: the `HEAVY` probes (the same width as the pool), then the `TIMING` probes and the share probe of `budget-breaks unbound`, at most 3 at a time, then the `SOLO` probes one at a time with the second run of each `Timing` probe that failed on time. The last steps write the measures and judge the S5x rows of HVF alone.

`budget-breaks` is a job for each part (`budget_hog::PARTS`): the breaks that boot a guest run in the pool, the two parts of the host tests of kcore, ramfs, init and netd run in the stream, and the share probe with no budget bound runs in the quiet lane. `cargo xtask budget-breaks` still runs all of them in turn. The summary of a full run keeps the table of steps and adds the seconds of each phase (`build`, `pool`, `host stream`, `quiet lanes`, `measures and S5x`).

`cargo xtask ci --list-run` prints every step, probe and break that a full run executes, and `tests/ci/full-run.txt` pins that list: a host test fails when a probe, a break or a step comes or goes without the file. `cargo xtask ci --plan` prints the lanes of a full run with their weights and expected seconds.

The names of the checks that GitHub shows for a request are the names of the jobs: `build`, `share-01` and on, and `ci`. The jobs and steps of a run are packed into the shares by their recorded times (`tests/ci/job-times.tsv`, `xtask/src/ci_shares.rs`); `cargo xtask ci --plan` prints what each share of a full run holds, the first lines of a share's log name its probes, and `cargo xtask ci --share share-07` runs one on your machine with the same inputs (`CI_AREAS`, `CI_BREAK_FAMILIES`, `CI_SMOKE_PROBES`; unset: a full run). `ci` is the job that is green when all the others are, and the only check a branch rule or the merge queue needs to require. The nightly jobs (`nightly-boots`, `nightly-breaks`, `nightly-datafs-1`, `nightly-datafs-2`, `nightly-stress`, `report`) belong to the workflow `nightly` and no rule requires them.

### Weekly file checks

`python3 tools/root-matrix.py` runs `open-posix --files`, `os-test`,
`busybox-tests new`, `libc-test` and `posix-files` on RAM, the layered root and the data volume, in
sequence. The Sunday workflow saves the logs and sorted pass lists in
`target/measure/roots`. A repeated BusyBox name counts each time it runs.
The comparison prints both gains and losses against RAM.

The Open POSIX selection covers the pinned file sections, including
`mmap/1-2`. Its volume tests use `TMPDIR=/data/tmp`. On the data volume
os-test also changes directory there except for spawn and unistd tests
that run their own relative executable paths. BusyBox creates its case
directory under `/data/bb`. Absolute paths in upstream tests stay intact.

Each os-test and BusyBox variant uses the RAM list less its named
`*-differences.txt` entries. Each listed difference must still run and
fail with the recorded outcome. A missing case fails the check.
Open POSIX uses its existing lists for each root.

For `libc-test` and `posix-files`, select `--ramfs`, `--layered` or
`--data`. The data runs use `/data/lc` for the working directory and
`TMPDIR`. The two `*root-differences.txt` lists require exit 1 and
the recorded diagnostic. The portable file checks run one group per
process with terminal output for the descriptor checks. The build
compares the groups in `files.c` and `names.c` against `portable.txt`
and `ram-only.txt` in `tests/posix-procs`. The native `posix-files`
probe still runs separately with its RAM service sessions.

### The nightly run

`nightly-boots` also runs `cargo xtask event-suites` as a separate step.
Install `rustup target add aarch64-unknown-linux-musl` first. The builder
checks out pinned libuv and mio tags under `target/event-suites` and checks
the revisions. Each line of `tools/libuv-pass.txt` or `tools/mio-pass.txt`
names one upstream test in a fresh guest process with a 15-second deadline.
An unknown test, a failed assertion or a missing mio completion line fails
the run. Ordinary request jobs skip this step.

The libuv selection uses the portable poll backend, relibc headers and the
default four-worker pool. The runner rejects `UV_THREADPOOL_SIZE` overrides.
Each worker requests an 8 MiB stack, a lazy object whose pages take their
frames when a thread touches them, so the normal command quota carries the
four workers (stafeto#1085). The mio selection runs `many_threads` with 16
threads of 2 MiB stacks.
The mio
selection exercises epoll, eventfd, pipes and loopback sockets. Rust std
needs executable TLS, so mio links the guest startup archive and relibc
statically. The harness calls the upstream test bodies on the main thread.
The stock test worker and `waker_wakeup_different_thread` exited with
signal 11 in QEMU. Cross-thread Rust wakes remain outside the pass list.
The test binaries return `ENOSYS` for unsupported thread naming and the
spawn change-directory extension. These lists cover selected cases only.

`cargo xtask libc-test` boots the network image with the executables
listed in `tools/libc-test-pass.txt`. Each runs in a separate guest process
with a ten-second timeout. The build pins libc-test at
`63e36e934e8f2bedf645303a90b64098e2af6c8f` from `https://repo.or.cz/libc-test.git`,
uses the relibc sysroot with `-nostdinc` and `-fno-builtin`, and links with
the guest startup object and libc.so. The source checkout keeps the original
licences. `/lc/COPYRIGHT` includes the authors and math vector notices.

`cargo xtask libc-test audit` attempts all functional and math programs
and three regex regressions. The companion shared objects are fixtures.
The audit reports build errors, empty vector tables and process failures
by area and exits with an error after the last test if any remain. Build
diagnostics are in `target/libc-test/*.log`. The guest prints up to 400
bytes of output per process. The verdict follows the upstream exit code;
some math cases print `X` for tolerated differences. The build rejects
empty tables because upstream omits some long-double vectors on binary128.
The suite excludes API compilation probes and the remaining regressions.

`cargo xtask busybox-tests` is a step of the full `cargo xtask ci`, and
`nightly-boots` runs it too. A fresh shell image
expands `testsuite/runtest`, `testing.sh`, the utilities build's `.config`
and the 50 old-style cases in `tools/busybox-pass.txt` into `/tmp/bb`.
Guest ash runs the upstream harness against `/bin/busybox`. This image
adds four command quotas to the process pool for nested shells and
pipelines. The ordinary shell keeps its original pool.

Each listed name must pass exactly once. Skips, failures, missing names
and a nonzero exit fail the check. `cargo xtask busybox-tests break`
appends `exit 1` to the guest copy of `cat-prints-a-file`. The harness
printed `FAIL` and returned zero after later tests passed in the control
run, so checking its status alone would miss the failure.

The old-style list excludes `cp-copies-large-file`, which originally
needed the missing `/dev/zero`. A separate check measures an 8,193-character line, copies a file
containing sixteen such lines (131,104 bytes with newlines), and compares
the bytes. This check is outside the upstream pass count.

`cargo xtask busybox-tests new` runs 23 complete upstream `*.tests`
scripts under guest ash. Each runs in a fresh directory with `testing.sh`
and the utility build's configuration. The nightly check matches all 256
names in `tools/busybox-new-cases.txt`, including multiplicities. A skip,
a failure or a nonzero script status fails the run.

`cargo xtask busybox-tests audit` also runs the outstanding scripts in
`tools/busybox-audit.txt` and reports failures after the last script.
BusyBox 1.37.0 has 66 scripts. Of the 33 outside this audit, 31 lack
configured applets, `all_sourcecode` needs the source tree and `parse`
tests a build helper. The initial audit recorded 572 passes, 33 failures and 11
optional skips. Ten scripts had failures. `ash.tests` exited zero before
any assertions (line editing requires `script`, `hexdump` and devpts).

- Missing helpers: `which` for busybox, readlink and realpath (13 failures),
  `md5sum` for bc (2) and `seq` for xargs (1).
- Process model: the PID 1 query returned `ESRCH` (1). The layer now
  reports the reaper's online CPU mask and the nightly list includes taskset.
- Known upstream cases: sed flags two NUL cases and a missing label with
  `SKIP_KNOWN_BUGS` (3).
- Open discrepancies: grep matching and empty pattern files (3), sed
  in-place editing (6) and anchors (1), awk word boundaries (1), od
  floating-point output (1) and xargs `-e` without an argument (1).

`.github/workflows/nightly.yml` runs every night at 03:17 UTC (the quietest hours of the runners: of the last 100 runs of `ci`, 7 began between 01:00 and 06:59 UTC) and by hand (`workflow_dispatch`). It builds once and hands the tree to its groups as `ci` does (the artifact `ci-build-tree`, fetched by `.github/actions/fetch-build`). Its groups are `cargo xtask ci --list-nightly-groups`:

- `nightly-boots`: 9 variants of `nvme-persist` that a request no longer runs (`key nodisk`, `key wrongdisk`, `key wrongdisk breaks`, `key wrongdisk blank`, `key wrongdisk blank breaks`, `key foreign`, `key image`, `key image grown` and `blk-probe`), and the probes `comp-probe 1024x768` and `frame-probe 1024x768` (`NIGHTLY_BOOTS_WHEN_PRESENT`: taken when the list of probes has them, so that no run fails on a tree without them; `frame-probe 1024x768` is a `Timing` probe and is run again once like `frame-probe`). `gpu-probe 1024x768`, `gpu-probe refuse` and `display-probe 1024x768` stay in a request. A request keeps ten variants of `nvme-persist`: the plain run, `breaks`, `steps`, `key` and `upgrade` (the main paths of the disk service, its bound of steps, the key on the volume and the volume of the 0.5.1 image), and five that guard paths a change of a request touches: `stop-handlers`, `stop-handlers breaks` and `shutdown` (the stop path, issues #670 and #539), `mdts1` (split transfers) and `lba4096` (another block size), which the plain run never takes. The nine weigh 203 s together, 102 s of a group with two probes at a time. No moved case is a known flake, so the quarantine list is unchanged.
- `nightly-breaks`: the deliberate breaks that no request runs, each a step reported by its name: `ena-breaks` (97 s on a Mac with 12 cores, 3.4 GB at the peak, 1.2 GB of build directory), `nvme-breaks` (12 s), `usb-breaks`, `xhci-breaks`, `input-focus-breaks`, `keymap-breaks` and `uart-breaks` (3 s), then `layer-load breaks` (three boots of the image of the try-out under MTTCG, 1.1 GB at the peak, 3.5 GB of build directory with the images; the three faults took about 12 minutes). The breaks that boot a guest and are jobs of a request stay there (`efi breaks`, `its breaks`, `budget-breaks`, the `breaks` of the layer probes and the seven `layer-steps break ...`).
- `nightly-datafs-1` and `nightly-datafs-2`: the breaks of `lib/datafs` (`cargo xtask datafs-breaks`; `DATAFS_BREAKS` lists them), dealt out in turn between the two parts. Every break is a build of the host tests of the crate, and one job for all of them was once over the 90 minutes of its limit. The first nightly run of `nightly-breaks` ended when the runner of 16 GB received a shutdown signal in the middle of the unbroken run of those tests: four of them built volumes in memory (`tests_scale::with_wear_levelling_...` 9.3 GB, `tests_ctz::a_cut_at_every_sector_..._trust_prog` 6.3 GB, `..._wayposts` 3.9 GB and `tests_tail::a_cut_between_the_steps_of_a_copy_...` 2.2 GB at the peak, each measured alone), and four test threads put two of them side by side. The tests now give the memory of a volume back (`tests_storage`); the test of wear levelling runs its warm-up counts on up to four threads, about 250 MB each. `datafs-breaks` runs the crate's tests once with no break: all tests but those four with 4 threads, then those four one at a time (`DATAFS_HEAVY_TESTS`). Each break then runs the one test that its row names.
- `nightly-stress`: one step, `stress cases`, which runs every entry of `NIGHTLY_STRESS` in `xtask/src/ci.rs` (a name and the words after `cargo xtask`) one after the other. The scheduled run and `all` include this group. It runs the [Kani proofs](kani.md), the interleaving test and the [fuzz targets of relibc](fuzzing.md) on the host and fails if any case fails.

A local `cargo xtask ci` with no group never runs a nightly group: they run only when named.

A failed night opens the issue `nightly: failed on DATE` with the labels `area:ci` and `P1`, naming the failed jobs with their links, or comments on the oldest open issue of that title; the next green night comments on the open issue and closes it. The job `report` does this with the token of the workflow (`issues: write` and `actions: read` for the list of failed jobs, no other permission, no secret). On the schedule anything but success is a failure, a group cancelled by its 90-minute timeout included; a night cancelled by hand from the page of the run is rare and gets a report too. A green night closes only the issues nobody is assigned to (an assigned one gets a comment and stays open), and only when it speaks for the whole run: the schedule, or a run by hand of `all`. A run by hand reports only with `report` set to true, and a green run of one group changes nothing.

The retry of a `Timing` probe is planned with the slowest of its six measured runs (`SLOWEST` in `xtask/src/ci.rs`; `nvme-persist steps` printed no time, so twice its weight), because a retry planned with a median could run past `CI_DEADLINE_S`. A host test holds that the expected time of every group, 300 s of setup and the two retries a group may make fit in the 3,300 s of the deadline.

The order of proving the nightly run after the merge, all of it before the first scheduled night: watch the times of the groups of a request against `cargo xtask ci --plan --jobs 2`; run `gh workflow run nightly.yml -f group=nightly-stress`; then `-f group=nightly-breaks` (`ena-breaks` took 141 s on a runner; `layer-load breaks` failed on a Mac at its second fault with a seal timeout, see the note of 4 December), then `-f group=nightly-datafs-1` and `-f group=nightly-datafs-2` (each must fit in 90 minutes and keep under 16 GB); then `-f group=all`; then the report path on a trial branch with a failing entry in `NIGHTLY_STRESS`: `--ref BRANCH -f group=nightly-stress -f report=true` opens an issue, a second run comments on it, and `-f group=all -f report=true` on main closes it.

To run a nightly case by hand: on a Mac, `cargo xtask nvme-persist lba4096` (the words of a probe are in the usage of `cargo xtask`), `cargo xtask ena-breaks`, or a whole group with `cargo xtask ci --group nightly-boots` after the build steps. On GitHub, `gh workflow run nightly.yml --ref BRANCH -f group=nightly-boots` (the groups: `all`, `nightly-boots`, `nightly-breaks`, `nightly-datafs-1`, `nightly-datafs-2`, `nightly-stress`; add `-f report=true` to let the run open or close the issue), and `gh run watch` follows it. `gh workflow run probe.yml --ref BRANCH -f command="nvme-persist lba4096" -f repeat=3` repeats one case.

## Guest slots on a shared development machine

Several people and agents may boot guests on one machine. `tools/guest-slot` hands out N slots (default 3) so that functional probes run side by side and a probe that judges time runs alone:

```sh
tools/guest-slot run --label net-wget -- cargo xtask net-wget            # one slot
tools/guest-slot run --exclusive -- cargo xtask fast-switch-share         # every slot, alone
tools/guest-slot status                                                   # who holds what
```

A functional probe is one whose verdict does not compare times: a boot, a count of events, a transcript. A probe that compares times is exclusive: the probes marked `TIMING` in `xtask/src/ci.rs` (`TIMING` and `QUIET`), `rtbench`, `wcet`, the time stamps (`net-trace`, `switch-*`) and every `fast-*` probe. The slots are the directories `GUEST-SLOT-1` to `GUEST-SLOT-N` under `$GUEST_SLOT_DIR` (default `~/stafeto-briefs/devin`). A slot is taken by an atomic `mkdir` and holds `owner.json` with the pid of the tool; a slot whose pid is gone is removed by the next waiter (renamed first, so that two waiters never both remove it). An exclusive run takes the gate `GUEST-SLOT-GATE` first, so that later functional runs wait behind it and cannot starve it, then the old `GUEST-LOCK` and then every slot. A hand-made `GUEST-LOCK` is an exclusive hold that the tool never removes. While `NO-GUESTS` exists nothing starts. A wait prints the holders every minute; a hold past `--limit` minutes (30) prints a warning every limit and kills nothing. The host tests of the tool are `tools/test_guest_slot.py`.

Slots share the machine and not the build tree: two `cargo xtask` probes in one checkout write the same `target/` files (the kernel image, the boot images), so a second probe in the same tree can boot the first one's kernel (`init exited with code 2` in 5 s was seen). Run each probe in a checkout of its own, as the executors do with their worktrees. Some names under `target/` are locked (`xtask/src/row_lock.rs`): the loader's disks (`efi-disk-*`, with the firmware's variables beside them), the disks and folders of `vpn-writes`, and the folders `net-try*`, `net-ssh`, `net-cwrelay-*`, `safe-mode/*`, `layer-load-*`, `layer-time`, `sched-load-*`, `fast-nginx/*`, `debug-serial`, `boot-timeline*`, `efi-tpm`, `efi-identity*`, `watchdog-efi`, `users` and `nginx-probe`. A second run of the tree that wants one of them ends with a line that names the holder. The rest is not locked: the folders of the other probes, and other outputs of a fixed name such as console logs, captures and measurements.

The pid of the holder is checked for being alive and nothing else, so a recycled pid keeps a stale slot until that process ends: remove the directory by hand when `status` shows a holder that cannot be running.

## Probes on GitHub runners

The workflow `.github/workflows/probe.yml` runs one command on the arm64 runners of GitHub (`cargo xtask`, `cargo test`, `cargo clippy` or `cargo kani`), so that targeted probes run in parallel and leave the developer's machine alone. It starts only by hand, on the branch it is given, and the branch must carry the workflow file and `tools/probe-validate.sh`. The inputs are `tool` (`xtask`, the default, `test`, `clippy` or `kani`), `command` (the words after `cargo <tool>`), `env` (optional `NAME=value` words), `repeat` (1 to 5, default 1; a probe is repeated at most 5 times per run) and `timeout` (minutes for all runs together, 1 to 60, default 30). The text of the inputs may hold letters, digits, space and `- _ . , = /` and `:` only; the tests of that check are `bash tools/test_probe_validate.sh`.

With `tool` set to `test`, `clippy` or `kani` the job installs no QEMU and builds no guest, so the answer about one crate comes in a few minutes; `kani` installs the verifier first (docs/kani.md). The words of these three go to cargo itself, and the check refuses those that would make it run another program: `--config`, `+toolchain`, `-C` and `--codegen`, `-Z` (allowed for `kani`), a `--manifest-path` outside the tree, a `--solver` that names a binary and `--cbmc-args`. `env` may set none of the `CARGO_TARGET_*`, `CARGO_BUILD_*`, `CARGO_HOST_*`, `CARGO_ALIAS_*` and `RUSTDOC*` variables (`CARGO_TARGET_DIR` and `CARGO_BUILD_JOBS` are allowed). A test that needs what the guest build makes (libc.so for `lib/dynlink`) finds it only when the restored cache holds it.

```sh
gh workflow run probe.yml --ref my-branch -f tool=test -f command="-p kcore"
gh workflow run probe.yml --ref my-branch -f tool=clippy -f command="-p xtask --all-targets -- -D warnings"
gh workflow run probe.yml --ref my-branch -f tool=kani -f command="-p kcore --harness foreground_windows"
```

```sh
gh workflow run probe.yml --ref my-branch -f command="budget-breaks" -f repeat=3
gh workflow run probe.yml --ref my-branch -f command="net-probe" -f env="NET_PROBE_RUNS=r"
gh run watch          # pick the run; follows it to the end
gh run view --log     # the log; each run is a group, and the end has one line per run
```

At most 60 runs of the workflow may start in 24 hours: the first step of the job counts them with the GitHub API (this run included) and fails the job when there are more, before anything is built (the organization was flagged as spam on 4 December 2026 after 3,530 runs in 50 days, so the cap is the guard against volume). A probe on GitHub runs beside the Mac, where one guest lock serializes every emulator test: push the branch and start it with `gh workflow run probe.yml -R stafeto/stafeto --ref BRANCH -f command="layer-probe steps" -f repeat=5`, then follow it with `gh run watch -R stafeto/stafeto`. Start one probe at a time, with the repeats it needs and no more; a run that a second start cancels still counts.

The job restores the caches of `ci`, runs `cargo xtask ci --group build` (which builds what a cache lacks) and then the command `repeat` times. The summary prints `run N: ok` or `run N: FAILED` for each, and the job fails when any run failed. A failed job uploads the logs of `target` as the artefact `probe-logs`. A second start of the same command on the same branch cancels the first.

`env="STAFETO_HOST_LOAD=N"` keeps N threads of `cargo xtask` busy for the whole command, to see what a loaded host does to a probe (the groups of `ci` run two guests at a time on four cores). A load of 24 slows the copies of the layer service to minutes and reproduces no failure of the 6.2 s window of STARTING (`layer-posix copy race`), which needs a call that is answered STARTING after its copy.

A run that is longer than a group of `ci` has room for goes into this workflow. The Open POSIX Test Suite on the layered root is one: `cargo xtask open-posix --layered` boots the 1,986 tests of `tests/open-posix/layer-pass.txt` (`layer-expected-not-pass.txt` is empty) in 129 boots of the shell's layered root (the layer service over a blank data volume, the files of the image as the lower set), and takes 859 s of boots with two at a time on a Mac with Apple silicon (968 s with the build of the tests), where a group of `ci` has about 3 minutes to spare. There is no scheduled run: start it by hand before a release and after a change of the layer client, of the layer service or of the data file service.

The three faults of `cargo xtask layer-load` (the worker of the data file service left at the level of the programs, the hasher left below them, the worker of the layer service left at 29 with no `rt::lend`) are the command `cargo xtask layer-load breaks [FEATURE]`. The hasher below the programs is caught by the timing of the new instance (`T`) or by a seal of the frozen layer that does not end within 120 s of its commit while the load runs (`seal`), the same line on which the unbroken probe fails when a seal never ends. It takes 12 minutes for the three boots, so `ci` runs the probe alone (`layer-load`, about 4 minutes) and the faults stay for this workflow (`command=layer-load breaks`, `timeout=30`) and for the nightly run (`nightly-breaks`).

```sh
gh workflow run probe.yml --ref my-branch -f command="open-posix --layered --jobs 2" -f timeout=60
```

The run fails when a test of `layer-pass.txt` does not pass. `open-posix --layered --full` runs all 2,036 tests and prints each difference from `tests/open-posix/pass.txt`.

## The input service over USB

`cargo xtask usb-input-probe` boots `services/usb-input` over two `qemu-xhci` controllers with `usb-kbd`, `usb-mouse` and `usb-hub`. Keys, movements and buttons go in through QMP, plugging and unplugging through the monitor: hubs, 100 plugs, a port that flaps, a controller that is full, 20 ends of the service after each of which init stops both controllers and watches the DMA object, a run without controllers, one whose controllers do not fit the table, the steps under `-icount`, and a compositor that releases the keys of a service that ended. `cargo xtask usb-input-breaks` runs the four broken images, each caught by its own line; the two breaks of its host tests run with `input-focus-breaks`. The table is for the probe only: no image that ships has the service.

## Debugger

`cargo xtask gdb` starts QEMU stopped before the kernel starts: first a
small QEMU loader runs at the start of memory, and the kernel's first
instruction sits at address `0x40200000`. Then, in another terminal:

```
lldb target/stafeto.elf -o 'gdb-remote 1234'
```

While the MMU is off, code executes at physical addresses (the image is
placed at `0x40200000`), while symbols in the ELF are recorded at virtual
addresses (starting at `0xffffffffc0000000`). Set a breakpoint before the
MMU is enabled at the physical address: `breakpoint set -a 0x40200000`.

## A running program

The debug image holds `gdbstub`, and its process service opens debug sessions. No released image has either. There is one for QEMU, one for the Raspberry Pi 5 and one for EC2 (below). The superuser debugs one program by its PID.

### The debug image

```sh
ssh-keygen -t ed25519 -f ~/.ssh/stafeto          # once, when you have no key for it
cargo xtask debug-run --key ~/.ssh/stafeto.pub   # build the image and boot it in QEMU
```

`debug-run` builds everything the image needs, on a fresh checkout too, and boots it with the console in your terminal (Ctrl-A X quits; the first build downloads the sources of the programs and takes far longer than the next ones) and SSH of the guest on port 2222 of your machine (`--ssh PORT` names another). `cargo xtask debug-image --key FILE` builds the same image, `target/boot-debug.img`, and stops there.

SSH lets in the key of `--key` alone, into the account `user`, which may use `doas`. The command line of QEMU carries no key: it is part of the image, so build again for another one. Without `--key` nobody gets in over SSH. The guest makes its host key at each boot; keep it out of your list of known hosts, for example with these lines in `~/.ssh/config`:

```
Host stafeto
  HostName 127.0.0.1
  Port 2222
  User user
  IdentityFile ~/.ssh/stafeto
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
```

Without the last line every `ssh`, also the one inside gdb, warns that it added the host to the list of known hosts.

`ssh stafeto` then opens a shell, and `ps` there lists the programs with their PIDs.

### On a Raspberry Pi 5

```sh
cargo xtask pi5 --debug --key ~/.ssh/stafeto.pub
```

This writes `stafeto-kernel.img`, `stafeto-initrd.img`, `stafeto-cmdline.txt` and `tryboot.txt` into `target/pi5-debug`: the network image of the board with the debugger and with the key on its command line, so the key is of the kind `ssh-ed25519`. Copy the four files to the first partition of the card under their names and run `reboot "0 tryboot"` in the board's own system, which keeps its files ([pi5-boot.md](pi5-boot.md)). The board boots stafeto once. It returns to its own system at the next reset, and by itself after an hour (`--limit SECONDS`, 0 for no limit).

SSH and the gdb commands are those below, with the address of the board and port 22; the boot log on the serial console names the address. Over SSH a board has run an attach, a breakpoint, a step, a program started under `gdbstub` and a stop at a crash. Over the serial line, with a Raspberry Pi Debug Probe on firmware 2.3.1 and gdb on macOS, it has run `cargo xtask debug --serial` on a `sleep`: attach, backtrace, registers, a breakpoint set and listed, Ctrl-C and detach, and the shell was back on the line. Update a probe that still has firmware 1.01: that version can stop passing what the board sends after a quiet stretch ([raspberrypi/debugprobe#71](https://github.com/raspberrypi/debugprobe/issues/71)). The serial line is the debug UART at 115200 8N1 (`/dev/cu.usbmodem*` on macOS, `/dev/ttyACM0` on Linux). Close the terminal program before gdb opens the line.

### On EC2

`cargo xtask aws image --debugger` builds and registers a private image of your account that holds the debugger. `aws release` refuses its disk. SSH takes the key of the instance's metadata, as with a released image, into the account `user`, and the gdb commands are those below. On a t4g.small, with gdb 17 on macOS over SSH, it was tried on a shell (attach, backtrace, registers, a breakpoint, detach) and on a program started under `gdbstub`, whose output came before the message of its end.

### gdb over SSH

gdb on the host talks to `gdbstub` over SSH. It has to know AArch64: `gdb-multiarch` on Debian and Ubuntu, `aarch64-elf-gdb` of Homebrew on macOS (`brew install aarch64-elf-gdb`; write that name where this page writes `gdb`).

```
(gdb) set remotetimeout 60
(gdb) set sysroot /nonexistent
(gdb) set substitute-path /stafeto .
(gdb) file target/libc-so/programs/busybox-utils
(gdb) add-symbol-file target/libc-so/libc.so -o 0
(gdb) target remote | ssh stafeto doas gdbstub PID
```

A thread that waits in a system call (a `sleep`, a shell that waits for its command) shows its registers as they were at the call. gdb cannot write them: `set $pc = ...` answers `remote failure reply '01'`. `stepi`, `next` and `step` of such a thread return when the call does; Ctrl-C gets the prompt back. To step or to write a register, set a breakpoint, `continue` and do it there.

What is built for the target names the tree `/stafeto`, the registry of crates `/cargo` and the toolchain `/rust` (`tools/build_paths.py`), so that no release holds a directory of the machine that built it. `set substitute-path /stafeto .` in the root of the tree lets gdb find the sources (in lldb: `settings set target.source-map /stafeto .`), and `cargo xtask debug` sets it itself. The backtraces that xtask symbolizes name the files under `/stafeto` too.

`file` names the file with symbols of the program that runs, under `target/libc-so/programs`; the commands of BusyBox (`sh`, `sleep`, `ls`) are all in `busybox-utils`. `add-symbol-file` adds `libc.so`, which is linked at the address it runs at, and asks `(y or n)` first. `set sysroot` keeps gdb from reading a file of your machine that has the path of the program in the guest. `detach` leaves the program running, and so does the end of `gdbstub` for any reason. The SSH server of the debug image asks a silent client for an answer and ends the connection after three questions, 15 seconds apart.

Refused: an account that is not the superuser; `gdbstub` itself, its parents and its process group; a program that init started; a program that already has a debugger; a fifth session. gdb shows the line of `gdbstub` or of `ssh`, then `Remote connection closed`:

| line before `Remote connection closed` | cause |
|---|---|
| `gdbstub: not permitted: ...` | `doas` is missing, or one of the programs above |
| `gdbstub: no such process` | no program has that PID, or init started it |
| `gdbstub: the program has a debugger already` | a second debugger on one program |
| `user@127.0.0.1: Permission denied (publickey).` | the image holds another key; SSH takes no password |
| `Connection closed by ...` or `Connection reset by peer` | several logins at once (below) |

The SSH server holds two connections of one address that have not logged in yet (`MAX_UNAUTH_PER_IP` in `tools/dropbear/localoptions.h`), so start a second debugger once the first has attached, or build the image with a higher limit.

A fault stops gdb twice, at the fault and again before the program ends by the signal: type `continue` twice to end it. The second stop is the end of the process: the POSIX layer takes the fault and ends the process by the signal with a call of the kernel, and a session stops at that call, shown as `posix_abi::coredump::end`, while the process still has its memory and its stacks. A signal from another program that ends it stops gdb once, before the end. `kill` of gdb answers `Can't kill process` for a program that was attached to: `detach`, then `doas kill PID` in the guest. `p/x $v0` prints a vector register as one 128-bit number, and `info registers vector` shows all of them.

A program that calls `exec` while it is debugged looks to gdb like the end of the old process: gdb reports that it was terminated with SIGKILL, the session is over, and the new image runs on under the same PID. A new session attaches to it.

A program that does not stop, because a CPU does not answer, is reported on the console of gdb, and Ctrl-C asks again.

Under QEMU, gdb attaches and detaches in 0.6 to 0.7 s on an idle guest. Beside two spinning threads on one CPU it takes 12 to 13 s, of which the SSH login alone (`ssh GUEST true`) takes 7 to 8 s.

`cargo xtask debug-probe` runs the whole scenario with a real gdb and a real lldb, in five parts that `cargo xtask debug-probe refusals`, `session`, `ends`, `lldb` and `start` run one by one.

A program that stands with no packets from the debugger for 30 minutes is let go: `gdbstub` takes its breakpoints out, the program runs on and `gdbstub` ends with status 1. That includes a breakpoint at which a person thinks for 30 minutes. `--idle SECONDS` (1 to 86400) sets the limit; time in which the program runs does not count.

### A program started under the debugger

```
(gdb) target remote | ssh stafeto doas gdbstub -- PROGRAM ARGS
```

The program stands before its first instruction, with nothing of it run. It runs as the account `doas` was called from (`DOAS_USER`), with that account's groups, `HOME`, `USER`, `LOGNAME` and `SHELL`; `--root` before `--` keeps the superuser. Its standard input is `/dev/null`. Its standard output and standard error are one pipe of `gdbstub`, which sends what the program writes to the debugger inside the protocol (`O` packets), all of it before the reply that says the program stands or has ended. A program that buffers by `isatty` therefore prints late. While the program stands, its output waits in the pipe. A program without a slash is looked for in `PATH`.

Refused: a set-ID program, a script (name its interpreter and give the script as an argument) and a program that is not linked at a fixed address.

Such a program belongs to the debugger: `kill` ends it, and so does the loss of the line, the idle limit or a failure of `gdbstub` before the first `continue`. After the first `continue` a lost line leaves it running, and `detach` leaves it running at any time. `gdbstub` then stays until no writer of the pipe is left and passes the output to its standard error; what standard error no longer takes is dropped. After the end of the program `gdbstub` ends at once, and a child of the program that writes later gets `EPIPE`. A `gdbstub` that is ended by a signal before the first `continue` cannot end the program: depending on the moment the program ends by SIGHUP or runs on.

### With lldb

lldb starts no relay of its own, so give it a local port. With `ncat`:

```
ncat -l 127.0.0.1 2345 --sh-exec 'ssh stafeto doas gdbstub PID'
```

```
(lldb) settings set plugin.process.gdb-remote.packet-timeout 60
(lldb) target create target/libc-so/programs/busybox-utils
(lldb) gdb-remote 127.0.0.1:2345
(lldb) target modules add target/libc-so/libc.so
(lldb) target modules load --file busybox-utils --slide 0
(lldb) target modules load --file libc.so --slide 0
```

Without `target modules load` a breakpoint resolves and is not put into the program. `--file` takes the name of a module without its directory. The `lldb` part of the probe runs this session through a relay of its own with the lldb of Xcode on macOS (lldb-2103); ci on Ubuntu installs lldb 23. The `ncat` line was tried by hand on macOS.

### With VS Code

The C/C++ extension drives gdb. This `launch.json` attaches to a running program of the guest:

```json
{
  "version": "0.2.0",
  "configurations": [
    {
      "name": "stafeto: attach",
      "type": "cppdbg",
      "request": "launch",
      "program": "${workspaceFolder}/target/libc-so/programs/busybox-utils",
      "cwd": "${workspaceFolder}",
      "MIMode": "gdb",
      "miDebuggerPath": "gdb-multiarch",
      "customLaunchSetupCommands": [
        { "text": "set remotetimeout 60" },
        { "text": "set sysroot /nonexistent" },
        { "text": "file ${workspaceFolder}/target/libc-so/programs/busybox-utils" },
        { "text": "add-symbol-file ${workspaceFolder}/target/libc-so/libc.so -o 0" },
        { "text": "target remote | ssh stafeto doas gdbstub ${input:pid}" }
      ],
      "launchCompleteCommand": "None"
    }
  ],
  "inputs": [{ "id": "pid", "type": "promptString", "description": "PID in the guest" }]
}
```

For a program that the debugger starts, write `doas gdbstub -- PROGRAM ARGS` in the last command. This configuration is untested in VS Code itself. The setup commands of this file were given by hand to `gdb --interpreter=mi` (gdb 17 on macOS), which attached to a shell of the guest, listed its frames and threads and detached.

### Over a serial line

For QEMU, `cargo xtask debug-run --serial 4000` puts the console on port 4000 of your machine; the guest boots when a terminal program connects (`nc 127.0.0.1 4000`). At the console of the machine, whose shell is the superuser's, start the stub in the foreground and then leave the terminal program:

```
gdbstub --serial PID
```

From another account write `doas gdbstub --serial PID`. Then run gdb with the commands above and `target remote 127.0.0.1:4000`, or `target remote` with the device of the line.

`gdbstub` passes every byte through while it runs and gives the terminal its mode back when it ends, also on SIGHUP, SIGINT and SIGTERM; after `kill -9` type `stty sane`. Ctrl-C before the first packet of a debugger gives the line up. Leave `set remote interrupt-on-connect` off in gdb. Disconnect gdb before the session ends by the limit: what a gdb that is still connected sends is typed at the shell.

The line carries the kernel log and the output of programs as well. Bare gdb (`target remote /dev/ttyUSB0`) works only on a quiet line, with no log, no output of a program and no login during the session: a `%` or `$` with a `#` after it in that text ends a command with `Invalid hex digit`, and a `-` can make gdb send a command twice, so that a write is done twice. The filter in `lib/gdbproto` (`filter`), which passes gdb the packets alone and keeps the rest as text, removes both; `cargo xtask debug --serial` uses it (below).

One program at a time holds the line: close the terminal program before gdb or `cargo xtask debug --serial` opens it. While `screen` on macOS holds the device, `cargo xtask debug --serial` ends with `Resource busy (os error 16)`. A program that opens the device without an exclusive hold lets a second one in, and the two then take each other's bytes. With no `gdbstub` running on the console, `cargo xtask debug --serial` ends with `the stub named no program` and its first packet stays typed at the shell, where it runs with the next line unless Ctrl-C drops it first.

`cargo xtask debug-serial` runs the serial line under QEMU: a session by value through the filter among text with these characters, a session of bare gdb on the quiet line, Ctrl-C and SIGTERM, and the limit after a cut line.

### When the line is cut

Over SSH, the server asks the silent client three times, 15 seconds apart, then ends the session: `gdbstub` ends, takes its breakpoints out, and the program runs on. A new session attaches to it.

A serial line has nobody to notice the cut. `gdbstub` keeps the console: for as long as the program runs, and up to the idle limit once it stands. Start gdb again on the same line. With `cargo xtask debug --serial` there is nothing else to do; with bare gdb, give `set remote interrupt-on-connect on` before `target remote`, which stops a program that was running. `detach` then gives the console back.

After a `detach` from a program that `gdbstub -- PROGRAM` started, `gdbstub` stays in the foreground of the console until the program closes its output. Ctrl-Z and `bg` give the shell back. Ctrl-C ends `gdbstub` and with it the program's output: the program's next write ends it.

### `cargo xtask debug`

One command on the developer's machine starts gdb on a program of a running guest and names the files with symbols itself:

```sh
cargo xtask debug stafeto PID                                  # over SSH: ssh -T stafeto doas gdbstub PID
cargo xtask debug -- ssh -T -i ~/.ssh/stafeto -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -p 2222 user@127.0.0.1 doas gdbstub PID   # any command that reaches a gdbstub
cargo xtask debug --serial /dev/ttyUSB0                        # after `gdbstub --serial PID` on the console
cargo xtask debug --serial 127.0.0.1:4000                      # a serial line that QEMU serves on TCP
```

Before gdb starts, the command asks the stub for the name of the program, looks among the built programs (`target/libc-so/programs` and `target/aarch64-unknown-none/release`) for the files of that name and takes the one whose code is the code in the program's memory. For any other file, name it with `--exe`. A file of another build is refused. Over a serial line it compares the first 1 KiB and 16 pieces of the rest of the code; over SSH all of it. A command of BusyBox is looked for in the files of BusyBox. `--exe ELF` names the file, which is checked the same way. A dynamic program gets `libc.so` added as well.

gdb is `STAFETO_GDB`, or else `gdb-multiarch`, `aarch64-elf-gdb` or `gdb`, the first that runs. `--batch` gives it the commands of the session on standard input. `--listen PORT` starts no gdb: the command listens on 127.0.0.1:PORT for one debugger (lldb, an editor) and prints what to type. On a serial line `--baud N` sets the speed (115200). The filter of the line works in every form of `--serial`, and the other text of the line is printed. The filter asks again for a packet the line broke, after a second and then after waits that differ (1.37 and 1.74 s), so that a log with a steady period does not break every copy. Before the command that follows, it sends `qStafetoSync:N`, a query of its own with a number never used before; `gdbstub` answers `sync:N` after every answer still on its way, and the filter drops those late copies. A debugger that leaves a serial line without `detach` is detached for by the command. After a `detach` from a program that the stub started, the command can take 10 seconds to return, the time it waits for the line to close.

## Time stamps of the kernel

The kernel feature `stamps` is a debug build: no normal or ci image has it, and
the `.text` of the normal kernel is the same with or without the code. Each CPU
keeps a ring of 8 192 records of 16 bytes (counter, point, CPU, key) in 128 KiB
of frames taken at boot, written with interrupts masked and no lock. The six
points are an interrupt coming in, a thread made ready (with its cause), a
thread getting the CPU, an SGI sent and received, and the entry to and exit
from `wfi`. `object_info` with the kind `STAMPS` and a resource with `KSTATS`
reads a ring in portions of 60 records, and can freeze all rings so that a
long dump reads what the load made.

`STAFETO_TRACE=1 cargo xtask net-trace run --systems s4 --workloads w1
--phases at --rates 300` builds the kernel with the feature and the images with
the stamps of the network path. Right after the load the guest freezes its rings
and the network service dumps them to the console after its own, as lines
`tr k<cpu> <point> <ticks> <key>`. `cargo xtask net-trace show DIR` merges them
with the rings of the programs by the counter and splits the window of each
request into the wake-up to the SGI, the SGI in flight, the exit from `wfi`, the
wait in the run queue and the work of the programs, for all requests and for the
slowest 1 %; `--worst N` lists the records of the kernel and of the programs
inside the N slowest windows. `cargo xtask net-bench run --stamps` runs the plain
images on the kernel with the stamps, to measure what the stamps cost.

### Open the timeline in Perfetto

`cargo xtask net-trace perfetto FILE_OR_DIR... -o run.pftrace` reads the same console logs as `show`. Open the result at <https://ui.perfetto.dev>. Each log gets separate tracks and a consecutive window starting at its first event on the capture-relative timeline. The exporter uses the recorded counter frequency (24 MHz for old logs without one).

CPU slices show dispatch observations up to the next dispatch, interrupt entry or idle boundary. READY and RUN also identify threads. The kernel stamps give interrupt entries only; socket calls and epoll waits come from program stamps. Unpaired boundaries appear as instants. Counter tracks show ring totals and holder levels. Unknown point numbers stop the export. The separate `pcp` profile format uses `cargo xtask profile`.

### Capture a deadline on QEMU

`cargo xtask trace-timeline` boots two clients at level 2 with the `stamps` kernel. One produces switch passes separated by timer waits. The other sets an exclusive counter deadline 250 ms ahead through `object_info(STAMPS)` with KSTATS and a gate page, then sleeps past the deadline. The producer has read access to the gate. The reader has read access to the rings. A second image closes the gate 60 ms early. Both images must show CPU and switch slices. Only the first may contain the final pass with RX count 4660. The producer also attempts a write after the deadline.

Open `target/trace.pftrace` in Perfetto. To replay the console record, run `cargo xtask net-trace perfetto target/timeline.tl -o replay.pftrace`. Times start at the earliest retained event. A CPU slice starts on dispatch or entry to WFI. A pass measures elapsed time including interruptions. The QEMU passes use the same record layout as the ENA switch; their counts are synthetic.

`STAFETL1` contains little-endian 64-bit frequency, arm and stop ticks, CPU count and service epoch. Each CPU, then the switch and two stack slots, supplies three 64-bit counts (absolute head, uncertain boundary, retained events) and pairs of 48-bit fields (tick offset from arm, CPU/point/key). A SHA-256 digest covers the header and streams. The decoder checks the digest, lengths, point dictionary, source, order and time bounds. `excluded` includes older history and records outside the tail. `boundary` counts the newest reservation skipped in each nonempty program ring. A change of epoch during capture, unstable program head, torn kernel batch or event at the deadline fails the snapshot.

`STAFETL2` appends a directory before the digest: for every distinct RUN, READY or HOLDER thread, in ascending order, a 32-bit kernel index, a 32-bit process serial and a zero-padded 16-byte name. The reader reserves 64 rows within the same 28 KiB limit and fails if they overflow. Both host commands accept the earlier format. Perfetto assigns synthetic IDs across input files; labels retain the kernel index and process serial.

The reader looks up live owners after the cut. A free slot stays numeric, an unresolved serial appears as `unknown`, and reuse before lookup can identify a later owner. Init names its own services. POSIX children such as nginx workers require a separate process-service directory.

On one CPU the reader matches netd's role samples to retained RUN intervals. The TL2 index word holds the thread in its low half and a role code in its high half (zero for unknown, then switch, stack0, stack1, ena and roots). Each role keeps eight ticks. Starts before the retained window need a fresh observation during the window. Interrupts and idle entries invalidate a dispatch; tied ticks give no evidence. Conflicting observations suppress labels. The QEMU deadline and tail fixtures use `tl-load` as the switch producer.

`net-trace tail` ranks unique RX keys with no observed TX by age at the cut alongside completed requests. `open >=` marks a lower bound assuming complete observations through the cut. The excluded final reservation could contain a TX. Repeated pending keys remain ambiguous. The report counts each completed switch pass overlapping slow windows once. A zero budget marker means the sample succeeded with clear flags; older captures omit these clean samples.

### Fixed-rate capture

`--trace-half` uses `STAFETL3` on one CPU. It keeps up to 4095 switch
events (one reservation excluded), 512 kernel stamps and the thread
directory. The two stack streams retain head counts only. Switch events
use a little-endian 24-bit field (three high bits index `TAIL_POINTS`,
21 low bits count ticks since the previous event or arm), then the
32-bit key. A delta of 2097151 introduces a full 64-bit delta before
the key. Encoding runs after the cut. The producer and its ring size
are unchanged. The raw and stored gzip buffers each grow by 8 KiB;
the 36 KiB raw bound leaves room for base64 on a 64 KiB console.
Excess escape records fail capture. Kernel history can begin later
than the slow requests. Inspect the unknown share before attributing CPU.

Require at least 800 completed requests and 800 scheduled intervals
(21.8 ms at 36700/s, four seconds at the 200/s probe rate). Allow two
64-connection boundary bursts plus 5% drift, capped at 30%. The window
starts at the first retained switch event and includes silence to the
cut. The sample supports investigating individual slow requests. Compare
multiple independent cuts with the full client distribution before
generalizing to the entire phase. `cargo xtask trace-tail` exercises
the full ring; `cargo run -p xtask --features break-tail-short -- trace-tail`
must reject the short suffix.

### Replay spans locally

`cargo xtask net-trace otlp FILE_OR_DIR... -o capture.bin` writes a binary OTLP `ExportTraceServiceRequest` to a new file. Each console log replays its intervals up to the host export time with `clock=replay`. The console carries no Unix clock anchor or label-to-thread mapping. IDs are stable for the same inputs in the same order. Incomplete slices have zero duration and `unmatched=1`. Use a smaller capture when the combined file would exceed 64 KiB.

## Live OpenTelemetry export

`traced` (services/traced, #952) posts spans of the kernel's IPC calls to a collector that the operator names, as OTLP/HTTP protobuf. It is off by default and acts like a debug probe on demand: an image has the program only when it was built for it (the kernel feature `stamps`, init's table `table-net-traced` and the service feature `trace` of init and of the process service, as `cargo xtask otel-live` builds them), and the program sends nothing until `/etc/otel.conf` names a collector. No image of a release has it. The debug image of EC2 that sends the spans to CloudWatch is `cargo xtask aws image --otel` (docs/aws-monitoring.md); there the program runs on CPU 1.

### Point a system at a collector

Write the file in the running system; the program looks for it every two seconds and starts without a reboot:

```
collector 192.168.1.20:4318
service stafeto-lab
sample 100
```

`collector` takes an IPv4 address and a port, with no name lookup. `service` is the `service.name` of the resource (default `stafeto`; letters, digits, `.`, `_`, `-`, at most 64). `sample N` keeps one call in N (default 100, 1 keeps all); the choice depends on the number of the request and a seed of the boot, so the same load gives the same selection from a given seed. A line the parser does not know rejects the whole file, so a mistyped directive gives no export. Each state is told once on the console: `traced: no /etc/otel.conf, nothing is sent`, `traced: no collector in /etc/otel.conf, nothing is sent`, `traced: /etc/otel.conf line N is wrong, nothing is sent`, and, when it starts, `traced: sending to HOST:PORT as NAME, one call in N`. The file is read once when the program starts sending; to change it, restart the image.

`relay on` takes the place of `collector` in an image that also has the CloudWatch reporter `cwrelay` (services/cwrelay, #1012): `traced` then hands each batch of spans to the reporter over the channel and the 64 KiB buffer that init gives both programs, and the reporter sends it to the X-Ray endpoint with TLS and the credentials of the instance role, when the user data of the instance opts in (`spans GROUP` in the block `#stafeto-cloudwatch`). TLS and the credentials stay in the reporter. `traced` puts one batch in the buffer and calls the channel; the call returns when the reporter has sent the batch (200) or not (a refusal for good is a 400, a try that may be repeated a 503, both as the exporter reads an HTTP answer), and the exporter keeps its retries, the lifetime of a batch and its circuit. The deadline of the answer is 12 s. A reporter that ended closes the channel and `traced` says so once: `traced: the channel to cwrelay is closed, nothing more goes up`. `collector` and `relay` exclude each other in one file.

On QEMU's user network the host is 10.0.2.2. Any OTLP/HTTP receiver on port 4318 takes the posts. With the OpenTelemetry Collector (`otelcol-contrib`):

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
exporters:
  debug:
    verbosity: detailed
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [debug]
```

With Jaeger, run the all-in-one image with port 4318 published (current versions take OTLP on it by default) and open the UI on 16686. The traces appear under the name in `service`.

### Trusted network only

The connection is plain TCP and plain HTTP: no TLS in this step, no authentication of the collector and nothing that hides the spans on the wire. Point it at a collector on a trusted network, or at a relay on the same host or the same segment that adds TLS and holds the credentials of the real backend (an OpenTelemetry Collector with an `otlphttp` exporter does that). Keep the guest's route to the collector inside that network. The file names where the spans go, so only the superuser may write it: in the image `/etc` is `dr-xr-xr-x` and owned by uid 0, and the file the shell writes is `-rw-r--r--` owned by uid 0 (`cargo xtask otel-live` checks both and the uid of the shell). Keep it so on any image that has the program.

### What is sent

Each IPC call that the kernel's rings show from request to reply becomes two spans in one trace: `ipc.call` (client) and its child `ipc.serve` (server), whose parent is the call. The attributes are the numbers of the two threads (`stafeto.caller.thread`, `stafeto.callee.thread`, `stafeto.thread`) and the times. The resource has `service.name` and nothing else; the scope is `stafeto.kernel.stamps`. No name, address, program counter, handle, payload, path, block number, key or user label is in a span, and the program has no way to read one: it sees the kernel's records, which carry thread numbers, causes and the counter. The kernel's rings tell the thread of the client from the thread that ran last on the CPU of the request, so a request that found no waiting receiver is not a call the rings show, and the thread numbers have no names in them. The rings of the programs on the packet path (`lib/trace`) live in the memory of their processes and are written to the console when a process ends; the live program does not read them, and the spans of the network service and the layer are those of the kernel's view.

Each span carries `process.executable.name`, the program that runs the thread: on `ipc.call` the caller's, with the callee's as `callee.process.executable.name`, and on `ipc.serve` the callee's. The rings hold thread numbers only. Each pass the program asks the kernel which process holds a number (`object_info(STAMPS)` with `STAMPS_THREAD_PROCESS`) and takes the name of that process's serial from the tables of init (the records of its table, with the name of the record) and of the process service (the programs of POSIX, with the name of the program), which it asks again, at most every 100 ms, for a serial it does not know. The program asks the kernel for the process of a thread as it reads the record and keeps the serial in the record, so a number that passes to another process while the reader lags (a lag of seconds under a burst) still names the process that held it when the record was read. A call end (one for each span) whose thread was already free at the read has no attribute and counts in `unnamed_free` (programs of short life, such as the children of `httpd` and shell commands, end before a lagging reader comes); one whose process neither service knows counts in `unnamed_unknown`. `cargo xtask otel-live` requires a name on every span end of a thread that belongs to a program of init's table, which runs as long as the guest; ends on other threads may have none, and their number depends on the speed of the host. The break that asks at the export (`break-resolve-late`) shows only in the host test of a lagging reader: in a run on QEMU the export follows the read by one pass at most. The tables are served to a record with the resource `trace` (init) and to the superuser and to the record of `traced` (the process service, which refuses any other with PERMISSION, since serials come in the order the processes were made) and exist only in images built with the feature `trace`.

The program maps the counter to Unix time with the realtime clock, read between two counter reads each second. A clock before 2020 is unset and nothing is sent. A step of more than 100 ms starts a fresh map and withholds the calls that cross it.

### Cost and bounds

The program runs at level 2 on CPU 0 under a budget of 100 us of each 10 ms, then at level 1 for the rest of the period (`traced` in docs/levels.md and docs/contracts.toml, so `cargo xtask rta` counts it): 1% of one CPU, which no service above it can feel. Each pass reads at most four batches of 60 records of each CPU's ring. At about 2 million records a second the budget leaves a few cycles for a record, so a busy machine loses records; the program counts them and says so. Its memory is bounded: 4 096 records waiting for each CPU, 256 calls open (a call with no reply for a second is forgotten), 512 finished calls waiting for a batch, and eight requests of at most 64 KiB in the sender, one of them in flight. A batch goes out at 64 calls (128 spans) or after 250 ms. A full queue drops the new batch, a full list drops the oldest call, and each loss is counted. The program makes the collector wait for nothing else: the connect, the whole write and the whole read each have a deadline of one second (a collector that takes a byte a second does not hold the link), three failures in a row stop the attempts for five seconds, and a batch that fails is tried again after a jittered wait (honouring `Retry-After`) up to three times within 30 s, with the same bytes. A collector that is slow or absent costs spans of the program's own; the other services never wait for it.

The TCP work of the export is the network service's. Every send is a connection that `netd` serves at its own level (48), on its own budget: a SYN, the segments of one request, the answer and the close. The bound is one request of at most 64 KiB for each 250 ms of calls (the batch is 64 calls, and a smaller one goes out when it has waited 250 ms), so about 256 KiB a second at the most, and the same bytes again for each retry (three attempts within 30 s), which a collector that answers 503 repeats until the batch expires. The program never sends faster than that, and a full queue drops the batch before it costs the network service anything, but the work it does cost is the network service's budget and not `traced`'s 1%: on a machine that serves the packet path near its budget, enable the export for a short look and switch it off (remove the file and restart the image).

The console shows the counters while they change, every five seconds: `produced` (the records the kernel wrote to the rings since the program began), `read`, `lost` (written over before the reader came), `merge_lost`, `unsampled`, `open_lost`, `spans`, `requests`, `unmapped` (calls the clock could not place), `dropped_waiting`, `dropped_queue`, `accepted`, `permanent`, `retries`, `exhausted`, `failures`, `timeouts`, `circuits`, `unsynced`, `steps`, `unnamed_free`, `unnamed_unknown` and `refreshes`. `produced` equals `read` plus `lost` up to what the last pass had not yet read, which `cargo xtask otel-live` checks (and its break that drops every second record fails it).

Under a burst the loss is counted and large: the budget of 100 us of each 10 ms leaves the reader a few cycles for a record at the kernel's peak rate, and in the runs of `cargo xtask otel-live` on QEMU, whose `httpd` traffic comes in bursts, 13% to 17% of the records the kernel wrote were written over before the reader came (`lost`; one run: written 41 489, read 34 359, lost 7 130), while a run with a quiet part lost none. The spans that arrive are whole calls (a call whose records were lost does not become a span, and `open_lost` counts the ones that began and never finished), so a burst gives fewer spans and no wrong ones. The books close as `produced = read + lost`, with `read` the records the program took and `lost` those it counted missing; a run in which they do not close is a bug of the reader and the probe fails it.

### The checks

`cargo test -p traced` runs the whole path on the host against rings and a collector in memory: the configuration, the merge of rings in the order of the counter, the pairing of requests and replies, the clock map, the spans decoded by the independent reader `otlp::decode`, a collector that answers 503 and 429, one that is down and one that stalls. `cargo xtask otel-live` boots the image on QEMU with tools/otlp_receiver.py on the host: no file and a file with a wrong line send nothing, then a file with the collector gives the spans of the guest's `httpd` traffic after the collector answered 503 twice, with the retry carrying the first request's bytes again. A span `netd.request` must arrive too: the probe sends single requests until one does, for at most 30 seconds, since under a burst the 64 marks of a lane of netd are written over before the reader comes to their records. `cargo xtask otel-live breaks` runs three images with a deliberate fault (`break-drop-every-second`: the reader drops every second record; `break-no-retry`: the sender gives a batch up at its first failure; `break-ignore-config`: the program sends to 10.0.2.2:4318 whatever the file says), and each must fail the check that names it. Further images break the serials of init and of the process service, and build netd with no live marks.

## Profile of the program counter

The kernel feature `stamps-pc` (it includes `stamps`) is the "profile" build: no
normal or ci image has it. Each CPU adds its own deadline to the timer, 1 ms on
average and drawn uniformly from 0.5 to 1.5 ms by a shift register of the CPU, so
that the samples do not keep step with the 1 ms budgets. An interrupt that comes
from EL0 while the deadline is due records the saved address, the thread and the
process in a ring of 16 384 records (256 KiB) of that CPU. A deadline that comes
due while the kernel runs or the CPU idles is counted (`kernel`, `idle`) and
skipped, with no burst afterwards. The same freeze word stops these rings and the
sampler. `object_info` with `STAMPS` and the bit `STAMPS_PC` reads a ring in
portions of 60 records; `STAMPS_PC_STATS` returns the counters and
`STAMPS_PC_PROCESS` the serial of the process of a thread handle. Without the
feature every hook is empty, and `cargo xtask pc-identity` checks that the
executable sections of the normal and the test kernel keep the bytes of the base
commit.

`tests/pc-probe` shows how to read the rings and write them to the console as
`pcp` lines. `cargo xtask profile LOG --image-dir DIR` turns such a log and the
ELF files of the image (`target/images/<image>/`) into a flat profile: samples,
percent and function, with the unresolved samples in the denominator.
`cargo xtask pc-profile` runs the probe on QEMU and requires the busy function on
top; `cargo xtask pc-breaks` shows that a wrong address, a fixed period and a
catch-up burst each fail. Profiled runs stay out of throughput medians.
The probe uses QEMU's instruction clock for the spin loop and timer.
It checks both the p10-p90 spread and a p10 below one period
for gaps between samples on the same CPU. A fixed draw schedules the
next sample at least one period from the recorded tick. Host delays
can widen the spread while preserving that lower bound.

On AWS the machine has no way out but its console, so the program `tests/pc-capture`
(library `lib/pcfold`) folds the samples in the guest by CPU, process, thread and
address, writes the fold as a compact record (`PCF1`, varints, addresses as steps from
the one before), wraps it in gzip of stored blocks and base64, and puts it between
`STAFETO-BEGIN profile.pcf` and `STAFETO-END profile.pcf`, the framing `aws bench`
reads. It captures once, when a load of 8 s has ended (the trigger of `pcfold`). A fold
longer than 40 KiB is shortened by cutting the addresses to larger lines. `cargo xtask
aws image --profile` builds the image, `cargo xtask aws bench --profile` reads the record and
prints the flat profile of each image (see docs/aws-bench.md), and `cargo xtask profile
RECORD --console LOG --image-dir DIR --unnamed nginx-fast` does the same from files.
`cargo xtask pc-capture` runs the capture program on QEMU and checks that the record
comes back through the console format with the hot function on top.

## A program that crashed

A POSIX program can leave a core file that lldb or gdb on the host opens with a backtrace of every thread: [crash-core.md](crash-core.md).
