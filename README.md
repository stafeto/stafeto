# stafeto

A POSIX operating system on its own capability microkernel, written in Rust for AArch64.

The system is soft real time with measured bounds: the longest stretch the kernel runs without taking an interrupt is the longest seen in the kernel test workloads, and CI holds it under a limit; long operations run in bounded portions. It claims no hard real time and no proof of a worst-case time. Every driver and service runs as an ordinary isolated process, so a fault in a driver ends that driver, which `init` restarts; programs that hold sessions with it may get errors; a program that loses the network service `netd` ends with status 75, and its start script runs it again against the new `netd` (#757). These are the properties that real-time, embedded and server systems need. The goal is a system that runs ordinary POSIX software (shells, editors, system tools) on top of a kernel small enough to reason about. <!-- claim:kernel-bound,kernel-portions,hardware -->

*Stafeto* is Esperanto for "messenger" and "relay": the system is built around messages that pass control from hand to hand.

**The home of the project is https://stafeto.org.** Start there:

- [Documentation](https://stafeto.org/docs/): [get started](https://stafeto.org/docs/get-started/) (run it in QEMU or on AWS, log in, install packages), [build for stafeto](https://stafeto.org/docs/build/) (C, C++ and Rust programs, packages, POSIX coverage), [architecture](https://stafeto.org/docs/architecture/) (the kernel, the services, the network and storage, with diagrams) and [reference](https://stafeto.org/docs/reference/) (system calls, protocols, commands, limits).
- [Status](https://stafeto.org/status/): what works, what does not work yet and what is planned.
- [Releases](https://stafeto.org/releases/), [packages](https://stafeto.org/packages/) and the [blog](https://stafeto.org/blog/).

The packages and their signed index are at https://pkg.stafeto.org/<series>/aarch64/ (the index of the series 0.11 is `https://pkg.stafeto.org/0.11/aarch64/INDEX`), and the release archives are at https://releases.stafeto.org/<tag>/. The source and the issues are at https://github.com/stafeto/stafeto.

## Try it

The steps with every detail are at https://stafeto.org/docs/get-started/.

Download `stafeto-<version>-aarch64-virt-base.tar.xz` (the shell and the package tool) or `stafeto-<version>-aarch64-virt-full.tar.xz` (every package, with the network programs; it needs 1024M of memory) from https://releases.stafeto.org/<tag>/ (for example [v0.11.0](https://releases.stafeto.org/v0.11.0/)), unpack it and run:

```sh
./run.sh              # QEMU with emulation, any host
./run.sh --cpus 4     # four CPUs
./run.sh --hvf        # hardware virtualization on a Mac with Apple silicon
```

On QEMU you get a BusyBox `ash` shell with line editing as root, with `bash`, `nano`, `htop`, `top` and `ncdu`; Ctrl-A X ends QEMU, and files live in RAM, so changes are gone after a restart. On AWS, launch the public image named in the release notes and run `ssh -i KEY user@ADDRESS` (the key pair of the instance opens the ordinary account `user`; there is no login as root); `doas -s` gives a root shell, `adduser`, `passwd` and `su` manage accounts, and a second 2 GiB volume mapped as `/dev/sdf` keeps the SSH host key, the accounts and `/data` over a reboot (about 0.19 USD a month in eu-central-1, approximate; map `/dev/sdf` to `NoDevice` to launch without it; see docs/data.md and `docs/packages.md`, "The data volume on EC2"). From 0.12.0 on, `scp -i KEY file user@ADDRESS:` and `sftp -i KEY user@ADDRESS` copy files, and `doas reboot` and `doas poweroff` stop the services in order and restart or stop the machine; on the image of 0.11.0 copy a file of up to 8 MiB with `ssh -i KEY user@ADDRESS 'cat > file' < file`.

## What works today

- **Kernel.** A capability microkernel of about 264 KiB (270,360 bytes, the record in `kernel/size.txt` that `cargo xtask build` holds the image to; `cargo xtask kernel-size` shows where the bytes come from; there is no fixed size limit) with 46 system calls over handles with rights: processes, threads, channels, timers, memory objects, device windows and interrupts. Synchronous messages with priority inheritance, fixed-priority scheduling with 64 levels and sporadic-server time budgets, per-process quotas for kernel memory, memory that is never writable and executable at once. <!-- claim:priority-inheritance,budget-enforced -->
- **Bounded timing, measured.** The longest stretch the kernel runs without taking an interrupt is measured under `-icount` and `cargo xtask kernel-test icount` fails when it passes 18,000 instructions; long operations run in bounded portions, and the steps of the services are counted under `-icount` against a budget in CI (`docs/non-preemptible-paths.md`). `cargo xtask wcet` adds kernel block coverage, stack depth and a first static estimate for each system call; the estimate is far above the measures and some loops have no bound yet, so the bounds rest on measurement and no proof is claimed (`docs/wcet.md`). <!-- claim:kernel-bound,service-steps,kernel-static -->
- **Several CPUs.** Up to 32 CPUs (`MAX_CPUS` is 32), tested on 4 in QEMU: `ci` runs the kernel tests, the test init and guest probes on 4 CPUs, the kernel tests once on 32 emulated CPUs, and the runs on HVF and Apple VZ use 4 CPUs by hand; the checks of several CPUs also passed on up to 8 cores of EC2 (`docs/smp.md`). Real-time bounds are stated for up to 4 CPUs; the first boot on a board, a Raspberry Pi 5 on four CPUs, is described in `docs/pi5-boot.md`; the public AWS image runs on the 2 CPUs of a t4g.small. The model is per-CPU kernel data, one short object lock, commands between CPUs and partitioned scheduling, and the bounds of a real-time analysis on several CPUs wait for a board (`docs/smp.md`). <!-- claim:smp-analysis -->
- **Time budgets.** A thread can be bound to a sporadic-server budget of C per period T (`budget_create`, `thread_bind_budget`, `reply_receive`), and `object_info(THREAD_STATE)` also returns the thread's preemption count. `init` gives budgets from its table to the network service, to the RAM file, pipe and terminal services and to the console driver (150 us of each 10 ms). Each of the three services takes at most C of each T from levels 33 and above and, once its budget is spent, works at level 32; the console driver keeps its own work under its budget and falls to level 32 in the same way. The data file service and the layer service have budgets for their worker threads, which run above the programs while the budget is bound. Levels at or below 32 get no share guarantee in the series 0.11. `init` keeps a journal of overruns. <!-- claim:budget-enforced,service-budgets,budget-journal -->
- **Services in user space.** `init` starts and supervises services and restarts a crashed one (on the EC2 image the RAM file, process, clock, pipe, terminal, package and host key services, the disk in memory and the shell launcher are not restarted, and on the AWS image 30 s of silence from such a service reset the machine, `docs/debugging.md`): console and Virtio drivers, a RAM file system, pipes, a terminal with pseudo-terminals, processes, clock and entropy, the network, the packages, the data file service on the NVMe disk, the layer service and the compositor.
- **POSIX.** All 1,035 interfaces that POSIX.1-2024 requires are present. os-test `basic` passes 1,184 of 1,187 tests and the Open POSIX Test Suite 1,986 of 2,036. Real-time priorities stand differently from Linux: see [docs/real-time-programs.md](docs/real-time-programs.md). `fork`, `exec`, signals, threads, timers, `mmap`, file locks, local sockets, `/proc`. New in 0.8.0: `memfd` with seals, `eventfd`, `timerfd`, `signalfd`, `flock` on the RAM root, `SO_PEERCRED` and file descriptors of shared memory in `SCM_RIGHTS`, which libwayland needs; a program with windows waits for them in `poll`, `select` and `epoll`. `SCHED_SPORADIC` is defined for compilation and refused (`EINVAL` from `sched_setscheduler`, `sched_setparam` and `posix_spawn`, `ENOTSUP` from `pthread_setschedparam` and `pthread_attr_setschedpolicy`; `_POSIX_SPORADIC_SERVER` and `_POSIX_THREAD_SPORADIC_SERVER` are -1). `struct sched_param` is 48 bytes. Series 0.10 and later take the C layouts and constants of musl 1.2.5 for aarch64 (`pthread_attr_t` 56 bytes, `posix_spawnattr_t` 336, `struct sigaction` 152, the values of the `PTHREAD_*`, `FD_CLOEXEC`, `LC_*`, `PATH_MAX` and the other limits), so that programs built for musl, among them Rust programs for `aarch64-unknown-linux-musl`, find them in `libc.so`; `cargo xtask abi` compares the headers with musl's. The earlier series keep the layouts they froze (`pthread_attr_t` and `posix_spawnattr_t` of 96 bytes). The ABI series 0.5, 0.6, 0.7, 0.8, 0.9, 0.10 and 0.11 are frozen. `EWOULDBLOCK` equals `EAGAIN`.
- **Programs.** relibc is the C library. BusyBox 1.37 and the ready-made utilities linked into it give 103 of the 112 POSIX utilities, and GNU bash 5.3, GNU nano, htop and ncdu run on it. C++ programs link libc++, libc++abi and libunwind of LLVM 23.1.6 statically: exceptions, run-time type information, threads, `thread_local` and iostreams work (`docs/cxx.md`). Every third-party program is a package with one description file.
- **Files on `/data`.** On an image with the data file service (the try-out on EC2, with its second disk) `/data` keeps its files across reboots: the POSIX calls for files, permissions and ownership by the rules of POSIX, a cut of the power leaves the old or the new generation of a file, and BusyBox `vi` saves there. Released in 0.6.0; since then a `read`, `write`, `pread` or `pwrite` of any size goes in parts of up to 64 KiB under a lease and is atomic against other callers. The departures are in [docs/data.md](docs/data.md).
- **Layered root (new in 0.7.0).** On the layered image, `layer freeze` takes snapshots sealed with SHA-256 manifests, and `layer rollback`, `squash`, `check` and `remove` manage them (steps C0 to C5). Limits: 15 snapshots on a new volume, 10,240 index entries, no hard links ([docs/layers.md](docs/layers.md), held to the code by a test); the measured times are in the [release notes](docs/releases/0.7.0.md). The QEMU archives have no data volume, so their root writes to memory as before.
- **Storage and the layer service (changed in 0.8.0).** A step of a walk in the data file service reads at most 256 blocks of the device (192 for a walk of a path), measured on AWS gp3 (a t4g.small, 12 December 2026, [notes of 0.8.0](docs/releases/0.8.0.md)) at 0.62 to 0.63 ms a block, so such a step is bound at 0.32 s; the step that carries out a job has no bound yet ([#1894](https://github.com/stafeto/stafeto/issues/1894)). After a stop of the data service that was not clean, the walk of a volume of 1 GiB takes about 70 s; until it ends the layer service answers WALKING and the client asks again, where it blocked before ([docs/data.md](docs/data.md), [release notes](docs/releases/0.8.0.md)). <!-- claim:data-step,data-walk -->
- **Debugging and faults (new in 0.11.0).** gdb and lldb debug running programs over SSH or a serial line, in debug images that you build yourself ([docs/debugging.md](docs/debugging.md)). A crashed program can leave an ELF core file ([docs/crash-core.md](docs/crash-core.md)). In the images that ship, a watchdog of the kernel resets the machine when `init` stops feeding it or the kernel panics; it does not catch every hang. BusyBox `ntpd` can keep the calendar ([docs/time.md](docs/time.md)).
- **Network.** A TCP/IP service in user space with sockets and epoll, DHCP, `wget` and `curl` over TLS, nginx, also on a user-space FreeBSD stack (F-Stack), and Dropbear SSH. On EC2 the stack runs over the ENA device and serves the same programs. On one AWS vCPU (c6g.medium, December 18-20, 2026), nginx-fast with three opt-in ENA settings served 89,295 requests/s for a 5,349-byte file against 85,709 for Linux in the same session; Linux had the lower p99 at half load ([docs/performance.md](docs/performance.md)). Both ran above the network baseline of their instance type ([what that means](docs/performance.md#network-baseline)). One comparison on Apple VZ, with its conditions, its win and its loss, is in [docs/status.md](docs/status.md). The levels of the services are one map with a response-time analysis ([docs/levels.md](docs/levels.md)), the switch of the network service runs above the file and terminal services, and the driver of the ENA device resets a transmit queue that stops completing. A response over HTTP/2 from nginx was cut short in about one of ten runs of the probe in early December 2026 (#826); a lost write wake in the network service was fixed (#828) and the cut was not reproduced on demand. <!-- claim:network-tail,response-analysis -->
- **Security.** A set-ID program takes only verified sessions (pipes, network, entropy, data, packages and the layer service) from its caller, a wait on a shared-memory address needs the right to the object, the stack canary comes from `AT_RANDOM`, which the loader fills from a boot seed, all C code is built with `-fstack-protector-strong`, and `crypt` salts are random. Packages are signed, and releases carry a signed index.
- **Machines.** QEMU `virt` with emulation (GICv2 and GICv3), QEMU with HVF on Apple silicon, Apple Virtualization.framework, and AWS EC2 Graviton (t4g.small in `eu-central-1`, booted through an EFI loader, with the ENA network device), and a Raspberry Pi 5 (experimental).

The details of each part and the known limits are in [docs/status.md](docs/status.md).

## What does not work yet

- No hard real time and no proven worst-case times: the bounds are measured, and the static estimate of `cargo xtask wcet` is far above the measures. <!-- claim:hardware,kernel-static -->
- SMP is tested on 4 CPUs in QEMU under emulation, with HVF and Apple VZ by hand, and its checks have run by hand on up to 8 cores of EC2; 32 CPUs run under emulation only, and no bound is claimed on a board.
- The HTTP ceiling of nginx-fast on one AWS vCPU is at or above Linux only with the three opt-in ENA settings, and the slowest responses at half load still take longer than on Linux ([docs/performance.md](docs/performance.md)); no general ranking against Linux is claimed.
- After a stop of the data service that was not clean, a volume of 1 GiB is walked for about 70 s, and the first change on `/data` waits for it; `statvfs("/data")` can report a low count of free blocks for a while after space is freed (#651); `fcntl` and `flock` locks on `/data` answer `ENOLCK` (#868).
- A FREEZE of the layered root is refused while a file of the live layer is open for writing, so a machine that keeps logs on the root will often meet the refusal (#747).
- No hard links on the layered root and on `/data` (`link` answers `EMLINK`).
- The only board is a Raspberry Pi 5, experimental: it has Ethernet and SSH, keeps everything in memory, was tried on one board of 1 GB, and nothing published is measured on it ([docs/pi5-boot.md](docs/pi5-boot.md)).

## Where it is going

The work runs in subprojects. Subproject 1 (the kernel and a minimal userland) and subproject 2 (POSIX and services) are done in the sense of their plans. The network and the packages arrived in 0.3.0, AWS EC2 Graviton in 0.4.0, scheduler time budgets in 0.5.0 and the try-out image for AWS (SSH, nginx, the package manager and a data volume for the host key) in 0.5.1. Release 0.5.2 brought nginx 1.30.7 with nine security fixes, 0.6.0 gave POSIX programs the data volume as `/data`, added a frame clock and scene drawing to the composition service and OpenWF Display over the display driver, and froze the ABI series 0.6, and 0.6.1 repaired the data volume after a power cut in seconds. Release 0.7.0 brings the layered root of the shell images with the command `layer`, large calls on `/data`, C++ programs, EGL and OpenGL ES on a software driver and the window manager `desk`; its notes are in [docs/releases/0.7.0.md](docs/releases/0.7.0.md) with the list of known problems. Release 0.8.0 brings the Wayland prerequisites of the POSIX layer, windows that `poll`, `select` and `epoll` watch, steps of the data service bound by the reads of the device and measured on AWS, a layer service that answers while the volume is walked, one map of the levels of the services and a transmit watchdog for the ENA device. It is the first release whose package tool reads the package host `https://pkg.stafeto.org/<series>/aarch64/` (the older series are archived there by hand), and its files are built, signed with the release key `stafeto-release-2027` and uploaded on the owner's Mac (`docs/release-local.md`). Its notes are in [docs/releases/0.8.0.md](docs/releases/0.8.0.md) with the list of known problems. Release 0.9.0 brings the opt-in ENA settings (LLQ, zero-copy transmit, device checksums), a file cache in the POSIX layer, the first paired HTTP measurements against Linux on AWS, timelines for Perfetto, live OpenTelemetry export to the operator's own collector, Kani and Loom checks of the kernel and the release of the public AWS image from the published disks; its notes are in [docs/releases/0.9.0.md](docs/releases/0.9.0.md) with the list of known problems. Release 0.9.1 fixes the resolver, which read a name of four labels such as `logs.eu-central-1.amazonaws.com` as the address 0.0.0.0; its notes are in [docs/releases/0.9.1.md](docs/releases/0.9.1.md). Release 0.9.2 fixes a crash of the reverse lookup of the resolver on a malformed PTR answer, found by fuzzing; its notes are in [docs/releases/0.9.2.md](docs/releases/0.9.2.md). Release 0.10.0 opens the series 0.10 with the layouts and limits of musl, the build kit for C and Rust programs, stacks that take memory on touch, a first boot on a Raspberry Pi 5 and opt-in monitoring on EC2; its notes are in [docs/releases/0.10.0.md](docs/releases/0.10.0.md) with the list of known limits. Release 0.11.0 opens the series 0.11 with the debugger, up to 32 CPUs, core files, the watchdog over `init` and time from NTP; its notes are in [docs/releases/0.11.0.md](docs/releases/0.11.0.md) with the list of known limits. Series 0.3 and 0.4 were last signed on 30 November 2026 and their indexes expire on 30 December 2026 (`docs/release.md`, "Support of series"); no fixes are backported to them.

**In 0.11.0**

- gdb and lldb on running programs, in debug images that you build yourself ([docs/debugging.md](docs/debugging.md)).
- Up to 32 CPUs, and the shell and its commands on every CPU.
- Core files of crashed programs ([docs/crash-core.md](docs/crash-core.md)), a watchdog of the kernel over `init`, and time from NTP ([docs/time.md](docs/time.md)).
- More figures from the opt-in monitoring of an EC2 instance ([docs/aws-monitoring.md](docs/aws-monitoring.md)).

**Next**

- A public VPN image (#886, [guide](docs/vpn.md)). Its tunnel is slower than that of Linux: on one AWS vCPU Linux carried 37 % more ([the measurement](docs/releases/0.11.0.md#the-vpn-tunnel-beside-linux)).
- The open items of the milestone 0.12.0 in the tracker.
- Real-time evidence and the steps held under B, the kernel audits, and the tail of the latency at half load, where Linux still has the lower p99 ([paired measurements and limits](docs/performance.md)).
- Storage: the choice of a second volume format (#751) and the layer service.
- Graphics are paused until a later release; what is built stays in the tree.

**Later**

- Shared libraries: `libc.so` and a dynamic loader are in; next come `dlopen` of new libraries and more sharing of data pages between processes.
- OCI export and import of layers, and compositions (#778, #779), after the second volume format.
- The nine POSIX utilities that need services of their own: `at`, `batch`, `lp`, `mailx`, `locale`, `localedef`, `gettext`, `ngettext` and `msgfmt`.
- System integrity: every program carries an Ed25519 signature from the release key or from an approved developer. A program with a broken or foreign signature does not start, and a manual scan checks the whole system against a signed manifest.
- Real-time evidence: WCET bounds that hold for every kernel path, interrupt accounting, SMP ready to be called supported, and service budgets that drop to level 1 with the service's own work under a budget.
- Hardware boards: the Allwinner A64 (the PINE A64-LTS) with U-Boot, the 16550 UART and real-time measurements on the board; then the STM32MP2.
- Graphics and input: virtio-gpu, a keyboard and a tablet, a compositor and Doom are in. C programs draw with EGL 1.5 and OpenGL ES 2.0, 3.0 and 3.1 on Mesa's softpipe driver into windows of the compositor, and show scenes with OpenWF Composition and Display (`docs/egl.md`, `docs/openwf.md`); the dEQP suite of Khronos runs against it (`docs/deqp.md`). The window manager `desk` (C with LVGL, `docs/desk.md`; `cargo xtask desk`) puts a frame with a title and buttons around each window and a panel with a launch list, the windows and a clock above them; windows move by their title, resize by the corner, maximize, minimize and close, and Super and Tab switch them. The screen of the images that ship is 640 by 400 whatever the device's `xres` and `yres` say; the probe images take another mode from the display driver (within 4 MiB, each side at most 1280, `docs/compositor.md`, "The screen mode"); a frame of the whole screen of 1024 by 768 takes three periods, so a render thread with a budget and weston are later work.
- Network: IPv4 is in. BusyBox `wget` fetches over HTTP and over HTTPS with TLS 1.2 only; it checks no certificate, so use it where the content is verified another way (see `docs/posix-coverage.md`, Names and `wget`).
- Apps: an app sandbox. The package format and signed packages are in.

## Build from source

You need rustup, QEMU and dtc (on macOS: `brew install qemu dtc`); rustup installs the toolchain from `rust-toolchain.toml`. The POSIX programs also need Clang/LLVM, LLD, Python 3, GNU Make and Git (on macOS: `brew install llvm lld make gnu-sed`). The Apple Virtualization commands need the Xcode command line tools.

```sh
cargo xtask ash-shell    # build the shell image and boot it in QEMU (Ctrl-A X quits)
cargo xtask run          # the native shell; --hvf on Apple silicon
cargo xtask vz           # the shell through Apple Virtualization.framework
cargo xtask doom         # play Doom in a QEMU window (--machine hvf on a Mac; docs/doom.md)
cargo xtask test         # host tests, kernel tests, guest probes
cargo xtask ci           # everything CI runs: formatting, lints, licences, tests
cargo xtask dist         # the release files in target/dist
cargo xtask layer-cli    # the command layer in the layered image, over two boots in QEMU
cargo xtask help         # every command
```

## Documentation

The guide for operators and developers, with diagrams, is at https://stafeto.org/docs/. The pages below are the source documents it is written from.

| Page | What it covers |
|---|---|
| [docs/status.md](docs/status.md) | each part of the system in detail, the numbers with their conditions, and the known limits |
| [docs/time.md](docs/time.md) | the calendar time: the time page, stepping and slewing, NTP with BusyBox `ntpd` and its limits |
| [docs/evidence.md](docs/evidence.md) | each real-time claim with its probe, its recorded number, date and machine, and the break that shows the probe can fail (generated by `cargo xtask evidence`) |
| [docs/smp.md](docs/smp.md) | the model for several CPUs, its limits and how to measure them |
| [docs/wcet.md](docs/wcet.md) | the worst-case timing tools |
| [docs/pi5-boot.md](docs/pi5-boot.md) | stafeto on a Raspberry Pi 5: the files, the network, how a boot ends, the power service with its time limit and its reset |
| [docs/pi5-gpio.md](docs/pi5-gpio.md) | The pins of the Raspberry Pi 5's header for programs: which pins, who may use them, what a circuit must not rely on, the steps on a board |
| [docs/pi5-radio.md](docs/pi5-radio.md) | The radio chip of the Raspberry Pi 5: who owns its power lines and pins, which bits it may write, what stays after a crash |
| [docs/tpm-probe.md](docs/tpm-probe.md) | the probe build of the EFI loader that asks a TPM 2.0 for random bytes and a derived fingerprint: what it prints, the proof on QEMU with swtpm, and the steps of the run on AWS |
| [docs/kani.md](docs/kani.md) | the Kani proofs of small kernel properties: what each proves, its bound and run time, and what lies outside it |
| [docs/verification.md](docs/verification.md) | bounded two-CPU models, sequential checks and reproducible negative controls |
| [docs/fuzzing.md](docs/fuzzing.md) | the fuzz targets of the network switch and the network service: how to run them, the seeds and the results of the first campaign |
| [docs/non-preemptible-paths.md](docs/non-preemptible-paths.md) | bounded kernel paths and their costs |
| [docs/layers.md](docs/layers.md) | the layered root: its limits, what a program sees at each limit and the command `layer` |
| [docs/crash-core.md](docs/crash-core.md) | core files of crashed programs: how to turn them on, where they go, what they hold and how `cargo xtask core` opens one |
| [docs/data.md](docs/data.md) | the data volume as `/data` for programs: the rules, the large calls, the leases and the limits |
| [docs/ena.md](docs/ena.md) | the ENA driver: the watchdogs, the hints of the device, the reset in place and the counters |
| [docs/levels.md](docs/levels.md) | the levels, budgets and periods of every service, worker and driver as the code has them today, held to the code by a test |
| [docs/posix-coverage.md](docs/posix-coverage.md) | POSIX coverage and the conformance work left |
| [docs/openwf.md](docs/openwf.md) | OpenWF Composition and Display for C programs: what is implemented, how to run the demo, the differences and the real-time properties |
| [docs/desk.md](docs/desk.md) | the window manager `desk`: the frames, the panel, the launch list, resizing, maximizing and minimizing, the clock, the memory it needs and how the probe judges it |
| [docs/cxx.md](docs/cxx.md) | C++ programs: libc++, libc++abi and libunwind, how to link them, what the probe checks and the limits |
| [docs/egl.md](docs/egl.md) | EGL and OpenGL ES on Mesa's softpipe driver: the platform for compositor windows, the functions and extensions, the configurations, swaps, threads, the level of a client that draws, the numbers of a frame |
| [docs/wayland.md](docs/wayland.md) | the Wayland stack: how libffi, libwayland, libxkbcommon and weston are built for relibc, the patches, and what the C library still lacks |
| [docs/deqp.md](docs/deqp.md) | The dEQP test framework of VK-GL-CTS on stafeto: how it is built, the platform, the runner in batches, the baseline of the same Mesa on Linux, the departures and the deqp-smoke job |
| [docs/packages.md](docs/packages.md) | how third-party programs are packaged |
| [docs/build-kit.md](docs/build-kit.md) | build C and Rust programs with the relocatable sysroot |
| [docs/release.md](docs/release.md) | versions, how a release is made, the support of series and the public AWS image |
| [docs/release-local.md](docs/release-local.md) | signing and publishing a release on the owner's Mac, the package host on Cloudflare R2 |
| [docs/releases/](docs/releases) | the notes of each release; [0.11.0](docs/releases/0.11.0.md) is the newest, with its known limits |
| [docs/compositor.md](docs/compositor.md) | the composition service: windows, buffers, the frame clock, damage and the limits |
| [docs/lvgl.md](docs/lvgl.md) | text and widgets: LVGL and FreeType in the windows of C programs |
| [docs/doom.md](docs/doom.md) | playing Doom: the games image and how to run it |
| [docs/graphics-licenses.md](docs/graphics-licenses.md) | the licences of the graphics stack |
| [docs/open-posix-map.md](docs/open-posix-map.md) | the Open POSIX Test Suite results: every test that does not pass, by the part that owns the fix |
| [docs/kernel-size.md](docs/kernel-size.md) | where the bytes of the kernel image come from |
| [docs/net-bench.md](docs/net-bench.md) | the measurement of HTTP on stafeto against Linux on Apple VZ, and its method |
| [docs/nginx-bench.md](docs/nginx-bench.md) | the measurement of nginx on stafeto |
| [docs/aws-bench.md](docs/aws-bench.md) | the measurement of HTTP on stafeto against Linux on AWS, and the expiry of every machine the AWS tool starts |
| [docs/boot-timeline.md](docs/boot-timeline.md) | the stamps of a start, its timeline on QEMU, and the time to SSH against Linux on EC2 |
| [docs/aws-monitoring.md](docs/aws-monitoring.md) | what an AWS instance reports with no agent (status checks, recovery, console output, a reboot alarm), the CloudFormation stack for the role and log groups, and the opt-in `cwrelay` reporter |
| [docs/performance.md](docs/performance.md) | paired HTTP results on one vCPU, CPU cost and tail latency |
| [docs/vpn.md](docs/vpn.md) | the VPN image for AWS: how to start and use it, what it protects from and what it does not |
| [docs/vpn-bench.md](docs/vpn-bench.md) | WireGuard throughput and packet loss on one AWS vCPU |
| [docs/linux-guest.md](docs/linux-guest.md) | the Linux guest of the network measurement |
| [docs/zoneinfo.md](docs/zoneinfo.md) | time zones in programs |
| [docs/debugging.md](docs/debugging.md) | debugging hangs and crashes |
| [docs/ci.md](docs/ci.md) | CI probe groups and timing estimates |

## Repository layout

| Directory | Contents |
|---|---|
| `kernel/` | the microkernel: objects, IPC, processes, threads, memory, SMP, system calls, the ITS, the entry of exceptions |
| `karch/` | the AArch64 layer of the kernel: boot code, exception vectors, MMU, caches, GIC, timer |
| `kboot/` | what the kernel reads at boot: device tree, boot information, memory map; no `unsafe`, tested on the host |
| `kcore/` | kernel logic that builds and tests on the host |
| `lib/` | `abi`, `rt`, `bootimg`, `ext4ro`, the data file system (`datafs`), the drivers' libraries (`nvme`, `ena`, `pci`, `virtio-*`), the window and composition clients and the `posix-*` crates |
| `proto/` | message protocols between programs and services |
| `services/` | `init`, drivers and the system services (`process`, `ramfs`, `pipe`, `tty`, `netd`, `datafs`, `layerd`, `pkgd`, `compositor` and others) |
| `apps/` | the native shell, the commands `layer` and `pkg`, the window manager `desk` and the demos of graphics |
| `boot/` | the EFI loader, the firmware tree for AWS EC2 and `tpm-wire`, the TPM 2.0 commands of the loader's probe build |
| `keys/` | the public keys and the revocation list of the release |
| `ports/` | the C sources and patches of programs ported to stafeto (`desk`, Mesa, F-Stack, libc++, OpenWF and others) |
| `third-party/` | the vendored littlefs and smoltcp with the changes of stafeto, the Spleen font (BSD-2-Clause), and the headers of musl 1.2.5 that `cargo xtask abi` compares with |
| `packages/` | descriptions of third-party programs |
| `tests/` | guest test programs and probes |
| `fuzz/` | cargo-fuzz targets of the network switch and the network service, a workspace of its own |
| `tools/` | builds of relibc and the packages, the VZ runner, release and licence tools |
| `xtask/` | build, run, test and measurement commands |
| `docs/` | documentation |
| `notes/` | design notes of individual parts |

## Security

To report a vulnerability, read [SECURITY.md](SECURITY.md): write to security@stafeto.org or open a private report on GitHub, and keep the report private until a fix ships. Only the latest series receives fixes.

## License

The kernel, `karch`, `kboot`, `kcore`, services, drivers, the shell, `xtask`, the tests,
`lib/ext4ro` and the POSIX crates that programs do not link
(`lib/posix-signal-queue`, `lib/posix-credentials`) are under
GPL-3.0-or-later ([LICENSE](LICENSE)). The libraries that programs link
(`lib/abi`, `lib/rt`, `lib/bootimg`, `lib/process-client`, `proto/*`) are
under MIT ([LICENSE-MIT](LICENSE-MIT)).

The POSIX system layer that programs link (crates listed by
`tools/check-licenses.py`) is GPL-3.0-or-later with the GCC Runtime Library
Exception 3.1 ([LICENSE-GCC-exception-3.1](LICENSE-GCC-exception-3.1)):
programs under any licence, including GPL-2.0-only BusyBox, may link it.
Services stay GPL-3.0-or-later. relibc and its dependencies keep their own
licences (THIRD-PARTY-NOTICES, which `tools/check-licenses.py` writes to
`target/relibc/` and every boot image with a program on relibc carries).

The shell image also holds ready-made utilities, built from their own
sources unchanged by `tools/build-ready-utils.py`: `getconf`, `join` and
`pathchk` of sbase (MIT), `file` and `iconv` of toybox (0BSD), `compress`
of ncompress (public domain), `csplit`, `gencat`, `m4` and `write` of
chimerautils (BSD), `pr` of nbase (BSD), `pax` of paxmirabilis (BSD, MirOS)
with the `fts` of musl-fts (BSD), `newgrp` of util-linux (GPL-2.0-or-later)
and `tput` and `tabs` of ncurses (MIT). Their licence texts and the exact
sources travel in the image next to BusyBox's (`BUSYBOX-LICENSE`,
`BUSYBOX-SOURCE`, `UTILITIES-LICENSE`).

Every source file carries an `SPDX-License-Identifier` line. `cargo xtask
ci` checks the licence of every crate and file, that the GPL-2.0-only
programs (BusyBox) link no bare GPL-3.0 code, and that relibc and everything it links are under licences
GPL-2.0-only takes. Other third-party dependencies keep their own licences
([docs/licenses](docs/licenses)).
