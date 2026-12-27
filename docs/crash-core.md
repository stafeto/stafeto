# Core files of crashed programs

A POSIX program that a signal ends can leave an ELF core file, which lldb or gdb on the host opens with a backtrace of every thread. It is off by default.

## Turning it on

`RLIMIT_CORE` is 0 in both limits for every process. The superuser raises it, and `fork`, `posix_spawn` and `exec` hand it on:

```
ulimit -c unlimited      # or setrlimit(RLIMIT_CORE, ...)
```

In a shell of an account that is not the superuser this answers `Operation not permitted`. On the debug image start a root shell with `doas sh`, give the command there and start the program from that shell. Its core belongs to the superuser; `ssh stafeto doas cat /tmp/core.PID > core.PID` copies one out of `/tmp`. The debug image has no `/data`, so the core lands in the current directory: `cd /tmp` first.

A core holds the memory of its process, with the keys and passwords in it. The file is new (`O_EXCL`), of mode 0600, owned by the effective user of the process. Nothing sends a core anywhere.

A core of the same name is replaced, so a process whose number comes again after a boot replaces the older core: move a core you want to keep. This also bounds the room the cores take on `/data`.

A process leaves no core when:

- it is set-ID (its real and effective users or groups differ);
- it has changed a user or group identifier since its program started (`setuid`, `setgid`, `setgroups` and the others that succeed); `fork` hands this on and `exec` ends it;
- its caller may not read the file of its program (the mode bits; supplementary groups do not count).

## Where it goes

The signals whose default action takes a core are SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGSEGV, SIGSYS, SIGXCPU and SIGXFSZ. A program that handles or ignores such a signal gets its handler as always; a fault that cannot be delivered to a handler (the signal is blocked) takes a core.

| `STAFETO_CORE` | the core goes to |
|---|---|
| unset | `/data/core.<pid>`, or `core.<pid>` in the current directory where `/data` takes none (a static program reaches `/data` only when built with the features `data` and `layer` of posix-crt) |
| a directory | `core.<pid>` in it |
| `console` | lines of base64 on descriptor 2, which must be a terminal |

A changed form of the lines of a `console` core takes a new first word, so that a reader of logs never takes one form for another.

The value is the one the program started with: `setenv` in a running program changes nothing. A value longer than 128 bytes leaves no core. A core for the console goes to a terminal alone, so that no pipe holds the dump and no socket carries it away.

The serial console is the choice for a system with no writable disk. The image of the VPN sets no limit, so it writes no core.

The size is at most `RLIMIT_CORE` and `RLIMIT_FSIZE`. A process starts with no limit on the size of a file, and an unlimited `RLIMIT_CORE` (`ulimit -c unlimited`) stands for 8 MiB (`CORE_UNLIMITED_BYTES` in `proto/process`); a number in `RLIMIT_CORE` sets another bound. The headers and registers come first and the stacks next, so a core cut at the limit keeps its backtraces.

## Opening it

```
cargo xtask core FILE [--exe ELF] [--pid N] [--batch]
```

`FILE` is a core file, or a log of the console that holds the lines of a dump. The command finds the program under `target` by the entry point in the core and by the identity of its code (the CRC-32 and length of its executable segment, which the core carries): a file of another build is refused, and one named with `--exe` draws a warning. For a program on libc.so it adds `target/libc-so/libc.so`. It starts lldb, or gdb where there is no lldb, with every thread's backtrace shown. A gdb that was built with Linux targets opens a core the same way (17.2 was tried), and both show the vector registers. A gdb built for bare metal, as `aarch64-elf-gdb` of Homebrew, answers `Core file format not supported`: use lldb there. A core taken from a log is written to `target/core/`, readable by its owner.

## What is in it

The registers, vector registers and thread pointer of every thread; the identities of the code of the program and of libc.so (two notes of owner `STAFETO`, types `0x53540001` and `0x53540002`, each the CRC-32 and then the length as two 8-byte words; the types are none that Linux gives a note, since gdb reads a note by its type whoever owns it; the type is the version of a note: the layout of these two types never changes, and a new layout takes a new type); the signal and the address of a fault; the memory of the process that is readable and its own: the writable segments of the program, the heap, the stacks, anonymous shared memory. Left out: code (the debugger reads it from the program), windows of devices and buffers of DMA, shared mappings of files, and pages of lazy objects with no frame. A run of zero pages takes a program header and no bytes.

## How it is taken

The kernel reads neither the registers nor the memory of a process that ended, so the dying process writes its core itself (`lib/posix-abi/src/coredump.rs`, the format in `lib/elfcore`). The thread the signal ends asks every other thread for its entry; each publishes the context the entry saved and sleeps for good, one inside a critical section of the layer as it leaves it. The dumper waits one second for them. A thread that an exec or a fork of another thread had parked takes no entry: in a process with a room, each park publishes the context of the thread and withdraws it as the thread goes on (`core-probe: registers of a parked thread ok`; the break `break-core-park-unpublished`).

The crashed thread may have next to no stack left and the process next to no memory, so the room of the dump is mapped ahead: a page no access reaches, a stack of 128 KiB and what the dump works in, 50 pages in all. A program maps it when its soft `RLIMIT_CORE` becomes more than 0 (`setrlimit`), or as it starts with such a limit, inherited through `posix_spawn` or `exec`; `fork` copies it. A process with dumps off has no room and pays nothing. With no memory for the room the program runs on, says so on the console and leaves no core. The first process with libc.so in a system pays for the library's pages, and a quota set for the program alone may then have no 50 pages left: who wants the core of that program raises its quota by 50 pages. A crash asks for no memory. `cargo xtask start-stack` holds the chain of the dump within its stack.

Once the other threads stand, a dumper above the usual level lowers itself to it. Its copies run in user code and each write of the file is one request for 4 KiB. The delay of services during a dump is not measured. The whole dump has 30 seconds: past them the core is cut.

`wait` reports `WCOREDUMP`, and `waitid` and `SIGCHLD` report `CLD_DUMPED`, when a core was tried, whether or not all of it was written.

## Limits

- Native services (programs without the POSIX layer) leave no core: they have no file to write to and no switch to turn it on.
- A stack that overflows leaves a core only when the program handles the signal on a stack of its own (`sigaltstack`) and returns into the fault with the default action back: without one the frame of the signal entry has no room.
- A crash inside a critical section of the layer leaves none, and neither does one whose heap lock is held by a thread that does not answer.
- A thread that does not answer within a second has zero registers in the core.
