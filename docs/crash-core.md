# Core files of crashed programs

A POSIX program that a signal ends can leave an ELF core file, which lldb or gdb on the host opens with a backtrace of every thread. It is off by default.

## Turning it on

`RLIMIT_CORE` is 0 in both limits for every process. The superuser raises it, and `fork`, `posix_spawn` and `exec` hand it on:

```
ulimit -c unlimited      # or setrlimit(RLIMIT_CORE, ...)
```

A core holds the memory of its process, with the keys and passwords in it. The file is new (`O_EXCL`), of mode 0600, owned by the effective user of the process. A set-ID program leaves none. Nothing sends a core anywhere.

## Where it goes

The signals whose default action takes a core are SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGSEGV, SIGSYS, SIGXCPU and SIGXFSZ. A program that handles or ignores such a signal gets its handler as always; a fault that cannot be delivered to a handler (the signal is blocked) takes a core.

| `STAFETO_CORE` | the core goes to |
|---|---|
| unset | `/data/core.<pid>`, or `core.<pid>` in the current directory where `/data` takes none |
| a directory | `core.<pid>` in it |
| `console` | lines of base64 on descriptor 2 |

The serial console is the choice for a system with no writable disk. The image of the VPN sets no limit, so it writes no core.

The size is at most `RLIMIT_CORE` and `RLIMIT_FSIZE` (8 MiB unless raised). The headers and registers come first and the stacks next, so a core cut at the limit keeps its backtraces.

## Opening it

```
cargo xtask core FILE [--exe ELF] [--pid N] [--batch]
```

`FILE` is a core file, or a log of the console that holds the lines of a dump. The command finds the program under `target/aarch64-unknown-none` by the entry point in the core (`--exe` names one built elsewhere) and starts lldb, or gdb where there is no lldb, with every thread's backtrace shown. A core taken from a log is written to `target/core/`, readable by its owner.

## What is in it

The registers, vector registers and thread pointer of every thread; the signal and the address of a fault; the memory of the process that is readable and its own: the writable segments of the program, the heap, the stacks, anonymous shared memory. Left out: code (the debugger reads it from the program), windows of devices and buffers of DMA, shared mappings of files, and pages of lazy objects with no frame. A run of zero pages takes a program header and no bytes.

## How it is taken

The kernel reads neither the registers nor the memory of a process that ended, so the dying process writes its core itself (`lib/posix-abi/src/coredump.rs`, the format in `lib/elfcore`). The thread the signal ends asks every other thread for its entry; each publishes the context the entry saved and sleeps for good, one inside a critical section of the layer as it leaves it. The dumper waits one second for them.

The dump runs on a stack of its own of 128 KiB, mapped with the rest of its room as it starts. It runs at the level of the thread that crashed and raises none, its copies run in user code, and each write of the file is one request for 4 KiB, so threads above that level run as before. The delay of services during a dump is not measured.

## Limits

- Native services (programs without the POSIX layer) leave no core: they have no file to write to and no switch to turn it on.
- A stack that overflows leaves none: the frame of the signal entry has no room.
- A crash inside a critical section of the layer leaves none, and neither does one whose heap lock is held by a thread that does not answer.
- A thread that does not answer within a second has zero registers in the core.
- `WCOREDUMP` is not set in the status `wait` gives.
