# Real-time programs brought from Linux

On Linux every SCHED_FIFO and SCHED_RR priority stands above SCHED_OTHER. The same holds here, from the series 0.12 on: an ordinary program runs below every real-time thread.

A statically linked program built for the series 0.11 and copied by hand carries the old order and has to be built again.

## The levels

An ordinary program has the top level 30. A greater level runs first; threads of one level share the CPU, 4 ms at a time. The slice runs on while a thread waits for the answer of a service on its CPU, and the thread goes on with what is left of it. So a program of many short calls keeps its whole slice, and a thread of the same level that a signal, a timer or a notification wakes gets the CPU after the slices of the threads before it, up to 4 ms and one call each.

| Policy and priority | Kernel level |
|---|---|
| SCHED_OTHER | 2 |
| SCHED_FIFO or SCHED_RR 1 | 3 |
| SCHED_FIFO or SCHED_RR 2 | 4 |
| SCHED_FIFO or SCHED_RR 10 | 11 |
| SCHED_FIFO or SCHED_RR 31 | 29 |
| SCHED_FIFO or SCHED_RR 32 | 30 |

POSIX asks for at least 32 distinct priorities for SCHED_FIFO and SCHED_RR. An ordinary program has 28 levels for them, and the priorities of four pairs share one: 4 and 5, 12 and 13, 20 and 21, 28 and 29. This is a known departure from the standard.

## What a program written for Linux meets

- A fixed priority such as 80 or 90 gives EINVAL: `sched_get_priority_min` is 1 and `sched_get_priority_max` is 32.
- Without root, a change to SCHED_FIFO or SCHED_RR gives EPERM, and a `PTHREAD_PRIO_PROTECT` mutex leaves a SCHED_OTHER thread at its level.
- A user other than root has no real-time levels, and the kernel holds that: a process whose real, effective and saved user IDs are all other than 0 has the ceiling of the ordinary programs. There is no way yet for the administrator to allow a user real-time levels ([levels.md](levels.md), "The ceiling of a user's processes").
- The kernel's rule does not hold after `setuid` without `exec`: such a process keeps its ceiling, so the calls of the kernel still give it its levels until its next `exec`.
- `exec` after giving up root turns SCHED_FIFO and SCHED_RR into SCHED_OTHER. Linux keeps the policy.
- Root that runs a set-user-ID file of another user keeps the real user ID 0, so the ceiling of 31 lasts past the next `exec`.
- A busy real-time thread stops the ordinary programs of its CPU, SSH among them. There is no share held back for them. A library that works through ordinary helper threads stops with them: name resolution in libcurl is one, so a new connection waits until the CPU is free.
- A real-time loop above the level of a client of the data service can be late by one step or job of that service every 5 s: with a job waiting and no progress for that long the service raises its worker to 33 until its next unit of work is made. A request of the layer service's own work (the end of a copy, the removal of a file) raises it once as well.
- A stream of wakes, starts and ends of ordinary threads that programs on another CPU cause on the loop's CPU delays a loop below level 32 with no bound ([smp.md](smp.md)).
- Of two SCHED_FIFO threads of one priority one runs until it blocks. A thread that waits for a timer or a signal waits for the other work of the program at its priority, so give it a priority above that work. In `cargo xtask timer-storm` a thread that took a timer at SCHED_FIFO 31 was up to 1,390 us late while a thread of the same priority mapped a file in a loop, and at most 818 us with that thread at 30 (one CPU under `-icount`; no bound is claimed).
- `mlockall(MCL_CURRENT | MCL_FUTURE)` succeeds; call it before the loop begins.
- A program cannot put its threads under a budget: SCHED_SPORADIC gives EINVAL.

## Signals

A signal of the process (`kill`, `sigqueue`, a timer with SIGEV_SIGNAL, `setitimer`, SIGCHLD) goes to the waiter in `sigwait` with the highest priority, and with no waiter to the thread with the highest priority whose mask lets it through. A thread of the library does this in every process that has a SCHED_FIFO or SCHED_RR thread and at least one more thread. It runs one level above the top of the program where the process's `free` level leaves room, blocks every signal and runs no code of the program, so a busy thread below the receiver delays nothing. `pthread_kill` goes straight to its thread and does not pass through it.

- A real-time thread whose mask is open gets SIGINT, SIGTERM and SIGCHLD before the main thread does. Block in the real-time threads the signals they are not to take.
- A signal whose default action ends or stops the process (SIGTERM, SIGTSTP) is carried out by the library's thread itself, as long as one thread of the program lets it through.
- The library's thread stays on the CPU of the first real-time thread it saw. A busy thread of another program at a level above yours on that CPU delays every signal of the program, those for threads on other CPUs too. This matters for a program started at a lowered priority, whose top level is that priority.
- The kernel holds every thread without a budget at the `free` level of its process (32 for a program that the process service starts), the library's thread too. In a program whose top level is 32 or more, its highest threads and the library's thread all work at 32, and a SCHED_FIFO thread of that level on the library thread's CPU, of this program or of another, delays the program's signals, those for threads on other CPUs too.
- Which priorities leave the library's thread above yours: an ordinary program (top 30, ceiling 31) has that room at every POSIX priority, 1 to 32. A program whose top is 33 has it at priorities 1 to 30 (levels up to 31); 31 and 32 work at level 32, with the library's thread.
- It takes one of the 64 thread places of the process, so a real-time program can make 62 threads beside its main thread.
- Each signal of the process that it routes interrupts its CPU for about 0.17 ms, signals for threads of a low priority too.
- A core file written for a signal of the process with a default action (SIGQUIT) names the library's thread as the one that took the signal.

## What else runs at the loop's level or above it

The services of the system stand at level 32 and above, so they run before the loop. Some of the system's work is done at the level of the program that asks for it, up to 30 ([levels.md](levels.md)). A loop can be late by that work: see the figures below.

## A control loop beside ordinary work

Run the program as root and make the control thread SCHED_FIFO. The other threads stay ordinary and run below it.

```c
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <sys/mman.h>
#include <time.h>

/* The control loop: one step each millisecond. */
static void *control(void *arg) {
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    for (int step = 0; step < 1000; step++) {
        next.tv_nsec += 1000000;
        if (next.tv_nsec >= 1000000000) {
            next.tv_nsec -= 1000000000;
            next.tv_sec++;
        }
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL);
        /* Read the sensors and set the outputs here. */
    }
    return arg;
}

/* Work that may wait: an ordinary thread. */
static void *logger(void *arg) {
    puts("logging");
    return arg;
}

int main(void) {
    struct sched_param high = {.sched_priority = 32};
    pthread_attr_t attr;
    pthread_t loop, log;

    if (mlockall(MCL_CURRENT | MCL_FUTURE) != 0) return 1;
    if (pthread_create(&log, NULL, logger, NULL) != 0) return 2;

    pthread_attr_init(&attr);
    /* A real-time policy needs root. */
    pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&attr, SCHED_FIFO);
    pthread_attr_setschedparam(&attr, &high);
    if (pthread_create(&loop, &attr, control, NULL) != 0) return 3;
    pthread_attr_destroy(&attr);

    pthread_join(loop, NULL);
    pthread_join(log, NULL);
    return 0;
}
```

`sched_setaffinity` sets the mask of the process: it places the threads made after the call and the programs spawned after it, and a thread that runs stays on its CPU. So set the mask to the loop's CPU just before making the control thread, and set it back afterwards; spawn the other programs while the mask leaves that CPU out. Without a mask the system places the threads of a program on the CPUs by turns, so on a machine with several CPUs a busy thread often has another CPU than the loop. Nothing promises that, and the services of the system and other programs use every CPU too.

### Locks and streams

The logger is an ordinary thread. A mutex it shares with the loop can hold the loop back for as long as other threads above level 2 are busy: the logger holds the lock and gets no CPU to release it. Make such a mutex with `PTHREAD_PRIO_INHERIT` (`pthread_mutexattr_setprotocol`), so that its holder runs at the level of the loop while the loop waits. Use no stdio in the loop: `puts` in the logger holds the lock of the stream. Neither was run for this page.

## What was run

These figures come from an emulator with a virtual clock. They show the order in which threads run and are not latencies of any machine.

`cargo xtask sched-recipe`, on QEMU 11.1.2 (`virt`, TCG) on a Mac with an Apple M4 Pro: a loop with a period of 1 ms for 300 periods beside work that is busy for 400 ms. A period is late when the loop wakes 1 ms or more after its deadline. On one CPU under virtual time (`-icount`):

| Row | Late periods | Longest lateness |
|---|---|---|
| Loop at SCHED_FIFO 10 beside a busy SCHED_RR 32 logger of the same program | 300 | 399 ms |
| The recipe beside its own busy logger | 0 | 0.15 ms |
| The recipe beside a busy ordinary program | 0 | 0.04 ms |
| Loop at SCHED_FIFO 10 beside a busy ordinary program | 0 | 0.06 ms |
| Loop at SCHED_FIFO 10 while the program starts short programs (600 periods) | 31 | 2.8 ms |

The last row is the work of the services above level 30 for the starts, the same for a loop at SCHED_FIFO 32.

The run on two CPUs follows the host's time, where periods of an idle system are late too, so it gives no figures here; it checks that the loop of the recipe is never held for 100 ms. Nothing was run on a board.
