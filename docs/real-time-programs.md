# Real-time programs brought from Linux

On Linux every SCHED_FIFO and SCHED_RR priority stands above SCHED_OTHER. Here, in an ordinary program, only priority 32 reaches the level of the ordinary threads, and priorities 1 to 31 stand below them. POSIX leaves this relation to the implementation. The order is planned to change with the series 0.12 (#1569).

**Today a real-time thread cannot be put above the other ordinary programs.** The highest priority, 32, gives level 30, which every ordinary program has too, so a control loop waits for their turns: in the run below, a loop at SCHED_FIFO 32 beside one busy ordinary program woke late in 225 of 300 periods of 1 ms, by up to 4.1 ms. Through the POSIX calls, no program started from the shell or from a package can do better on the same CPU, whatever user runs it, root included: a process gets its levels from the one that starts it, and a spawn can only lower them. A higher top level comes only from a service record of init, which is part of the image, so it takes an image built from source; such a record was not run for this page.

What helps is control over the other programs: start them lower, or keep them off the loop's CPU (below).

## The levels

An ordinary program has the top level 30. A greater level runs first; threads of one level share the CPU, 4 ms at a time.

| Policy and priority | Kernel level |
|---|---|
| SCHED_FIFO or SCHED_RR 1, 2, 3 | 1 |
| SCHED_FIFO or SCHED_RR 10 | 8 |
| SCHED_FIFO or SCHED_RR 31 | 29 |
| SCHED_FIFO or SCHED_RR 32 | 30 |
| SCHED_OTHER | 30 |

## What a program written for Linux meets

- A fixed priority such as 80 or 90 gives EINVAL: `sched_get_priority_min` is 1 and `sched_get_priority_max` is 32.
- `sched_get_priority_max(SCHED_FIFO) - 1` succeeds and gives level 29. The thread runs **below** every ordinary thread of its CPU, and every call reports success. A loop at SCHED_FIFO 10 beside one busy ordinary thread waits for as long as that thread is busy.
- Without root, a change to SCHED_FIFO or SCHED_RR gives EPERM.
- Priorities 1, 2 and 3 share level 1.
- `mlockall(MCL_CURRENT | MCL_FUTURE)` succeeds; call it before the loop begins.
- A program cannot put its threads under a budget: SCHED_SPORADIC gives EINVAL.

## What else runs at the loop's level or above it

The services of the system stand at level 32 and above, so they run before the loop. Some of the system's own work can run at level 30 too: the installation of a package, the start of a new program, the layer service once its budget is spent ([levels.md](levels.md)). The loop then waits its turn, as beside a busy program. So on one CPU the recipe gives no bound against the work of the system. This follows from the table of levels and was not run.

## A control loop beside ordinary work

Run the program as root. Set the main thread to SCHED_RR 1 before it makes any thread, so that the other threads inherit that, and make the control thread SCHED_FIFO 32.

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

/* Work that may wait. It inherits SCHED_RR 1 from main. */
static void *logger(void *arg) {
    puts("logging");
    return arg;
}

int main(void) {
    struct sched_param low = {.sched_priority = 1};
    struct sched_param high = {.sched_priority = 32};
    pthread_attr_t attr;
    pthread_t loop, log;

    if (mlockall(MCL_CURRENT | MCL_FUTURE) != 0) return 1;
    /* Before the first thread; needs root. */
    if (sched_setscheduler(0, SCHED_RR, &low) != 0) return 2;
    if (pthread_create(&log, NULL, logger, NULL) != 0) return 3;

    pthread_attr_init(&attr);
    pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&attr, SCHED_FIFO);
    pthread_attr_setschedparam(&attr, &high);
    if (pthread_create(&loop, &attr, control, NULL) != 0) return 4;
    pthread_attr_destroy(&attr);

    pthread_join(loop, NULL);
    pthread_join(log, NULL);
    return 0;
}
```

### Locks and streams

The recipe puts the logger at level 1. A mutex the logger shares with the loop can then hold the loop back for as long as any ordinary program is busy: the logger holds the lock and gets no CPU to release it. Make such a mutex with `PTHREAD_PRIO_INHERIT` (`pthread_mutexattr_setprotocol`), so that its holder runs at the level of the loop while the loop waits. Use no stdio in the loop: `puts` in the logger holds the lock of the stream. Neither was run for this page.

The price: the main thread and every thread that inherited SCHED_RR 1 give way to every other ordinary program, and get no CPU while such a program is busy on theirs.

Beside a busy ordinary program on the same CPU the loop waits for that program's turn, up to 4 ms for each ready thread. Where you start that program yourself, start it with SCHED_RR and a low priority (`posix_spawnattr_setschedpolicy` with `POSIX_SPAWN_SETSCHEDULER`), or give the loop a CPU of its own.

`sched_setaffinity` sets the mask of the process: it places the threads made after the call and the programs spawned after it, and a thread that runs stays on its CPU. So set the mask to the loop's CPU just before making the control thread, and set it back afterwards; spawn the other programs while the mask leaves that CPU out. Without a mask the system places the threads of a program on the CPUs by turns, so on a machine with several CPUs a busy thread often has another CPU than the loop. Nothing promises that, and the services of the system and other programs use every CPU too.

## What was run

These figures come from an emulator with a virtual clock. They show the order in which threads run and are not latencies of any machine.

`cargo xtask sched-recipe`, on QEMU 11.1.2 (`virt`, TCG) on a Mac with an Apple M4 Pro: a loop with a period of 1 ms for 300 periods beside work that is busy for 400 ms. A period is late when the loop wakes 1 ms or more after its deadline. On one CPU under virtual time (`-icount`):

| Row | Late periods | Longest lateness |
|---|---|---|
| Loop at SCHED_FIFO 10 beside a busy SCHED_OTHER thread | 300 | 400 ms |
| The recipe beside its own busy logger | 0 | 0.04 ms |
| The recipe beside a busy ordinary program | 225 | 4.1 ms |
| The same, that program started at SCHED_RR 1 | 0 | 0.04 ms |

The run on two CPUs keeps the threads of each row on one of them, except in the row where the loop has a CPU of its own. It follows the host's time, where periods of an idle system are late too, so it gives no figures here; it checks that the loop of the recipe is never held for 100 ms. Nothing was run on a board.
