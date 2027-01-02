// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

// Children that crash, and what their parents find afterwards: when a core
// is left and when none is, who may read it, where it goes, and the status
// the parent gets. The dumps on the console (STAFETO_CORE=console at the
// start of a program) are those `cargo xtask core-probe` opens in a
// debugger, in the order the cases run.

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NOINLINE __attribute__((noinline))

#define CHECK(c)                                                    \
    do {                                                            \
        if (!(c)) {                                                 \
            printf("core-probe: check failed at line %d, errno %d\n", \
                   __LINE__, errno);                                \
            exit(1);                                                \
        }                                                           \
    } while (0)

#define PAGE 4096
#define OTHER_USER 1000
// MINSIGSTKSZ of the layer (lib/posix-abi/src/altstack.rs).
#define SMALL_STACK 12288

// posix_sync::enter and a loop: a thread that stays in a critical section
// of the layer (src/main.rs).
extern void probe_hold(volatile int *holding);
// Makes kernel timers until the kernel refuses one (src/main.rs).
extern void probe_spend_timers(void);
// The next exec (`release` 0) or the next end of a fork (1) sets `go` and
// holds until another thread takes a core (src/main.rs).
extern void probe_crash_beside(volatile int *go, int release);
// The next `probe_crash_beside` calls `poke` and waits until two threads are
// parked for the stop.
extern void probe_want_parked(void (*poke)(void));
// Waits for a stop of another thread and parks for it (src/main.rs).
extern void probe_park_third(void);

static sem_t ready, never;
static volatile unsigned long spins;
// What the debugger reads back from the core.
volatile unsigned long probe_magic = 0x5171f0e70c0de;
static volatile int *volatile nowhere;

NOINLINE static void *probe_waiter(void *arg) {
    sem_post(&ready);
    while (sem_wait(&never) != 0) {
    }
    return arg;
}

NOINLINE static void *probe_spinner(void *arg) {
    sem_post(&ready);
    for (;;) {
        spins++;
    }
    return arg;
}

NOINLINE static void probe_crash(volatile unsigned long *seen) {
    *seen = probe_magic;
    *nowhere = 1;
}

NOINLINE static void probe_outer(void) {
    volatile unsigned long seen = 0;
    probe_crash(&seen);
    spins += seen;
}

NOINLINE static void probe_abort(void) {
    abort();
}

static void pause_ms(long ms) {
    struct timespec pause = {0, ms * 1000 * 1000};
    nanosleep(&pause, NULL);
}

static void threads(void) {
    pthread_t a, b;
    CHECK(pthread_create(&a, NULL, probe_waiter, NULL) == 0);
    CHECK(pthread_create(&b, NULL, probe_spinner, NULL) == 0);
    CHECK(sem_wait(&ready) == 0);
    CHECK(sem_wait(&ready) == 0);
    // Both are where they stay: the spinner runs, the waiter waits.
    pause_ms(20);
}

static long long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

static void limit_core(rlim_t bytes) {
    struct rlimit limit = {bytes, RLIM_INFINITY};
    CHECK(setrlimit(RLIMIT_CORE, &limit) == 0);
}

static void allow(void) {
    limit_core(RLIM_INFINITY);
}

// ---- what the children run

// A file of the core's name is there before the crash, readable by all.
static void over_a_file(void) {
    char name[64];
    snprintf(name, sizeof name, "core.%d", (int)getpid());
    int fd = open(name, O_WRONLY | O_CREAT | O_EXCL, 0644);
    CHECK(fd >= 0 && write(fd, "old", 3) == 3 && close(fd) == 0);
    allow();
    probe_outer();
}

static void without_limit(void) {
    probe_outer();
}

NOINLINE static void with_threads(void) {
    allow();
    threads();
    probe_outer();
}

NOINLINE static void by_abort(void) {
    allow();
    probe_abort();
}

// STAFETO_CORE set after the start changes nothing.
static void with_late_value(void) {
    CHECK(setenv("STAFETO_CORE", "console", 1) == 0);
    with_threads();
}

// The limit and the room of the dump come from the parent.
static void inherited(void) {
    probe_outer();
}

static void through_exec(void) {
    allow();
    char *argv[] = {"core-child", "inherited", NULL};
    char *envp[] = {NULL};
    execve("/bin/core-child", argv, envp);
    _exit(1);
}

// The quota of the process is spent to its last page and no timer is left
// for the dump to wait with: its room is there already. A second thread runs
// while the core is taken.
static void without_memory(void) {
    allow();
    pthread_t a;
    CHECK(pthread_create(&a, NULL, probe_spinner, NULL) == 0);
    CHECK(sem_wait(&ready) == 0);
    for (size_t pages = 256; pages > 0; pages /= 16) {
        while (mmap(NULL, pages * PAGE, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) != MAP_FAILED) {
        }
    }
    CHECK(errno == ENOMEM);
    probe_spend_timers();
    probe_outer();
}

static void small_limit(void) {
    limit_core(PAGE);
    probe_outer();
}

static void after_setuid(void) {
    allow();
    CHECK(chdir("/tmp") == 0);
    CHECK(setuid(OTHER_USER) == 0);
    probe_outer();
}

static void on_abort(int signal) {
    (void)signal;
    abort();
}

static void on_abort_info(int signal, siginfo_t *info, void *context) {
    (void)signal, (void)info, (void)context;
    abort();
}

// The handler's stack is that small, with a page no access reaches below
// it; the handler is a plain one or takes SA_SIGINFO.
static void on_small_stack(int information) {
    allow();
    char *room = mmap(NULL, PAGE + SMALL_STACK, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(room != MAP_FAILED);
    CHECK(mprotect(room, PAGE, PROT_NONE) == 0);
    stack_t stack = {.ss_sp = room + PAGE, .ss_size = SMALL_STACK};
    CHECK(sigaltstack(&stack, NULL) == 0);
    struct sigaction action = {.sa_handler = on_abort, .sa_flags = SA_ONSTACK};
    if (information) {
        action.sa_sigaction = on_abort_info;
        action.sa_flags |= SA_SIGINFO;
    }
    CHECK(sigaction(SIGSEGV, &action, NULL) == 0);
    probe_outer();
}

// Alternate stacks from 12 KiB to 21 KiB in steps of 512 bytes, with mapped
// and painted memory below each. A delivery that does not fit ends the process
// by SIGSEGV; a handler that runs leaves the memory below untouched, and
// every larger stack runs it too.
#define BELOW 16384
#define SWEEP_LOW (12 * 1024)
#define SWEEP_HIGH (21 * 1024)
#define SWEEP_RAN 77
static unsigned char *sweep_low;

static void sweep_end(void) {
    for (int i = 1; i <= BELOW; i++) {
        if (sweep_low[-i] != 0xA5) {
            _exit(78);
        }
    }
    _exit(SWEEP_RAN);
}
static void sweep_plain(int signal) {
    (void)signal;
    sweep_end();
}
static void sweep_info(int signal, siginfo_t *info, void *context) {
    (void)signal, (void)info, (void)context;
    sweep_end();
}
static void sweep_raise_second(int signal, siginfo_t *info, void *context) {
    (void)signal, (void)info, (void)context;
    raise(SIGUSR2);
}
static void sweep_off_stack(int signal, siginfo_t *info, void *context) {
    (void)signal, (void)info, (void)context;
    volatile char frame[128];
    frame[0] = 1;
    raise(SIGUSR2);
    frame[127] = 1;
}
static void sweep_on_stack(int signal, siginfo_t *info, void *context) {
    (void)signal, (void)info, (void)context;
    volatile char frame[256];
    frame[0] = 1;
    raise(SIGALRM);
    frame[255] = 1;
}

static void take(int signal, void (*handler)(int, siginfo_t *, void *),
                 int flags) {
    struct sigaction action = {.sa_sigaction = handler,
                               .sa_flags = SA_SIGINFO | flags};
    CHECK(sigaction(signal, &action, NULL) == 0);
}

// Two handlers off the stack (`off`): the second is delivered at the top of
// what the first delivery leaves. Else a handler off the stack, one on it and
// a plain one off it inside.
static void sweep_child(size_t size, int off) {
    unsigned char *area =
        mmap(NULL, BELOW + SWEEP_HIGH, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(area != MAP_FAILED);
    memset(area, 0xA5, BELOW);
    sweep_low = area + BELOW;
    stack_t stack = {.ss_sp = sweep_low, .ss_size = size};
    CHECK(sigaltstack(&stack, NULL) == 0);
    if (off) {
        take(SIGUSR1, sweep_raise_second, 0);
        take(SIGUSR2, sweep_info, 0);
    } else {
        take(SIGUSR1, sweep_off_stack, 0);
        take(SIGUSR2, sweep_on_stack, SA_ONSTACK);
        struct sigaction action = {.sa_handler = sweep_plain};
        CHECK(sigaction(SIGALRM, &action, NULL) == 0);
    }
    raise(SIGUSR1);
    _exit(1);
}

static void sweep(int off) {
    size_t fits = 0;
    for (size_t size = SWEEP_LOW; size <= SWEEP_HIGH; size += 512) {
        fflush(stdout);
        pid_t child = fork();
        CHECK(child >= 0);
        if (child == 0) {
            sweep_child(size, off);
        }
        int status;
        CHECK(waitpid(child, &status, 0) == child);
        int ran = WIFEXITED(status) && WEXITSTATUS(status) == SWEEP_RAN;
        if (ran && fits == 0) {
            fits = size;
        }
        if (!ran && !(fits == 0 && WIFSIGNALED(status) &&
                      WTERMSIG(status) == SIGSEGV)) {
            printf("core-probe: chain %d on %zu bytes: status %d, fits from %zu\n",
                   off, size, status, fits);
            CHECK(0);
        }
    }
    printf("core-probe: chain %d fits from %zu bytes\n", off, fits);
}

static void restore_default(int signal) {
    struct sigaction action = {.sa_handler = SIG_DFL};
    sigaction(signal, &action, NULL);
}

NOINLINE static unsigned long probe_overflow(unsigned long depth) {
    volatile char frame[1024];
    frame[0] = (char)depth;
    if (depth == 0) {
        return 0;
    }
    return probe_overflow(depth + 1) + (unsigned long)frame[0];
}

// The common way to report a stack overflow: the handler on its own stack
// puts the default action back and returns into the fault.
static void overflow(void) {
    static char alternate[64 * 1024];
    limit_core(64 * 1024);
    stack_t stack = {.ss_sp = alternate, .ss_size = sizeof alternate};
    CHECK(sigaltstack(&stack, NULL) == 0);
    struct sigaction action = {.sa_handler = restore_default,
                               .sa_flags = SA_ONSTACK};
    CHECK(sigaction(SIGSEGV, &action, NULL) == 0);
    spins += probe_overflow(1);
}

static volatile int holding;

static void *holder(void *arg) {
    probe_hold(&holding);
    return arg;
}

static void while_held(void) {
    allow();
    pthread_t a;
    CHECK(pthread_create(&a, NULL, holder, NULL) == 0);
    while (!holding) {
        pause_ms(1);
    }
    probe_outer();
}

static pthread_barrier_t together;

static void *at_once(void *arg) {
    pthread_barrier_wait(&together);
    *nowhere = 1;
    return arg;
}

static void twice(void) {
    allow();
    CHECK(pthread_barrier_init(&together, NULL, 2) == 0);
    pthread_t a;
    CHECK(pthread_create(&a, NULL, at_once, NULL) == 0);
    at_once(NULL);
}

static volatile int crash_now;

static void *crasher(void *arg) {
    sem_post(&ready);
    // Sleeping leaves the CPU to a stopper that waits at a low level.
    while (!crash_now) {
        nanosleep(&(struct timespec){.tv_nsec = 1000000}, NULL);
    }
    probe_outer();
    return arg;
}

static void start_crasher(void) {
    allow();
    pthread_t a;
    CHECK(pthread_create(&a, NULL, crasher, NULL) == 0);
    CHECK(sem_wait(&ready) == 0);
}

// Another thread crashes while this one stops the process for an exec: the
// exec must not go on.
static void beside_exec(void) {
    start_crasher();
    probe_crash_beside(&crash_now, 0);
    char *argv[] = {"core-child", "exit", NULL};
    char *envp[] = {NULL};
    execve("/bin/core-child", argv, envp);
    _exit(1);
}

static void *parker(void *arg) {
    sem_post(&ready);
    probe_park_third();
    for (;;) {
        pause();
    }
    return arg;
}

static pthread_t interrupted;

static void poke(void) {
    pthread_kill(interrupted, SIGUSR1);
}

static void ignore(int signal) {
    (void)signal;
}

// The same with two more threads that the exec has parked, one with no entry
// and one from the entry of a signal: neither takes an entry for the core,
// which holds their registers all the same.
static void beside_exec_parked(void) {
    start_crasher();
    struct sigaction action = {.sa_handler = ignore};
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    pthread_t a;
    CHECK(pthread_create(&a, NULL, parker, NULL) == 0);
    CHECK(sem_wait(&ready) == 0);
    CHECK(pthread_create(&interrupted, NULL, probe_waiter, NULL) == 0);
    CHECK(sem_wait(&ready) == 0);
    probe_want_parked(poke);
    probe_crash_beside(&crash_now, 0);
    char *argv[] = {"core-child", "exit", NULL};
    char *envp[] = {NULL};
    execve("/bin/core-child", argv, envp);
    _exit(1);
}

// A thread that a fork had parked crashes before the fork gives the stop of
// the process back.
static void beside_fork(void) {
    start_crasher();
    probe_crash_beside(&crash_now, 1);
    if (fork() == 0) {
        _exit(0);
    }
    for (;;) {
        pause();
    }
}

// ---- how the parents start them and what they find

struct end {
    pid_t child;
    int status;
    // si_code of waitid.
    int code;
    long long took;
};

static struct end wait_for(pid_t child, long long start) {
    struct end end = {.child = child};
    siginfo_t info;
    memset(&info, 0, sizeof info);
    CHECK(waitid(P_PID, (id_t)child, &info, WEXITED | WNOWAIT) == 0);
    end.code = info.si_code;
    CHECK(waitpid(child, &end.status, 0) == child);
    end.took = now_ms() - start;
    return end;
}

static struct end crash(void (*body)(void)) {
    long long start = now_ms();
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        body();
        _exit(0);
    }
    return wait_for(child, start);
}

// Spawns `path` to run `role`; STAFETO_CORE=console in its environment with
// `console`, and descriptor `error` as its standard error unless -1.
static struct end spawn(const char *path, const char *role, int console,
                        int error) {
    char *argv[] = {"core-child", (char *)role, NULL};
    char *envp[] = {console ? "STAFETO_CORE=console" : NULL, NULL};
    posix_spawn_file_actions_t actions;
    CHECK(posix_spawn_file_actions_init(&actions) == 0);
    if (error >= 0) {
        CHECK(posix_spawn_file_actions_adddup2(&actions, error, 2) == 0);
    }
    long long start = now_ms();
    pid_t child;
    errno = posix_spawn(&child, path, &actions, NULL, argv, envp);
    CHECK(errno == 0);
    posix_spawn_file_actions_destroy(&actions);
    return wait_for(child, start);
}

static const char *core_name(pid_t child) {
    static char name[64];
    snprintf(name, sizeof name, "core.%d", (int)child);
    return name;
}

// The child died of `signal` and tried to write a core (`dumped`) or not.
static void died(struct end end, int signal, int dumped) {
    CHECK(WIFSIGNALED(end.status));
    CHECK(WTERMSIG(end.status) == signal);
    CHECK(!WCOREDUMP(end.status) == !dumped);
    CHECK(end.code == (dumped ? CLD_DUMPED : CLD_KILLED));
}

static void no_file(pid_t child) {
    struct stat st;
    CHECK(stat(core_name(child), &st) != 0 && errno == ENOENT);
}

// The threads of the core file `name` whose registers it holds: the
// NT_PRSTATUS notes with a program counter.
static int threads_held(const char *name) {
    unsigned long long phoff, offset, size;
    unsigned short count;
    int held = 0;
    int fd = open(name, O_RDONLY);
    CHECK(fd >= 0);
    CHECK(pread(fd, &phoff, 8, 32) == 8 && pread(fd, &count, 2, 56) == 2);
    for (int i = 0; i < count; i++) {
        unsigned int type;
        CHECK(pread(fd, &type, 4, phoff + i * 56) == 4);
        if (type != 4) { // PT_NOTE
            continue;
        }
        CHECK(pread(fd, &offset, 8, phoff + i * 56 + 8) == 8);
        CHECK(pread(fd, &size, 8, phoff + i * 56 + 32) == 8);
        unsigned long long end = offset + size;
        while (offset + 12 <= end) {
            unsigned int head[3];
            CHECK(pread(fd, head, 12, offset) == 12);
            offset += 12 + ((head[0] + 3) & ~3u);
            // NT_PRSTATUS of AArch64 (392 bytes): pc lies at 368.
            if (head[2] == 1 && head[1] == 392) {
                unsigned long long pc;
                CHECK(pread(fd, &pc, 8, offset + 368) == 8);
                held += pc != 0;
            }
            offset += (head[1] + 3) & ~3u;
        }
    }
    close(fd);
    return held;
}

// The core of `child` in the current directory: a file of `owner` alone,
// taken away once looked at. Returns its size.
static long long file_of(pid_t child, uid_t owner) {
    const char *name = core_name(child);
    struct stat st;
    CHECK(stat(name, &st) == 0);
    CHECK((st.st_mode & 07777) == 0600 && st.st_uid == owner);
    char magic[4];
    int fd = open(name, O_RDONLY);
    CHECK(fd >= 0 && read(fd, magic, 4) == 4 && memcmp(magic, "\177ELF", 4) == 0);
    close(fd);
    CHECK(unlink(name) == 0);
    return st.st_size;
}

// As a user with no privilege, in /tmp: a program the user may read leaves
// a core, one the user may only run leaves none.
static void as_other_user(void) {
    CHECK(chdir("/tmp") == 0);
    CHECK(setuid(OTHER_USER) == 0);
    struct end end = spawn("/bin/core-child", "crash", 0, -1);
    died(end, SIGSEGV, 1);
    file_of(end.child, OTHER_USER);
    printf("core-probe: core of a user's own program ok\n");
    // Threads of a program whose ceiling is the ordinary level (#1937).
    end = spawn("/bin/core-child", "threads", 0, -1);
    died(end, SIGSEGV, 1);
    file_of(end.child, OTHER_USER);
    printf("core-probe: core of a user's program with threads ok\n");
    end = spawn("/bin/core-hidden", "crash", 0, -1);
    died(end, SIGSEGV, 0);
    no_file(end.child);
    printf("core-probe: no core of a program its caller cannot read ok\n");
}

static void cases(void) {
    struct rlimit limit;
    CHECK(getrlimit(RLIMIT_CORE, &limit) == 0);
    CHECK(limit.rlim_cur == 0);

    struct end end = crash(without_limit);
    died(end, SIGSEGV, 0);
    no_file(end.child);
    printf("core-probe: no core by default ok, %lld ms\n", end.took);

    end = crash(with_late_value);
    died(end, SIGSEGV, 1);
    long long size = file_of(end.child, geteuid());
    printf("core-probe: core file of 3 threads ok, %lld bytes, %lld ms\n", size,
           end.took);

    end = crash(over_a_file);
    died(end, SIGSEGV, 1);
    file_of(end.child, geteuid());
    printf("core-probe: a core replaces a file of its name ok\n");

    end = crash(small_limit);
    died(end, SIGSEGV, 1);
    CHECK(file_of(end.child, geteuid()) == PAGE);
    printf("core-probe: a core within RLIMIT_CORE ok\n");

    end = crash(through_exec);
    died(end, SIGSEGV, 1);
    file_of(end.child, geteuid());
    printf("core-probe: a limit inherited through exec ok\n");

    // The parent's own limit, for fork and posix_spawn.
    allow();
    end = crash(inherited);
    died(end, SIGSEGV, 1);
    file_of(end.child, geteuid());
    end = spawn("/bin/core-child", "inherited", 0, -1);
    died(end, SIGSEGV, 1);
    file_of(end.child, geteuid());
    printf("core-probe: a limit inherited through fork and posix_spawn ok\n");
    limit_core(0);

    end = crash(after_setuid);
    CHECK(chdir("/tmp") == 0);
    died(end, SIGSEGV, 0);
    no_file(end.child);
    CHECK(chdir("/") == 0);
    printf("core-probe: no core after setuid ok\n");

    end = crash(as_other_user);
    CHECK(WIFEXITED(end.status) && WEXITSTATUS(end.status) == 0);

    CHECK(chdir("/tmp") == 0);
    end = spawn("/bin/core-suid", "crash", 0, -1);
    died(end, SIGSEGV, 0);
    no_file(end.child);
    CHECK(chdir("/") == 0);
    printf("core-probe: no core of a set-ID program ok\n");

    static const char *const small[] = {"small-stack", "small-stack-info"};
    for (int i = 0; i < 2; i++) {
        end = spawn("/bin/core-child", small[i], 0, -1);
        if (!WIFSIGNALED(end.status) || WTERMSIG(end.status) != SIGABRT) {
            printf("core-probe: abort on the least stack: status %d\n",
                   end.status);
        }
        died(end, SIGABRT, 1);
        size = file_of(end.child, geteuid());
        CHECK(size > 4 * PAGE);
        printf("core-probe: core from a handler on the least stack ok, %lld bytes\n",
               size);
    }

    sweep(0);
    sweep(1);
    printf("core-probe: alternate stacks from 12 to 21 KiB ok\n");

    int ends[2];
    CHECK(pipe(ends) == 0);
    end = spawn("/bin/core-child", "abort", 1, ends[1]);
    died(end, SIGABRT, 1);
    CHECK(end.took < 5000);
    CHECK(close(ends[1]) == 0);
    char byte;
    CHECK(read(ends[0], &byte, 1) == 0);
    close(ends[0]);
    printf("core-probe: no core into a pipe ok, %lld ms\n", end.took);

    end = spawn("/bin/core-child", "twice", 0, -1);
    died(end, SIGSEGV, 1);
    CHECK(end.took < 5000);
    file_of(end.child, geteuid());
    printf("core-probe: two crashes at once ok, %lld ms\n", end.took);

    end = spawn("/bin/core-child", "threads", 1, -1);
    died(end, SIGSEGV, 1);
    printf("core-probe: core on the console ok, %lld ms\n", end.took);
    end = spawn("/bin/core-child", "abort", 1, -1);
    died(end, SIGABRT, 1);
    printf("core-probe: core of abort ok, %lld ms\n", end.took);
    end = spawn("/bin/core-child", "overflow", 1, -1);
    died(end, SIGSEGV, 1);
    printf("core-probe: core of a stack overflow ok, %lld ms\n", end.took);
    end = spawn("/bin/core-child", "held", 1, -1);
    died(end, SIGSEGV, 1);
    CHECK(end.took >= 1000);
    printf("core-probe: core past a held critical section ok, %lld ms\n",
           end.took);
    // One program on libc.so stays, so that the next one finds the library
    // and has the quota for the room of its dump.
    char *stay[] = {"core-so", "stay", NULL};
    char *none[] = {NULL};
    pid_t holder_of_library;
    CHECK(posix_spawn(&holder_of_library, "/bin/core-so", NULL, NULL, stay,
                      none) == 0);
    end = spawn("/bin/core-so", "abort", 1, -1);
    died(end, SIGABRT, 1);
    CHECK(kill(holder_of_library, SIGKILL) == 0);
    CHECK(waitpid(holder_of_library, &end.status, 0) == holder_of_library);
    printf("core-probe: core of a program with libc.so ok, %lld ms\n", end.took);

    end = crash(beside_exec);
    if (!WIFSIGNALED(end.status) || !WCOREDUMP(end.status)) {
        printf("core-probe: an exec went past a crash beside it\n");
    }
    died(end, SIGSEGV, 1);
    CHECK(threads_held(core_name(end.child)) == 2);
    file_of(end.child, geteuid());
    printf("core-probe: core of a crash beside an exec ok\n");
    end = crash(beside_exec_parked);
    died(end, SIGSEGV, 1);
    int registers = threads_held(core_name(end.child));
    if (registers != 4) {
        printf("core-probe: %d threads with registers beside a parked one\n",
               registers);
    }
    CHECK(registers == 4);
    file_of(end.child, geteuid());
    printf("core-probe: registers of a parked thread ok\n");
    end = crash(beside_fork);
    died(end, SIGSEGV, 1);
    int parked = threads_held(core_name(end.child));
    printf("core-probe: %d threads in the core beside a fork, %lld ms\n", parked,
           end.took);
    CHECK(parked == 2);
    file_of(end.child, geteuid());
    printf("core-probe: core of a crash beside the end of a fork ok\n");

    // Last: its check of the other thread stands alone.
    end = crash(without_memory);
    died(end, SIGSEGV, 1);
    int held = threads_held(core_name(end.child));
    printf("core-probe: %d threads in the core with no memory left\n", held);
    CHECK(held == 2);
    file_of(end.child, geteuid());
    printf("core-probe: core of a process with no memory left ok\n");
    printf("core-probe: ok\n");
}

// A core goes under /data where there is one.
static void under_data(void) {
    struct end end = crash(by_abort);
    died(end, SIGABRT, 1);
    no_file(end.child);
    CHECK(chdir("/data") == 0);
    file_of(end.child, geteuid());
    printf("core-probe: core under /data ok\n");
}

// The program init starts has no segments in the layer's map and cannot
// fork: it spawns a copy of itself from the root, which runs the cases.
static int first(void) {
    struct stat st;
    const char *role = stat("/bin/core-suid", &st) == 0 ? "cases" : "data";
    struct end end = spawn("/bin/core-child", role, 0, -1);
    return WIFEXITED(end.status) ? WEXITSTATUS(end.status) : 1;
}

int main(int argc, char **argv) {
    const char *role = argc < 2 ? "" : argv[1];
    CHECK(sem_init(&ready, 0, 0) == 0);
    CHECK(sem_init(&never, 0, 0) == 0);
    if (strcmp(role, "cases") == 0) {
        cases();
    } else if (strcmp(role, "data") == 0) {
        under_data();
    } else if (strcmp(role, "crash") == 0) {
        allow();
        probe_outer();
    } else if (strcmp(role, "inherited") == 0) {
        inherited();
    } else if (strcmp(role, "threads") == 0) {
        with_threads();
    } else if (strcmp(role, "abort") == 0) {
        by_abort();
    } else if (strcmp(role, "exit") == 0) {
        return 0;
    } else if (strcmp(role, "small-stack") == 0) {
        on_small_stack(0);
    } else if (strcmp(role, "small-stack-info") == 0) {
        on_small_stack(1);
    } else if (strcmp(role, "overflow") == 0) {
        overflow();
    } else if (strcmp(role, "held") == 0) {
        while_held();
    } else if (strcmp(role, "twice") == 0) {
        twice();
    } else {
        return first();
    }
    return 0;
}
