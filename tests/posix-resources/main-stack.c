/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The main stack of a program started from its file (stafeto#1204): 1 MiB, the top 64 KiB with
 * frames at the start and the pages below with frames at the first touch. The rows run as
 * children of /bin/procs-child, which the loader starts, each in a role of its own. Included by
 * resources.c. */

/* From the program's Rust side (src/main.rs): the pages of the main stack, those with frames, the
 * touches of its pages that entered the kernel and the address of its lowest page. */
int stafeto_probe_main_stack(unsigned long long *out);
int stafeto_probe_lazy_at(unsigned long address, unsigned long long *out);
unsigned long long stafeto_probe_memory_used(void);
unsigned long long stafeto_probe_memory_quota(void);

#define STACK_PAGE 4096
#define STACK_LEVEL 4096

static volatile int stack_ticks;
static int (*stack_leaf)(void);

/* One level of a recursion that keeps a frame of about 4 KiB live: a mark in every page of it,
 * checked again when the levels below have returned, so that a page that lost its bytes (a copy
 * of a fork, a frame taken twice) fails the row. */
__attribute__((noinline)) static int stack_down(int levels, int mark) {
    unsigned char frame[STACK_LEVEL - 160];
    unsigned char *volatile held = frame;
    volatile unsigned char *mark_at = held;
    for (unsigned i = 0; i < sizeof frame; i += 256) mark_at[i] = (unsigned char)(mark + levels + i);
    int result = levels > 1 ? stack_down(levels - 1, mark) : stack_leaf();
    for (unsigned i = 0; i < sizeof frame; i += 256)
        if (mark_at[i] != (unsigned char)(mark + levels + i)) result |= 0x40;
    return result;
}

/* The levels that fill `kib` KiB of the stack. */
static int stack_levels(int kib) { return kib * 1024 / STACK_LEVEL; }

static int stack_deep_leaf(void) {
    unsigned long long now[4];
    if (!stafeto_probe_main_stack(now)) return 2;
    printf("posix-resources: main stack %llu pages, %llu with frames, %llu touches after 900 KiB of frames\n",
           now[0], now[1], now[2]);
    return now[0] == 256 && now[1] >= 220 ? 0 : 3;
}

static void stack_tick(int sig) {
    (void)sig;
    stack_ticks++;
}

/* posix_spawnp under a timer of 1 ms, at the bottom of 512 KiB of live frames. */
static int stack_spawn_leaf(void) {
    for (int round = 0; round < 8; round++) {
        char *args[] = {"resources", "long-run", NULL};
        pid_t child;
        if (posix_spawnp(&child, "procs-child", NULL, NULL, args, environ)) return 10;
        int status = 0;
        pid_t waited;
        while ((waited = waitpid(child, &status, 0)) < 0 && errno == EINTR) {}
        if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 11;
    }
    return stack_ticks > 0 ? 0 : 12;
}

static int stack_never_leaf(void) { return 20; }
static int stack_quiet_leaf(void) { return 0; }

/* fork at 600 KiB of frames: the child sees the frames, goes 300 KiB deeper and ends; the parent's
 * frames stay. */
static int stack_fork_leaf(void) {
    pid_t child = fork();
    if (child < 0) return 30;
    if (child == 0) {
        /* The child goes 300 KiB deeper and returns up the 600 KiB it inherited, which check their
         * marks on the way; the code it returns is its exit code. */
        stack_leaf = stack_deep_leaf;
        return stack_down(stack_levels(300), 77) ? 31 : 0;
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) return 32;
    return WEXITSTATUS(status) == 0 ? 0 : 33;
}

static int stack_lock_role(void);
static int stack_fifo_role(void);
static int stack_inherit_role(void);
static int stack_quota_role(void);
static int stack_data_role(void);
static int stack_attr_role(void);
static int stack_idle_role(void);
static int stack_mlock_role(void);

static int stack_role(const char *role) {
    stack_leaf = stack_deep_leaf;
    if (strcmp(role, "main-stack-deep") == 0) return stack_down(stack_levels(900), 1);
    if (strcmp(role, "main-stack-spawn") == 0) {
        struct sigaction action = {.sa_handler = stack_tick};
        struct itimerspec every = {{0, 1000000}, {0, 1000000}};
        struct sigevent event = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGALRM};
        timer_t timer;
        sigemptyset(&action.sa_mask);
        if (sigaction(SIGALRM, &action, NULL) || setenv("PATH", "/bin", 1)) return 40;
        stack_leaf = stack_spawn_leaf;
        if (timer_create(CLOCK_MONOTONIC, &event, &timer) || timer_settime(timer, 0, &every, NULL)) return 41;
        int result = stack_down(stack_levels(512), 2);
        timer_delete(timer);
        return result;
    }
    if (strcmp(role, "main-stack-overflow") == 0) {
        stack_leaf = stack_never_leaf;
        return stack_down(stack_levels(1500), 3);
    }
    if (strcmp(role, "main-stack-fork") == 0) {
        stack_leaf = stack_fork_leaf;
        return stack_down(stack_levels(600), 4);
    }
    if (strcmp(role, "main-stack-lock") == 0) return stack_lock_role();
    if (strcmp(role, "main-stack-fifo") == 0) return stack_fifo_role();
    if (strcmp(role, "main-stack-inherit") == 0) return stack_inherit_role();
    if (strcmp(role, "main-stack-quota") == 0) return stack_quota_role();
    if (strcmp(role, "main-stack-data") == 0) return stack_data_role();
    if (strcmp(role, "main-stack-attr") == 0) return stack_attr_role();
    if (strcmp(role, "main-stack-idle") == 0) return stack_idle_role();
    if (strcmp(role, "main-stack-mlock") == 0) return stack_mlock_role();
    return 99;
}


/* The counters of the main stack: false when the layer has no such piece. */
static int stack_counters(unsigned long long *out) { return stafeto_probe_main_stack(out); }

/* 900 KiB of frames with no fault: the counters after them are those before, and every page of
 * the stack has its frame. A run of the same recursion on a stack that takes its frames at the
 * touch (the row main-stack-deep) shows 200 touches or more, so the equality is no accident. */
static int stack_quiet_deep(const char *what, const unsigned long long *before) {
    unsigned long long after[4];
    stack_leaf = stack_quiet_leaf;
    int result = stack_down(stack_levels(900), 5);
    if (!stack_counters(after)) return 80;
    printf("posix-resources: main stack %s: %llu of %llu pages with frames, %llu touches before 900 KiB of frames, %llu after\n",
           what, after[1], after[0], before[2], after[2]);
    if (result) return 81;
    return after[1] == after[0] && after[2] == before[2] ? 0 : 82;
}

/* mlockall(MCL_CURRENT) takes the frames of the whole stack. */
static int stack_lock_role(void) {
    unsigned long long was[4], now[4];
    if (!stack_counters(was) || was[1] >= was[0]) return 50;
    if (mlockall(MCL_CURRENT | MCL_FUTURE)) return 51;
    if (!stack_counters(now) || now[1] != now[0]) return 52;
    return stack_quiet_deep("after mlockall", now);
}

/* A program that goes to SCHED_FIFO takes the frames of its stack on the way. */
static int stack_fifo_role(void) {
    unsigned long long was[4], now[4];
    struct sched_param param = {.sched_priority = 1};
    if (!stack_counters(was) || was[1] >= was[0]) return 60;
    if (sched_setscheduler(0, SCHED_FIFO, &param)) return 61;
    if (!stack_counters(now) || now[1] != now[0]) return 62;
    return stack_quiet_deep("after sched_setscheduler(SCHED_FIFO)", now);
}

/* A program that starts in SCHED_FIFO, which its parent chose, has the frames before main. */
static int stack_inherit_role(void) {
    unsigned long long now[4];
    if (!stack_counters(now) || now[1] != now[0]) return 63;
    if (sched_getscheduler(0) != SCHED_FIFO) return 64;
    return stack_quiet_deep("started in SCHED_FIFO", now);
}

static sigjmp_buf quota_back;
static volatile sig_atomic_t quota_signal, quota_code, quota_alternate;
static char quota_stack[64 * 1024];

static void quota_handler(int sig, siginfo_t *info, void *context) {
    char here;
    (void)context;
    quota_signal = sig;
    quota_code = info->si_code;
    quota_alternate = &here >= quota_stack && &here < quota_stack + sizeof quota_stack;
    siglongjmp(quota_back, 1);
}

/* A touch of a page of the stack that the quota cannot pay for is SIGBUS (BUS_ADRERR), delivered
 * on the alternate stack since the stack itself cannot grow; it works once memory is back. */
static int stack_quota_role(void) {
    enum { CHUNKS = 4096 };
    static void *chunks[CHUNKS];
    static size_t sizes[CHUNKS];
    stack_ticks = 0;
    memset(quota_stack, 1, sizeof quota_stack);
    stack_t alternate = {.ss_sp = quota_stack, .ss_size = sizeof quota_stack};
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_sigaction = quota_handler;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&action.sa_mask);
    if (sigaltstack(&alternate, NULL) || sigaction(SIGBUS, &action, NULL) || sigaction(SIGSEGV, &action, NULL))
        return 70;
    int held = 0;
    for (size_t size = 1u << 20; size >= 8192 && held < CHUNKS; size /= 2) {
        void *p;
        while (held < CHUNKS && (p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)) != MAP_FAILED) {
            sizes[held] = size;
            chunks[held++] = p;
        }
    }
    int result = -1;
    if (sigsetjmp(quota_back, 1) == 0) {
        stack_leaf = stack_never_leaf;
        result = stack_down(stack_levels(900), 6);
    }
    for (int i = 0; i < held; i++) munmap(chunks[i], sizes[i]);
    printf("posix-resources: main stack: with %d chunks held a touch gave signal %d code %d, on the alternate stack %d\n",
           held, (int)quota_signal, (int)quota_code, (int)quota_alternate);
    if (result != -1) return 71;
    if (quota_signal != SIGBUS || quota_code != BUS_ADRERR || !quota_alternate) return 72;
    stack_leaf = stack_quiet_leaf;
    return stack_down(stack_levels(900), 7) == 0 ? 0 : 73;
}

static struct rlimit stack_data_limit;

static int stack_map_fits(rlim_t limit) {
    struct rlimit r = stack_data_limit;
    r.rlim_cur = limit;
    if (setrlimit(RLIMIT_DATA, &r)) return -1;
    void *p = mmap(NULL, 64 * STACK_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 0;
    munmap(p, 64 * STACK_PAGE);
    return 1;
}

static rlim_t stack_smallest(rlim_t high) {
    rlim_t low = 0;
    while (high - low > STACK_PAGE) {
        rlim_t middle = (low + high) / 2 / STACK_PAGE * STACK_PAGE;
        if (stack_map_fits(middle) == 1) high = middle; else low = middle;
    }
    return high;
}

/* RLIMIT_DATA counts the mappings of the program, the pages of a lazy stack by their frames; the
 * main stack lies outside what it counts, so the least limit that lets 64 pages through is the
 * same with the stack untouched, with 100 of its pages touched and with all of them there. */
static int stack_data_role(void) {
    unsigned long long now[4];
    if (getrlimit(RLIMIT_DATA, &stack_data_limit)) return 90;
    rlim_t high = stack_data_limit.rlim_max < (rlim_t)1 << 28 ? stack_data_limit.rlim_max : (rlim_t)1 << 28;
    if (stack_map_fits(high) != 1 || !stack_counters(now)) return 91;
    rlim_t untouched = stack_smallest(high);
    for (int page = 20; page < 120; page++) *(volatile char *)(now[3] + (unsigned long long)page * STACK_PAGE) = 1;
    rlim_t touched = stack_smallest(high);
    if (mlockall(MCL_CURRENT)) return 92;
    rlim_t locked = stack_smallest(high);
    setrlimit(RLIMIT_DATA, &stack_data_limit);
    printf("posix-resources: main stack: the least RLIMIT_DATA for 64 pages is %lu KiB untouched, %lu with 100 pages touched, %lu locked\n",
           (unsigned long)untouched / 1024, (unsigned long)touched / 1024, (unsigned long)locked / 1024);
    return untouched == touched && touched == locked ? 0 : 93;
}

/* pthread_getattr_np of the main thread names the stack the loader made: 1 MiB right under 4 GiB,
 * with the address of a local in it. */
static int stack_attr_role(void) {
    pthread_attr_t attr;
    void *base = NULL;
    size_t size = 0;
    int local = 0;
    unsigned long long now[4];
    if (pthread_getattr_np(pthread_self(), &attr) || pthread_attr_getstack(&attr, &base, &size)) return 100;
    if (!stack_counters(now)) return 101;
    printf("posix-resources: main stack: pthread_getattr_np gives base %p size %lu\n", base, (unsigned long)size);
    uintptr_t top = (uintptr_t)base + size;
    if (top != 0x100000000UL || size != 1u << 20 || (uintptr_t)base != now[3]) return 102;
    return (uintptr_t)&local >= (uintptr_t)base && (uintptr_t)&local < top ? 0 : 103;
}

/* What an idle process holds: the bytes its quota has paid for, and the stack's pages with frames. */
static int stack_idle_role(void) {
    unsigned long long now[4];
    if (!stack_counters(now)) return 110;
    printf("posix-resources: main stack: an idle process holds %llu bytes of its quota of %llu, %llu pages of the stack among them\n",
           stafeto_probe_memory_used(), stafeto_probe_memory_quota(), now[1]);
    return 0;
}

static volatile int stack_park_done;
static void *stack_park(void *arg) {
    (void)arg;
    while (!stack_park_done) {
        struct timespec ms = {0, 1000000};
        nanosleep(&ms, NULL);
    }
    return NULL;
}

/* mlock takes the frames of the lazy pages of its range, in the main stack and in the stack of a
 * thread, and with the quota spent it is EAGAIN and takes none. The touches stay where they were:
 * no frame comes from a fault. */
static int stack_mlock_role(void) {
    enum { CHUNKS = 4096 };
    static void *chunks[CHUNKS];
    static size_t sizes[CHUNKS];
    unsigned long long was[4], now[4];
    if (!stack_counters(was)) return 120;
    char *base = (char *)(uintptr_t)was[3];
    if (mlock(base + 30 * STACK_PAGE, 50 * STACK_PAGE)) return 121;
    if (!stack_counters(now) || now[1] != was[1] + 50 || now[2] != was[2]) return 122;
    for (int page = 30; page < 80; page++) base[page * STACK_PAGE + 7] = 1;
    if (!stack_counters(now) || now[2] != was[2]) return 123;
    if (munlock(base + 30 * STACK_PAGE, 50 * STACK_PAGE)) return 124;
    pthread_attr_t attr;
    pthread_t thread;
    void *tbase = NULL;
    size_t tsize = 0;
    if (pthread_attr_init(&attr) || pthread_attr_setstacksize(&attr, 1u << 20)) return 125;
    if (pthread_create(&thread, &attr, stack_park, NULL)) return 126;
    unsigned long long thread_was[4], thread_now[4];
    int result = 0;
    pthread_attr_t seen;
    if (pthread_getattr_np(thread, &seen) || pthread_attr_getstack(&seen, &tbase, &tsize)) result = 127;
    else if (!stafeto_probe_lazy_at((unsigned long)tbase, thread_was)) result = 128;
    else if (mlock(tbase, 100 * STACK_PAGE)) result = 129;
    else if (!stafeto_probe_lazy_at((unsigned long)tbase, thread_now) || thread_now[1] != thread_was[1] + 100
             || thread_now[2] != thread_was[2]) result = 130;
    stack_park_done = 1;
    pthread_join(thread, NULL);
    printf("posix-resources: main stack: mlock took 50 pages of the main stack and 100 of a thread's, touches %llu before and %llu after\n",
           was[2], now[2]);
    if (result) return result;
    /* The quota spent: 100 more pages of the stack are EAGAIN and none is taken. */
    int held = 0;
    for (size_t size = 1u << 20; size >= 8192 && held < CHUNKS; size /= 2) {
        void *p;
        while (held < CHUNKS && (p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)) != MAP_FAILED) {
            sizes[held] = size;
            chunks[held++] = p;
        }
    }
    unsigned long long before[4], after[4];
    int have = stack_counters(before);
    errno = 0;
    int locked = mlock(base + 150 * STACK_PAGE, 100 * STACK_PAGE);
    int error = errno;
    int have_after = stack_counters(after);
    for (int i = 0; i < held; i++) munmap(chunks[i], sizes[i]);
    printf("posix-resources: main stack: with %d chunks held mlock of 100 pages gave %d errno %d, frames %llu before and %llu after\n",
           held, locked, error, before[1], after[1]);
    if (!have || !have_after || locked != -1 || error != EAGAIN || after[1] > before[1] + 1) return 131;
    return 0;
}

/* A child that starts in SCHED_FIFO at priority 1. */
__attribute__((unused)) static int stack_row_fifo(const char *role) {
    char *args[] = {"resources", (char *)role, NULL};
    struct sched_param param = {.sched_priority = 1};
    posix_spawnattr_t attr;
    pid_t child;
    int status = 0;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSCHEDULER);
    posix_spawnattr_setschedpolicy(&attr, SCHED_FIFO);
    posix_spawnattr_setschedparam(&attr, &param);
    int error = posix_spawn(&child, "/bin/procs-child", NULL, &attr, args, environ);
    posix_spawnattr_destroy(&attr);
    if (error || waitpid(child, &status, 0) != child) return 0;
    if (!WIFEXITED(status) || WEXITSTATUS(status)) printf("posix-resources: %s ended with status 0x%x\n", role, status);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* Runs the child of `role` and checks its end: exit code `code`, or the signal `signal` when it
 * is not 0. */
static int stack_row(const char *role, int code, int signal) {
    char *args[] = {"resources", (char *)role, NULL};
    pid_t child;
    int status = 0;
    if (posix_spawn(&child, "/bin/procs-child", NULL, NULL, args, environ)) return 0;
    if (waitpid(child, &status, 0) != child) return 0;
    int good = signal ? WIFSIGNALED(status) && WTERMSIG(status) == signal
                      : WIFEXITED(status) && WEXITSTATUS(status) == code;
    if (!good) printf("posix-resources: %s ended with status 0x%x\n", role, status);
    return good;
}

/* A child that must not start in SCHED_FIFO: it ends with a code of the start, and its role never runs. */
__attribute__((unused)) static int stack_row_fifo_fails(const char *role) {
    char *args[] = {"resources", (char *)role, NULL};
    struct sched_param param = {.sched_priority = 1};
    posix_spawnattr_t attr;
    pid_t child;
    int status = 0;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSCHEDULER);
    posix_spawnattr_setschedpolicy(&attr, SCHED_FIFO);
    posix_spawnattr_setschedparam(&attr, &param);
    int error = posix_spawn(&child, "/bin/procs-child", NULL, &attr, args, environ);
    posix_spawnattr_destroy(&attr);
    if (error || waitpid(child, &status, 0) != child) return 0;
    printf("posix-resources: a start in SCHED_FIFO without frames ended with status 0x%x\n", status);
    return WIFEXITED(status) && WEXITSTATUS(status) != 0 && WEXITSTATUS(status) != 63 && WEXITSTATUS(status) != 64;
}

static void main_stack(void) {
    int before = failures;
    struct rlimit stack;
    check("main stack: RLIMIT_STACK is 1 MiB with a hard limit of 8 MiB",
          getrlimit(RLIMIT_STACK, &stack) == 0 && stack.rlim_cur == 1u << 20 && stack.rlim_max == 8u << 20);
    check("main stack: 900 KiB of frames", stack_row("main-stack-deep", 0, 0));
    check("main stack: posix_spawnp under a timer of 1 ms at 512 KiB of frames",
          stack_row("main-stack-spawn", 0, 0));
    check("main stack: running off its end is SIGSEGV", stack_row("main-stack-overflow", 0, SIGSEGV));
    check("main stack: fork at 600 KiB, the child goes 300 KiB deeper", stack_row("main-stack-fork", 0, 0));
    check("main stack: mlockall, no touch after it", stack_row("main-stack-lock", 0, 0));
    check("main stack: SCHED_FIFO set, no touch after it", stack_row("main-stack-fifo", 0, 0));
#if START_FAILS
    /* The frames of the stack cannot be had: the start fails, and the program never runs. */
    check("main stack: a start in SCHED_FIFO without frames for the stack fails", stack_row_fifo_fails("main-stack-inherit"));
#else
    check("main stack: SCHED_FIFO inherited, the frames are there at the start", stack_row_fifo("main-stack-inherit"));
#endif
    check("main stack: mlock takes the frames of the range, EAGAIN with the quota spent", stack_row("main-stack-mlock", 0, 0));
    check("main stack: a touch the quota cannot pay for is SIGBUS on the alternate stack", stack_row("main-stack-quota", 0, 0));
    check("main stack: RLIMIT_DATA counts none of its pages", stack_row("main-stack-data", 0, 0));
    check("main stack: pthread_getattr_np names the stack the loader made", stack_row("main-stack-attr", 0, 0));
    check("main stack: an idle process", stack_row("main-stack-idle", 0, 0));
    if (failures == before) puts("posix-resources: main stack of 1 MiB ok");
}
