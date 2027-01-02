/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The `free` level of a record at its descendants (#1301). The table of the
 * feature `procs-free` gives this program level 32, ceiling 33 and `free` 30,
 * and no thread of it binds a budget: each works at 30 at most. Every process
 * prints the levels of its thread; `cargo xtask posix-procs free` reads them.
 * A program init started cannot fork, so the fork and the exec after it run in
 * the child of spawn. The record's main thread goes to SCHED_RR 32, the top
 * level, which its children take over; SCHED_OTHER would stand below `free`. */

extern int stafeto_level(void);
int level_by_syscall(void);

/* A record of a user other than root (`procs-free-user`) says the levels the
 * kernel gives it: the bits of `level_by_syscall` (#1937). */

static void free_say(const char *who) {
#if !CHANGE_STEPS
    if (getuid() != 0) {
        printf("posix-procs: free: %s may %d\n", who, level_by_syscall());
        fflush(stdout);
        return;
    }
#endif
    int levels = stafeto_level();
    printf("posix-procs: free: %s base %d priority %d\n", who, levels >> 8, levels & 0xff);
    fflush(stdout);
}

static void free_wait(const char *who, pid_t child) {
    int status = 0;
    if (child <= 0 || waitpid(child, &status, 0) != child || status != 0)
        printf("posix-procs: free: %s failed, pid %d status %d errno %d\n", who, (int)child,
               status, errno);
}

static void free_exec(const char *who) {
    char *argv[] = {"procs-child", "free-image", (char *)who, NULL};
    char *envp[] = {NULL};
    execve("/bin/procs-child", argv, envp);
    printf("posix-procs: free: %s gave errno %d\n", who, errno);
}

static int free_image(const char *who) {
    free_say(who);
    if (strcmp(who, "spawn") == 0) {
        pid_t child = fork();
        if (child == 0) {
            free_say("fork");
            free_exec("fork-exec");
            _exit(1);
        }
        free_wait("fork", child);
    }
    if (strcmp(who, "exec") == 0) printf("posix-procs: free: done\n");
    fflush(stdout);
    return 0;
}

static void free_spawn(const char *who, int lowered) {
    char *argv[] = {"procs-child", "free-image", (char *)who, NULL};
    char *envp[] = {NULL};
    posix_spawnattr_t attr;
    struct sched_param param = {.sched_priority = 20};
    pid_t child = -1;
    posix_spawnattr_init(&attr);
    if (lowered) {
        posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSCHEDULER | POSIX_SPAWN_SETSCHEDPARAM);
        posix_spawnattr_setschedpolicy(&attr, SCHED_FIFO);
        posix_spawnattr_setschedparam(&attr, &param);
    }
    int e = posix_spawn(&child, "/bin/procs-child", NULL, &attr, argv, envp);
    if (e != 0) printf("posix-procs: free: %s gave %d\n", who, e);
    free_wait(who, e == 0 ? child : -1);
    posix_spawnattr_destroy(&attr);
}

/* The stages of `levels` stay out of the steps binary (#1870). */
#if !CHANGE_STEPS
/* Signals to a process above the level of the services (feature
 * `procs-levels` of init: level 33, ceiling 34, no `free`). The process
 * service has spent its budget and stands at its `low` when the signal is
 * asked for (the first rounds of each case leave it its budget). */
#define LEVEL_ROUNDS 5
#define LEVEL_THREADS 8
#define LEVEL_CASES 5
#define LEVEL_SHM "/levels"

static volatile unsigned *levels_count(void) {
    int fd = shm_open(LEVEL_SHM, O_RDWR | O_CREAT, 0600);
    if (fd < 0 || ftruncate(fd, 4096) != 0) return NULL;
    void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    return page == MAP_FAILED ? NULL : page;
}

/* The mask of the process: the CPU `cpu`, or every CPU of `all` for -1.
 * sched_setaffinity moves no running thread (docs/smp.md, #670), so the
 * creator of a thread or of a process sets the mask before it makes it. */
static void levels_mask(int cpu, const cpu_set_t *all) {
    cpu_set_t set = *all;
    if (cpu >= 0) {
        CPU_ZERO(&set);
        CPU_SET(cpu, &set);
    }
    if (sched_setaffinity(0, sizeof set, &set))
        printf("posix-procs: levels: no mask, %d\n", errno);
}

/* Says the CPU of the calling thread, which the row checks; `want` -1 for any. */
static void levels_here(const char *who, int want) {
    int cpu = sched_getcpu();
    if (want >= 0 && cpu != want)
        printf("posix-procs: levels: wrong CPU: %s on %d, wanted %d\n", who, cpu, want);
    else if (want >= 0)
        printf("posix-procs: levels: cpu of %s: %d\n", who, cpu);
    fflush(stdout);
}

static void *levels_thread(void *count) {
    struct timespec nap = {0, 1000000};
    for (;;) {
        __atomic_add_fetch((unsigned *)count, 1, __ATOMIC_SEQ_CST);
        nanosleep(&nap, NULL);
    }
}

static int levels_spinner_cpu = -1;

/* A SCHED_FIFO thread which counts without a rest. */
static int levels_spinner_priority = 32;

static void *levels_spinner(void *count) {
    struct sched_param top = {.sched_priority = levels_spinner_priority};
    int e = pthread_setschedparam(pthread_self(), SCHED_FIFO, &top);
    if (e) {
        printf("posix-procs: levels: no spinner, %d\n", e);
        return NULL;
    }
    levels_here("spinner", levels_spinner_cpu);
    for (;;) __atomic_add_fetch((unsigned *)count, 1, __ATOMIC_SEQ_CST);
}

/* Threads that count while they run; `spin` is the CPU of the spinner and
 * `home` that of the other threads, "-" for none. */
static int levels_child(const char *spin, const char *home, const char *priority) {
    volatile unsigned *count = levels_count();
    if (!count) return 1;
    levels_here("child", home && home[0] != '-' ? atoi(home) : -1);
    /* Small stacks: a SCHED_FIFO thread commits the whole of its own. */
    pthread_attr_t small;
    if (pthread_attr_init(&small) || pthread_attr_setstacksize(&small, 65536)) return 1;
    for (int i = 1; i < LEVEL_THREADS; i++) {
        pthread_t thread;
        int e = pthread_create(&thread, &small, levels_thread, (void *)count);
        if (e) {
            printf("posix-procs: levels: child thread %d gave %d\n", i, e);
            return 2;
        }
    }
    if (spin && spin[0] != '-') {
        cpu_set_t mine;
        pthread_t spinner;
        if (sched_getaffinity(0, sizeof mine, &mine)) return 2;
        levels_spinner_cpu = atoi(spin);
        if (priority) levels_spinner_priority = atoi(priority);
        levels_mask(levels_spinner_cpu, &mine);
        if (pthread_create(&spinner, &small, levels_spinner, (void *)count)) return 2;
        levels_mask(-1, &mine);
    }
    levels_thread((void *)count);
    return 3;
}

static volatile int levels_busy_over;

/* A thread of the record at 31, busy until the case ends. */
static void *levels_busy(void *cpu) {
    struct sched_param param = {.sched_priority = 31};
    if (sched_setscheduler(0, SCHED_RR, &param) == -1)
        printf("posix-procs: levels: no busy thread, %d\n", errno);
    levels_here("busy31", (int)(long)cpu);
    while (!levels_busy_over) {}
    return NULL;
}

static void levels_spend(int spend) {
    if (!spend) return;
    for (int i = 0; i < 400; i++) kill(getpid(), 0);
}

static long levels_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

static volatile sig_atomic_t levels_signals;
/* The CPU of the main thread, which is that of the routing thread too. */
static int levels_router_cpu = -1;

static void levels_on_child(int signal) {
    (void)signal;
    levels_signals++;
}

/* A sleep which a SIGCHLD does not cut short. */
static void levels_rest(long ms) {
    struct timespec left = {0, ms * 1000000};
    while (nanosleep(&left, &left) == -1 && errno == EINTR) {}
}

/* After a report: 1 when SIGCHLD came since the count was `before`, within
 * half a second of `began`. */
static int levels_signalled(sig_atomic_t before, long began) {
    struct timespec nap = {0, 200000};
    while (levels_signals == before && levels_now() - began < 500000) nanosleep(&nap, NULL);
    return levels_signals != before;
}

/* waitpid for up to half a second: 1 with `*status` when the child reported.
 * `*longest` takes the time from `began` to the report, in microseconds. */
static int levels_report(pid_t child, int *status, long began, long *longest) {
    struct timespec nap = {0, 200000};
    do {
        if (waitpid(child, status, WNOHANG | WUNTRACED | WCONTINUED) == child) {
            long took = levels_now() - began;
            if (took > *longest) *longest = took;
            return 1;
        }
        nanosleep(&nap, NULL);
    } while (levels_now() - began < 500000);
    return 0;
}

/* Whether the child's threads count during `ms`. */
static int levels_runs(const volatile unsigned *count, long ms) {
    unsigned before = __atomic_load_n(count, __ATOMIC_SEQ_CST);
    levels_rest(ms);
    return __atomic_load_n(count, __ATOMIC_SEQ_CST) != before;
}

/* Whether the child's threads start to count within `ms`: the start of a
 * process takes long beside a busy thread on CPU 0. */
static int levels_starts(const volatile unsigned *count, long ms) {
    unsigned before = __atomic_load_n(count, __ATOMIC_SEQ_CST);
    long began = levels_now();
    do {
        levels_rest(1);
        if (__atomic_load_n(count, __ATOMIC_SEQ_CST) != before) return 1;
    } while (levels_now() - began < ms * 1000);
    return 0;
}

/* The CPUs of a case: of the child's spinner, of the busy thread, and of the
 * thread that signals with the child's other threads; "-" for none. Then the
 * priority of the spinner. */
struct levels_case {
    const char *name, *spin, *busy, *home, *priority;
};

struct levels_seen {
    int stop, ran, cont, kill, silent;
    long stop_us, left_stop_us, cont_us, kill_us;
};

static void levels_rounds(const volatile unsigned *count, const struct levels_case *at, int spend,
                          struct levels_seen *seen) {
    memset(seen, 0, sizeof *seen);
    /* The longest stop made with the budget left: in the case with a spent
     * budget it is counted apart. */
    long *left_stop = spend ? &seen->left_stop_us : &seen->stop_us;
    /* The kernel holds a thread with no budget at the process's `free` level,
     * the routing thread too. A spinner of priority 32 on its CPU stands at
     * that level, so the SIGCHLD of a continue waits while it spins: waitpid
     * alone is checked then. */
    int routed_late = at->spin[0] != '-' && atoi(at->spin) == levels_router_cpu &&
                      atoi(at->priority) == 32;
    for (int round = 0; round < LEVEL_ROUNDS; round++) {
        char *argv[] = {"procs-child", "levels-child", (char *)at->spin, (char *)at->home,
                        (char *)at->priority, NULL};
        char *envp[] = {NULL};
        pid_t child = -1;
        int status = 0;
        int e = posix_spawn(&child, "/bin/procs-child", NULL, NULL, argv, envp);
        if (e != 0 || !levels_starts(count, 5000)) {
            printf("posix-procs: levels: no child, %d\n", e);
            if (e == 0) kill(child, SIGKILL);
            seen->stop = seen->ran = seen->cont = seen->kill = seen->silent = -1;
            return;
        }
        levels_rest(30);
        levels_spend(spend);
        sig_atomic_t signals = levels_signals;
        long began = levels_now();
        if (kill(child, SIGSTOP)) printf("posix-procs: levels: SIGSTOP gave errno %d\n", errno);
        int reported = levels_report(child, &status, began, &seen->stop_us);
        if (reported && (WIFEXITED(status) || WIFSIGNALED(status))) {
            printf("posix-procs: levels: the child ended early, status %#x\n", status);
            seen->stop++;
            continue;
        }
        if (!reported || !WIFSTOPPED(status)) {
            seen->stop++;
        } else {
            if (!levels_signalled(signals, began)) seen->silent++;
            /* A stop that was reported has happened. */
            if (levels_runs(count, 30)) seen->ran++;
            levels_spend(spend);
            signals = levels_signals;
            began = levels_now();
            if (kill(child, SIGCONT)) printf("posix-procs: levels: SIGCONT gave errno %d\n", errno);
            if (!levels_report(child, &status, began, &seen->cont_us) || !WIFCONTINUED(status) ||
                !levels_runs(count, 100))
                seen->cont++;
            else if (!routed_late && !levels_signalled(signals, began))
                seen->silent++;
        }
        /* A stop with the budget left, which happens whatever the service
         * does with a spent one, and the continue once it is spent. */
        levels_rest(30);
        began = levels_now();
        kill(child, SIGSTOP);
        if (!levels_report(child, &status, began, left_stop) || !WIFSTOPPED(status)) {
            seen->stop++;
        } else {
            levels_spend(spend);
            signals = levels_signals;
            began = levels_now();
            kill(child, SIGCONT);
            if (!levels_report(child, &status, began, &seen->cont_us) || !WIFCONTINUED(status)) {
                seen->cont++;
                /* With a fresh budget, so that the child runs again. */
                levels_rest(30);
                kill(child, SIGCONT);
                long fresh = 0; /* This report is in no printed time. */
                levels_report(child, &status, levels_now(), &fresh);
            } else if (!routed_late && !levels_signalled(signals, began)) {
                seen->silent++;
            }
        }
        levels_rest(30);
        levels_spend(spend);
        signals = levels_signals;
        began = levels_now();
        if (kill(child, SIGKILL)) printf("posix-procs: levels: SIGKILL gave errno %d\n", errno);
        if (!levels_report(child, &status, began, &seen->kill_us) || !WIFSIGNALED(status)) {
            seen->kill++;
            /* With a fresh budget, so that the next round starts clean. */
            for (int i = 0; i < 100; i++) {
                levels_rest(30);
                kill(child, SIGKILL);
                if (waitpid(child, &status, WNOHANG) == child) break;
            }
        } else if (!levels_signalled(signals, began)) {
            seen->silent++;
        }
    }
}

static const struct levels_case levels_cases[LEVEL_CASES] = {
    {"plain", "-", "-", "-", "32"},
    {"spinner0", "0", "-", "1", "32"},
    {"under0", "0", "-", "1", "30"},
    {"spinner1", "1", "-", "0", "32"},
    {"busy31", "-", "0", "1", "32"}};

/* The thread of a case that signals: made once the mask has its CPU. */
static void *levels_case_run(void *arg) {
    const struct levels_case *at = arg;
    volatile unsigned *count = levels_count();
    sigset_t child;
    sigemptyset(&child);
    sigaddset(&child, SIGCHLD);
    pthread_sigmask(SIG_UNBLOCK, &child, NULL);
    levels_here("parent", at->home[0] != '-' ? atoi(at->home) : -1);
    for (int spend = 0; count && spend < 2; spend++) {
        struct levels_seen seen;
        levels_rounds(count, at, spend, &seen);
        printf("posix-procs: levels: %s: times stop %ld, continue %ld, kill %ld us, budget %s\n",
               at->name, seen.stop_us, seen.cont_us, seen.kill_us, spend ? "spent" : "left");
        if (spend)
            printf("posix-procs: levels: %s: times stop with the budget left %ld us, "
                   "budget spent\n", at->name, seen.left_stop_us);
        printf("posix-procs: levels: %s: budget %s: of %d rounds, lost stop %d, "
               "ran when stopped %d, lost continue %d, lost kill %d, no SIGCHLD %d\n",
               at->name, spend ? "spent" : "left", LEVEL_ROUNDS, seen.stop, seen.ran, seen.cont,
               seen.kill, seen.silent);
        fflush(stdout);
    }
    return NULL;
}

static int levels_record(void) {
    struct sched_param top = {.sched_priority = 32};
    if (sched_setscheduler(0, SCHED_RR, &top) == -1)
        printf("posix-procs: levels: SCHED_RR 32 gave errno %d\n", errno);
    free_say("record");
    levels_router_cpu = sched_getcpu();
    printf("posix-procs: levels: cpu of the router: %d\n", levels_router_cpu);
    struct sigaction on_child;
    memset(&on_child, 0, sizeof on_child);
    on_child.sa_handler = levels_on_child;
    if (sigaction(SIGCHLD, &on_child, NULL))
        printf("posix-procs: levels: no SIGCHLD handler, %d\n", errno);
    /* The thread of a case alone takes SIGCHLD. */
    sigset_t child;
    sigemptyset(&child);
    sigaddset(&child, SIGCHLD);
    pthread_sigmask(SIG_BLOCK, &child, NULL);
    cpu_set_t all;
    if (!levels_count() || sched_getaffinity(0, sizeof all, &all)) {
        printf("posix-procs: levels: no shared page or no mask, errno %d\n", errno);
        return 1;
    }
    for (int c = 0; c < LEVEL_CASES; c++) {
        const struct levels_case *at = &levels_cases[c];
        pthread_t busy, run;
        int loaded = at->busy[0] != '-';
        levels_busy_over = 0;
        if (loaded) {
            levels_mask(atoi(at->busy), &all);
            if (pthread_create(&busy, NULL, levels_busy, (void *)(long)atoi(at->busy)))
                printf("posix-procs: levels: no busy thread made\n");
        }
        levels_mask(at->home[0] != '-' ? atoi(at->home) : -1, &all);
        if (pthread_create(&run, NULL, levels_case_run, (void *)at) == 0)
            pthread_join(run, NULL);
        else
            printf("posix-procs: levels: no thread for %s\n", at->name);
        levels_busy_over = 1;
        if (loaded) pthread_join(busy, NULL);
        levels_mask(-1, &all);
    }
    printf("posix-procs: levels: done\n");
    fflush(stdout);
    return 1;
}

#endif /* !CHANGE_STEPS */

static int free_record(void) {
    struct sched_param top = {.sched_priority = 32};
    /* A user has no real-time policy to take or to give. */
    int root = getuid() == 0;
    if (root && sched_setscheduler(0, SCHED_RR, &top) == -1)
        printf("posix-procs: free: SCHED_RR 32 gave errno %d\n", errno);
    free_say("record");
    free_spawn("spawn", 0);
    if (root) free_spawn("lowered", 1);
    free_exec("exec");
    return 1;
}
