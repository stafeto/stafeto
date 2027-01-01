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

static void free_say(const char *who) {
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
 * `procs-levels` of init: level 33, ceiling 34, `free` 30). The process
 * service has spent its budget and stands at its `low` when the signal is
 * asked for (the first rounds of each case leave it its budget). */
#define LEVEL_ROUNDS 5
#define LEVEL_THREADS 8
#define LEVEL_CASES 3
#define LEVEL_SHM "/levels"

static volatile unsigned *levels_count(void) {
    int fd = shm_open(LEVEL_SHM, O_RDWR | O_CREAT, 0600);
    if (fd < 0 || ftruncate(fd, 4096) != 0) return NULL;
    void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    return page == MAP_FAILED ? NULL : page;
}

static void levels_pin(int cpu) {
    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(cpu, &one);
    if (sched_setaffinity(0, sizeof one, &one)) printf("posix-procs: levels: no pin, %d\n", errno);
}

static void *levels_thread(void *count) {
    struct timespec nap = {0, 1000000};
    for (;;) {
        __atomic_add_fetch((unsigned *)count, 1, __ATOMIC_SEQ_CST);
        nanosleep(&nap, NULL);
    }
}

/* A SCHED_FIFO 32 thread on the CPU `cpu`, which counts without a rest. */
static void *levels_spinner(void *cpu) {
    volatile unsigned *count = levels_count();
    struct sched_param top = {.sched_priority = 32};
    levels_pin((int)(long)cpu);
    int e = count ? pthread_setschedparam(pthread_self(), SCHED_FIFO, &top) : EINVAL;
    if (e) {
        printf("posix-procs: levels: no spinner, %d\n", e);
        return NULL;
    }
    for (;;) __atomic_add_fetch((unsigned *)count, 1, __ATOMIC_SEQ_CST);
}

/* Threads that count while they run; `spin` is the CPU of the spinner. */
static int levels_child(const char *spin) {
    volatile unsigned *count = levels_count();
    if (!count) return 1;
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
    pthread_t spinner;
    if (spin && pthread_create(&spinner, &small, levels_spinner, (void *)(long)atoi(spin))) return 2;
    levels_thread((void *)count);
    return 3;
}

static volatile int levels_busy_over;

/* A thread of the record at 31 on the CPU `cpu`, busy until the case ends. */
static void *levels_busy(void *cpu) {
    struct sched_param param = {.sched_priority = 31};
    levels_pin((int)(long)cpu);
    if (sched_setscheduler(0, SCHED_RR, &param) == -1)
        printf("posix-procs: levels: no busy thread, %d\n", errno);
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
    struct timespec rest = {0, ms * 1000000};
    unsigned before = __atomic_load_n(count, __ATOMIC_SEQ_CST);
    nanosleep(&rest, NULL);
    return __atomic_load_n(count, __ATOMIC_SEQ_CST) != before;
}

struct levels_seen {
    int stop, ran, cont, kill;
    long stop_us, cont_us, kill_us;
};

static void levels_rounds(const volatile unsigned *count, const char *spin, int spend,
                          struct levels_seen *seen) {
    struct timespec rest = {0, 30000000};
    memset(seen, 0, sizeof *seen);
    for (int round = 0; round < LEVEL_ROUNDS; round++) {
        char *argv[] = {"procs-child", "levels-child", (char *)spin, NULL};
        char *envp[] = {NULL};
        pid_t child = -1;
        int status = 0;
        int e = posix_spawn(&child, "/bin/procs-child", NULL, NULL, argv, envp);
        if (e != 0 || !levels_runs(count, 100)) {
            printf("posix-procs: levels: no child, %d\n", e);
            if (e == 0) kill(child, SIGKILL);
            seen->stop = seen->ran = seen->cont = seen->kill = -1;
            return;
        }
        nanosleep(&rest, NULL);
        levels_spend(spend);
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
            /* A stop that was reported has happened. */
            if (levels_runs(count, 30)) seen->ran++;
            levels_spend(spend);
            began = levels_now();
            if (kill(child, SIGCONT)) printf("posix-procs: levels: SIGCONT gave errno %d\n", errno);
            if (!levels_report(child, &status, began, &seen->cont_us) || !WIFCONTINUED(status) ||
                !levels_runs(count, 100))
                seen->cont++;
        }
        nanosleep(&rest, NULL);
        levels_spend(spend);
        began = levels_now();
        if (kill(child, SIGKILL)) printf("posix-procs: levels: SIGKILL gave errno %d\n", errno);
        if (!levels_report(child, &status, began, &seen->kill_us) || !WIFSIGNALED(status)) {
            seen->kill++;
            /* With a fresh budget, so that the next round starts clean. */
            for (int i = 0; i < 100; i++) {
                nanosleep(&rest, NULL);
                kill(child, SIGKILL);
                if (waitpid(child, &status, WNOHANG) == child) break;
            }
        }
    }
}

static int levels_record(void) {
    static const struct {
        const char *name, *spin;
        int busy;
    } cases[LEVEL_CASES] = {
        {"plain", NULL, 0}, {"spinner", "0", 0}, {"busy31", NULL, 1}};
    struct sched_param top = {.sched_priority = 32};
    if (sched_setscheduler(0, SCHED_RR, &top) == -1)
        printf("posix-procs: levels: SCHED_RR 32 gave errno %d\n", errno);
    free_say("record");
    volatile unsigned *count = levels_count();
    if (!count) {
        printf("posix-procs: levels: no shared page, errno %d\n", errno);
        return 1;
    }
    for (int c = 0; c < LEVEL_CASES; c++) {
        pthread_t busy[1];
        levels_busy_over = 0;
        /* The spinner and the busy thread take CPU 0, which keeps it from the
         * threads at their level and below: this thread, and the child that
         * inherits its mask, stay on CPU 1. */
        cpu_set_t all;
        if (sched_getaffinity(0, sizeof all, &all)) printf("posix-procs: levels: no mask, %d\n", errno);
        if (cases[c].spin || cases[c].busy) levels_pin(1);
        for (long cpu = 0; cases[c].busy && cpu < 1; cpu++)
            pthread_create(&busy[cpu], NULL, levels_busy, (void *)cpu);
        for (int spend = 0; spend < 2; spend++) {
            struct levels_seen seen;
            levels_rounds(count, cases[c].spin, spend, &seen);
            printf("posix-procs: levels: %s: times stop %ld, continue %ld, kill %ld us, budget %s\n",
                   cases[c].name, seen.stop_us, seen.cont_us, seen.kill_us,
                   spend ? "spent" : "left");
            printf("posix-procs: levels: %s: budget %s: of %d rounds, lost stop %d, "
                   "ran when stopped %d, lost continue %d, lost kill %d\n",
                   cases[c].name, spend ? "spent" : "left", LEVEL_ROUNDS, seen.stop, seen.ran,
                   seen.cont, seen.kill);
            fflush(stdout);
        }
        levels_busy_over = 1;
        for (int cpu = 0; cases[c].busy && cpu < 1; cpu++) pthread_join(busy[cpu], NULL);
        if (sched_setaffinity(0, sizeof all, &all)) printf("posix-procs: levels: no mask, %d\n", errno);
    }
    printf("posix-procs: levels: done\n");
    fflush(stdout);
    return 1;
}

#endif /* !CHANGE_STEPS */

static int free_record(void) {
    struct sched_param top = {.sched_priority = 32};
    if (sched_setscheduler(0, SCHED_RR, &top) == -1)
        printf("posix-procs: free: SCHED_RR 32 gave errno %d\n", errno);
    free_say("record");
    free_spawn("spawn", 0);
    free_spawn("lowered", 1);
    free_exec("exec");
    return 1;
}
