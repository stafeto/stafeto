/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The stop of a fork against a waiter that wakes on another CPU (#1289).
 * A waiter sleeps on a semaphore. A hook of the layer runs in the stop,
 * between the look at the waiter and what the stop decides from it: it posts
 * the semaphore, and the waiter, when it runs, takes the lock of the
 * table of signal actions and sleeps with it for 300 ms. A stop that asked for the waiter's entry first parks it before any
 * code of its own; one that looked first counts it quiet and copies the
 * memory with the lock held, and the child stands in its first sigaction. */

#if NAMES_PROBE

size_t stafeto_probe_block(void);
void stafeto_probe_stop_window(size_t block, void (*hook)(void));
void stafeto_probe_hold_actions(unsigned *held, unsigned long long us);

void stafeto_probe_deferred_request(void);

static sem_t stop_ready, stop_go;
static size_t stop_block;
static unsigned stop_held, stop_hooked, stop_seen;

static unsigned long long stop_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (unsigned long long)now.tv_sec * 1000 + (unsigned long long)now.tv_nsec / 1000000;
}

/* Makes the thread on another CPU than the caller's, so that it runs while
 * the hook spins: `sched_setaffinity` sets the mask the next threads are made
 * under, and a thread stays on the CPU it was made on. A machine of one CPU
 * has both on it. */
static int stop_create(pthread_t *thread, void *(*entry)(void *)) {
    cpu_set_t all, other;
    int two = sysconf(_SC_NPROCESSORS_ONLN) >= 2;
    if (two) {
        CPU_ZERO(&other);
        CPU_SET(sched_getcpu() == 0 ? 1 : 0, &other);
        if (sched_getaffinity(0, sizeof all, &all) || sched_setaffinity(0, sizeof other, &other))
            return errno;
    }
    int result = pthread_create(thread, NULL, entry, NULL);
    if (two && sched_setaffinity(0, sizeof all, &all)) return errno;
    return result;
}

static void *stop_waiter(void *arg) {
    (void)arg;
    stop_block = stafeto_probe_block();
    sem_post(&stop_ready);
    while (sem_wait(&stop_go) != 0) {
    }
    stafeto_probe_hold_actions(&stop_held, 300000);
    return NULL;
}

/* The role forklock: a thread calls on a file lock and its reply comes late,
 * once the stop has looked at it (the hooks of posix-abi). It takes the lock
 * of the files while the fork copies, unless the stop waits for its call to
 * end; the child uses its descriptors. */
extern void stafeto_probe_late_reply(void);
extern void stafeto_probe_take_late_reply(void);
static sem_t lock_ready;
static int lock_fd = -1, lock_result = -1;

static void *lock_caller(void *arg) {
    (void)arg;
    struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_len = 1};
    stafeto_probe_late_reply();
    sem_post(&lock_ready);
    lock_result = fcntl(lock_fd, F_SETLK, &lock);
    return NULL;
}

/* The child's status within 5 s, or 1 after its kill. */
static int fork_stop_wait(pid_t child, int *status) {
    unsigned long long end = stop_ms() + 5000;
    pid_t done;
    while ((done = waitpid(child, status, WNOHANG)) == 0 && stop_ms() < end) pause_ms(10);
    if (done == child) return 0;
    kill(child, SIGKILL);
    waitpid(child, status, 0);
    return 1;
}

static int fork_lock_role(void) {
    int bad = 0, status = -1;
    pthread_t caller;
    sem_init(&lock_ready, 0, 0);
    lock_fd = open("/tmp/forklock", O_RDWR | O_CREAT, 0600);
    if (lock_fd < 0) bad = 1;
    else if (stop_create(&caller, lock_caller)) bad = 2;
    else {
        while (sem_wait(&lock_ready) != 0) {
        }
        stafeto_probe_take_late_reply();
        pid_t child = fork();
        if (child == 0) _exit(fcntl(lock_fd, F_GETFD) >= 0 ? 7 : 8);
        if (child < 0) bad = 3;
        else if (fork_stop_wait(child, &status)) {
            printf("posix-procs: fork lock: the child stands on the lock of the files\n");
            bad = 4;
        } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 7) bad = 5;
        pthread_join(caller, NULL);
        if (lock_result && !bad) bad = 6;
    }
    unlink("/tmp/forklock");
    printf("posix-procs: fork lock: %ld CPUs, result %d\n", sysconf(_SC_NPROCESSORS_ONLN), bad);
    fflush(stdout);
    return bad;
}

static void stop_window(void) {
    stop_hooked++;
    sem_post(&stop_go);
    unsigned long long end = stop_ms() + 200;
    while (!(stop_seen = __atomic_load_n(&stop_held, __ATOMIC_SEQ_CST)) && stop_ms() < end) {
    }
}

static int fork_stop_role(void) {
    pthread_t waiter;
    if (sem_init(&stop_ready, 0, 0) || sem_init(&stop_go, 0, 0)) return 1;
    if (stop_create(&waiter, stop_waiter)) return 2;
    while (sem_wait(&stop_ready) != 0) {
    }
    pause_ms(5);
    stafeto_probe_stop_window(stop_block, stop_window);
    pid_t child = fork();
    if (child == 0) {
        struct sigaction ignore = {.sa_handler = SIG_IGN};
        _exit(sigaction(SIGUSR2, &ignore, NULL) == 0 ? 7 : 8);
    }
    if (child < 0) return 3;
    int status = 0;
    unsigned long long end = stop_ms() + 5000;
    pid_t got = 0;
    while ((got = waitpid(child, &status, WNOHANG)) == 0 && stop_ms() < end) pause_ms(5);
    int bad = 0;
    if (got == 0) {
        printf("posix-procs: fork stop: the child stands on a held lock\n");
        kill(child, SIGKILL);
        waitpid(child, &status, 0);
        bad = 4;
    } else if (got != child || !WIFEXITED(status) || WEXITSTATUS(status) != 7) {
        bad = 5;
    }
    /* A hook that never ran proves nothing. */
    if (stop_hooked != 1) bad = 6;
    sem_post(&stop_go);
    if (pthread_join(waiter, NULL)) bad = 7;
    printf("posix-procs: fork stop: %ld CPUs, hook ran %u times, lock held in it %u, result %d\n",
           sysconf(_SC_NPROCESSORS_ONLN), stop_hooked, stop_seen, bad);
    fflush(stdout);
    return bad;
}

/* Role deferredstop: a request of an entry comes while a delivery outside an
 * entry has the entries put off, and the delivery then asks the process
 * service (the default action of SIGTSTP). The send must not be ended for the
 * request: the entry cannot run there, and the send would repeat for good. */
static int deferred_stop_role(void) {
    pid_t child = fork();
    if (child == 0) {
        if (setpgid(0, 0) || signal(SIGTSTP, SIG_DFL) == SIG_ERR) _exit(8);
        stafeto_probe_deferred_request();
        raise(SIGTSTP);
        _exit(7);
    }
    if (child < 0) return 1;
    int status = 0;
    unsigned long long end = stop_ms() + 5000;
    pid_t got = 0;
    while ((got = waitpid(child, &status, WNOHANG | WUNTRACED)) == 0 && stop_ms() < end)
        pause_ms(5);
    int bad = 0;
    if (got == 0) {
        printf("posix-procs: deferred stop: the child repeats its request for good\n");
        bad = 2;
        kill(child, SIGKILL);
    } else if (got != child || !WIFSTOPPED(status) || kill(child, SIGCONT)) {
        bad = 3;
    }
    if (waitpid(child, &status, 0) != child || (!bad && (!WIFEXITED(status) || WEXITSTATUS(status) != 7)))
        bad = bad ? bad : 4;
    printf("posix-procs: deferred stop: result %d\n", bad);
    fflush(stdout);
    return bad;
}

#endif
