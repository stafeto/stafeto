// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

/* A siglongjmp out of a SIGINT handler while the program is inside the C library, as a shell
 * leaves a builtin on Ctrl-C: the next call of the same kind must still end. Handlers that
 * allocate or fork over an interrupted allocation, too (#1951). Each row runs in a child; a call
 * that waits for ever is ended by an alarm. */

static sigjmp_buf jump_back;
/* The write end of a pipe to the parent, for what a child cannot print itself. */
static int jump_note;
static volatile sig_atomic_t jump_armed, jump_fired, jump_round;

static void jump_handler(int number) {
    (void)number;
    jump_fired = 1;
    if (jump_armed) {
        jump_armed = 0;
        siglongjmp(jump_back, 1);
    }
}

static volatile sig_atomic_t jump_after;

/* No formatting here: the C library may be in any state. */
static void jump_alarm(int number) {
    (void)number;
    char line[] = "posix-tty: jump: stuck ?, round ?????\n";
    char *at = strchr(line, '?');
    *at = jump_after ? 'A' : 'B'; /* after the jump, or before the signal */
    int round = jump_round;
    char *r = strstr(line, "?????");
    for (int i = 4, n = round; i >= 0; i--, n /= 10) r[i] = '0' + n % 10;
    write(1, line, sizeof line - 1);
    _exit(40);
}

static int jump_timer(timer_t *timer) {
    struct sigaction action = {0};
    action.sa_handler = jump_handler;
    if (sigaction(SIGINT, &action, NULL) != 0) return 1;
    action.sa_handler = jump_alarm;
    if (sigaction(SIGALRM, &action, NULL) != 0) return 1;
    struct sigevent event = {0};
    event.sigev_notify = SIGEV_SIGNAL;
    event.sigev_signo = SIGINT;
    return timer_create(CLOCK_MONOTONIC, &event, timer);
}

/* SIGINT once, after a random delay of 1 to 200 us. */
static int jump_arm(timer_t timer) {
    struct itimerspec one = {0};
    one.it_value.tv_nsec = 1000 + rand() % 199000;
    jump_fired = 0;
    jump_armed = 1;
    return timer_settime(timer, 0, &one, NULL);
}

/* A jump between two calls leaks the block in hand: the sizes are small. */
static int jump_malloc(void) {
    timer_t timer;
    CHECK(jump_timer(&timer) == 0);
    for (jump_round = 0; jump_round < 10000; jump_round++) {
        jump_after = 0;
        alarm(5);
        if (sigsetjmp(jump_back, 1) == 0) {
            CHECK(jump_arm(timer) == 0);
            while (!jump_fired) {
                void *volatile p = malloc(8 + rand() % 32);
                p = realloc(p, 8 + rand() % 128);
                free(p);
            }
            jump_armed = 0;
        }
        jump_after = 1;
        alarm(2);
        void *volatile p = malloc(8);
        CHECK(p != NULL);
        free(p);
        alarm(0);
    }
    return 0;
}

static int jump_stdio(void) {
    timer_t timer;
    CHECK(jump_timer(&timer) == 0);
    FILE *sink = fopen("/dev/null", "w");
    CHECK(sink != NULL);
    for (jump_round = 0; jump_round < 500; jump_round++) {
        jump_after = 0;
        alarm(5);
        if (sigsetjmp(jump_back, 1) == 0) {
            CHECK(jump_arm(timer) == 0);
            while (!jump_fired) {
                fprintf(sink, "%d\n", (int)jump_round);
                fflush(sink);
            }
            jump_armed = 0;
        }
        jump_after = 1;
        alarm(2);
        CHECK(fprintf(sink, "after\n") == 6);
        CHECK(fflush(sink) == 0);
        FILE *other = fopen("/dev/null", "w");
        CHECK(other != NULL && fclose(other) == 0);
        alarm(0);
    }
    return 0;
}

/* The same signals with a handler that returns: no jump, so every round must end. */
static int jump_control(void) {
    timer_t timer;
    CHECK(jump_timer(&timer) == 0);
    FILE *sink = fopen("/dev/null", "w");
    CHECK(sink != NULL);
    for (jump_round = 0; jump_round < 500; jump_round++) {
        alarm(5);
        struct itimerspec one = {0};
        one.it_value.tv_nsec = 1000 + rand() % 199000;
        jump_fired = 0;
        jump_armed = 0;
        CHECK(timer_settime(timer, 0, &one, NULL) == 0);
        while (!jump_fired) {
            void *volatile p = malloc(8);
            free(p);
            fprintf(sink, "%d\n", (int)jump_round);
            fflush(sink);
        }
        alarm(0);
    }
    return 0;
}

/* The depth of the calling thread's critical sections: the layer's flags word lies 24 bytes into
 * the block, 32 bytes into the TCB, and counts sections from bit 22. */
static unsigned jump_depth(void) {
    char **tp;
    __asm__("mrs %0, tpidr_el0" : "=r"(tp));
    return *(volatile unsigned *)(*tp + 56) >> 22;
}

static void jump_allocates(void) {
    void *volatile p = malloc(8 + rand() % 512);
    free(p);
}

static volatile sig_atomic_t jump_hits;
static void jump_mallocs_handler(int number) {
    (void)number;
    jump_hits++;
    jump_allocates();
}

static int jump_periodic(void (*handler)(int), timer_t *timer, long period_ns) {
    struct sigaction action = {0};
    action.sa_handler = handler;
    action.sa_flags = SA_RESTART;
    if (sigaction(SIGINT, &action, NULL) != 0) return 1;
    action.sa_handler = jump_alarm;
    if (sigaction(SIGALRM, &action, NULL) != 0) return 1;
    struct sigevent event = {0};
    event.sigev_notify = SIGEV_SIGNAL;
    event.sigev_signo = SIGINT;
    if (timer_create(CLOCK_MONOTONIC, &event, timer) != 0) return 1;
    struct itimerspec every = {{0, period_ns}, {0, period_ns}};
    return timer_settime(*timer, 0, &every, NULL);
}

/* A handler that allocates over an interrupted allocation. */
static int jump_handler_mallocs(void) {
    timer_t timer;
    alarm(30);
    CHECK(jump_periodic(jump_mallocs_handler, &timer, 150000) == 0);
    while (jump_hits < 2000) jump_allocates();
    CHECK(timer_delete(timer) == 0);
    CHECK(jump_depth() == 0);
    alarm(0);
    return 0;
}

static void jump_fork_child(void) {
    alarm(5);
    if (jump_depth() != 0) _exit(41);
    for (int i = 0; i < 20; i++) jump_allocates();
    if (jump_depth() != 0) _exit(42);
    _exit(0);
}

static volatile sig_atomic_t jump_forks, jump_fork_failed;
static void jump_forks_handler(int number) {
    (void)number;
    int saved = errno;
    pid_t child = fork();
    if (child == 0) jump_fork_child();
    int status = 0;
    if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        jump_fork_failed = 1;
    jump_forks++;
    errno = saved;
}

/* A handler that forks over an interrupted allocation; the child allocates. */
static int jump_handler_forks(void) {
    timer_t timer;
    struct sigaction action = {0};
    action.sa_handler = jump_forks_handler;
    action.sa_flags = SA_RESTART;
    CHECK(sigaction(SIGINT, &action, NULL) == 0);
    action.sa_handler = jump_alarm;
    CHECK(sigaction(SIGALRM, &action, NULL) == 0);
    struct sigevent event = {0};
    event.sigev_notify = SIGEV_SIGNAL;
    event.sigev_signo = SIGINT;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    for (jump_round = 0; jump_round < 50; jump_round++) {
        struct itimerspec one = {0};
        one.it_value.tv_nsec = 1000 + rand() % 199000;
        int before = jump_forks;
        alarm(10);
        CHECK(timer_settime(timer, 0, &one, NULL) == 0);
        while (jump_forks == before) jump_allocates();
        alarm(0);
        CHECK(!jump_fork_failed && jump_depth() == 0);
    }
    return 0;
}

static void jump_none(void) {}

/* A handler that allocates while the thread forks: none runs while fork holds the allocator's
 * lock, whose section stays to the end of the handlers of fork. The locks fork takes before it
 * (aio, timers, streams, keys, time, the exit functions) and the list of fork's handlers are held
 * for a moment with no section, and a handler that jumps or forks there can still hang (#1955).
 * The parent registers an exit function after each fork: that list and the allocator are free. */
static int jump_signals_in_fork(void) {
    timer_t timer;
    alarm(60);
    CHECK(jump_periodic(jump_mallocs_handler, &timer, 2000000) == 0);
    for (jump_round = 0; jump_round < 50; jump_round++) {
        pid_t child = fork();
        if (child == 0) jump_fork_child();
        CHECK(child > 0 && atexit(jump_none) == 0);
        int status = 0;
        CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        CHECK(jump_depth() == 0);
    }
    CHECK(timer_delete(timer) == 0);
    alarm(0);
    return 0;
}

static void *jump_allocator_thread(void *arg) {
    for (unsigned turn = 0;; turn++) {
        jump_allocates();
        /* Now and then a larger block: allocated, moved and freed inside the
         * section. */
        if (turn % 64 == 0) {
            void *volatile big = malloc(20 << 10);
            big = realloc(big, 60 << 10);
            free(big);
        }
    }
    return arg;
}

/* Two threads in the allocator while a third forks, its child execs, and at the end the process
 * with its threads execs. The larger blocks stay small: with blocks of 256 KiB and more, execve in
 * the child of a second fork answers ENOMEM (#1956). */
static int jump_threads_fork_exec(void) {
    struct sigaction action = {0};
    action.sa_handler = jump_alarm;
    CHECK(sigaction(SIGALRM, &action, NULL) == 0);
    char *args[] = {"posix-tty", "noop", NULL};
    char *environment[] = {NULL};
    alarm(60);
    pthread_t threads[2];
    /* Small stacks: each child of fork and its new image take the process's memory again. */
    pthread_attr_t small_stack;
    CHECK(pthread_attr_init(&small_stack) == 0 && pthread_attr_setstacksize(&small_stack, 128 << 10) == 0);
    for (int i = 0; i < 2; i++) CHECK(pthread_create(&threads[i], &small_stack, jump_allocator_thread, NULL) == 0);
    for (jump_round = 0; jump_round < 10; jump_round++) {
        pid_t child = fork();
        if (child == 0) {
            alarm(10);
            for (int i = 0; i < 20; i++) jump_allocates();
            if (jump_depth() != 0) _exit(41);
            execve("/bin/posix-tty", args, environment);
            say("posix-tty: jump: execve of round %d gave errno %d\n", (int)jump_round, errno);
            _exit(43);
        }
        CHECK(child > 0);
        int status = 0;
        CHECK(waitpid(child, &status, 0) == child);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            say("posix-tty: jump: the child of round %d ended with status %x\n", (int)jump_round, status);
            return 45;
        }
        CHECK(jump_depth() == 0);
        jump_allocates();
    }
    execve("/bin/posix-tty", args, environment);
    return 44;
}

static int jump_row(const char *name, int (*row)(void)) {
    say("posix-tty: jump: %s begins\n", name);
    int note[2];
    CHECK(pipe(note) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        jump_note = note[1];
        int status = row();
        _exit(status);
    }
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child);
    close(note[1]);
    char text[160] = {0};
    if (read(note[0], text, sizeof text - 1) > 0) say("\n%s\n", text);
    close(note[0]);
    say("\nposix-tty: jump: %s: %s %d\n", name,
        WIFSIGNALED(status) ? "signal" : "exit",
        WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status));
    return status != 0;
}

/* Every row runs, then the count of the red ones decides. */
static int sigjump(void) {
    int red = jump_row("control", jump_control);
    red += jump_row("malloc", jump_malloc);
    red += jump_row("stdio", jump_stdio);
    red += jump_row("handler-mallocs", jump_handler_mallocs);
    red += jump_row("handler-forks", jump_handler_forks);
    red += jump_row("signals-in-fork", jump_signals_in_fork);
    red += jump_row("threads-fork-exec", jump_threads_fork_exec);
    CHECK(red == 0);
    say("posix-tty: jump rows ok\n");
    return 0;
}
