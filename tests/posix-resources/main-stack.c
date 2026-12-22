/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The main stack of a program started from its file (stafeto#1204): 1 MiB, the top 64 KiB with
 * frames at the start and the pages below with frames at the first touch. The rows run as
 * children of /bin/procs-child, which the loader starts, each in a role of its own. Included by
 * resources.c. */

/* From the program's Rust side (src/main.rs): the pages of the main stack, those with frames and
 * the touches of its pages that entered the kernel. */
int stafeto_probe_main_stack(unsigned long long *out);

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
    unsigned long long now[3];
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
    return 99;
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

static void main_stack(void) {
    int before = failures;
    check("main stack: 900 KiB of frames", stack_row("main-stack-deep", 0, 0));
    check("main stack: posix_spawnp under a timer of 1 ms at 512 KiB of frames",
          stack_row("main-stack-spawn", 0, 0));
    check("main stack: running off its end is SIGSEGV", stack_row("main-stack-overflow", 0, SIGSEGV));
    check("main stack: fork at 600 KiB, the child goes 300 KiB deeper", stack_row("main-stack-fork", 0, 0));
    if (failures == before) puts("posix-resources: main stack of 1 MiB ok");
}
