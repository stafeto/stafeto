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
