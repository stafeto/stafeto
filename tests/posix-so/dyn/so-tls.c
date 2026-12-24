/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* A dynamically linked program with a PT_TLS of its own, aligned above 16:
 * initial and zeroed thread-locals in the main thread, in two threads that
 * live at once, in threads made one after another, in the destructor of a
 * key at the exit of a thread, in the child of fork and its new thread, in a
 * kernel thread that pthread_create did not make, and after vfork and exec.
 * errno, a thread-local of libc.so, lies past the program's block, and
 * dl_iterate_phdr names the two blocks. */
#define _GNU_SOURCE
#include <errno.h>
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define BIG 200

extern int stafeto_probe_native_thread(void (*run)(void *), void *arg, void *stack_top);

static _Alignas(64) _Thread_local int aligned = 0x5a5a;
static _Alignas(64) _Thread_local int zeroed;
static _Thread_local int plain = 7;
static _Thread_local char text[16] = "template";
static _Thread_local long big[BIG];

static pthread_barrier_t both;
static pthread_key_t key;
static volatile int bad;
/* One mark for each of the two threads that set the key. */
static volatile int destroyed[2];

static void check(const char *who, const char *what, int good) {
    if (!good) {
        printf("so-tls: %s: %s\n", who, what);
        bad = 1;
    }
}

/* Whether every thread-local of the program has these values. */
static int holds(int a, int z, int p, const char *t, long b) {
    if (aligned != a || zeroed != z || plain != p || strcmp(text, t) != 0) return 0;
    for (int i = 0; i < BIG; i++)
        if (big[i] != b) return 0;
    return 1;
}

static void set(int a, int z, int p, const char *t, long b) {
    aligned = a;
    zeroed = z;
    plain = p;
    strcpy(text, t);
    for (int i = 0; i < BIG; i++) big[i] = b;
}

/* The modules of dl_iterate_phdr: the program is 1 and libc.so 2, and each
 * block of the calling thread holds its own thread-locals. */
struct modules {
    size_t id[2];
    uintptr_t at[2], size[2];
    int count;
};

static int module(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    struct modules *m = data;
    if (m->count == 2) return 1;
    m->id[m->count] = info->dlpi_tls_modid;
    m->at[m->count] = (uintptr_t)info->dlpi_tls_data;
    for (int i = 0; i < info->dlpi_phnum; i++)
        if (info->dlpi_phdr[i].p_type == PT_TLS) m->size[m->count] = info->dlpi_phdr[i].p_memsz;
    m->count++;
    return 0;
}

static int within(const void *p, uintptr_t at, uintptr_t size) {
    return (uintptr_t)p >= at && (uintptr_t)p < at + size;
}

static void blocks(const char *who) {
    struct modules m = {0};
    dl_iterate_phdr(module, &m);
    check(who, "modules 1 and 2", m.count == 2 && m.id[0] == 1 && m.id[1] == 2);
    check(who, "the program's block",
          within(&aligned, m.at[0], m.size[0]) && within(&big[BIG - 1], m.at[0], m.size[0]));
    check(who, "libc.so's block", within(&errno, m.at[1], m.size[1]));
}

/* A new thread's block: the template, the alignment, errno outside it. */
static void fresh(const char *who) {
    check(who, "initial values", holds(0x5a5a, 0, 7, "template", 0));
    check(who, "alignment 64",
          (uintptr_t)&aligned % 64 == 0 && (uintptr_t)&zeroed % 64 == 0 &&
              (uintptr_t)__builtin_thread_pointer() % 64 == 0);
    uintptr_t at = (uintptr_t)&errno;
    check(who, "errno lies past the program's thread-locals",
          at > (uintptr_t)&aligned && at > (uintptr_t)&zeroed && at > (uintptr_t)&plain &&
              at > (uintptr_t)text && at >= (uintptr_t)(big + BIG));
    errno = 0;
    check(who, "errno of a failed call", close(-1) == -1 && errno == EBADF);
    check(who, "errno leaves the program's values", holds(0x5a5a, 0, 7, "template", 0));
    blocks(who);
}

/* The thread's block is still there while its keys are destroyed. */
static void at_exit_of_thread(void *arg) {
    check("destructor", "values of the exiting thread", plain == (int)(intptr_t)arg);
    destroyed[(intptr_t)arg / 100 - 1] = 1;
}

static void *live(void *arg) {
    int n = (int)(intptr_t)arg;
    fresh("thread");
    set(n, n + 1, n + 2, "mine", n + 3);
    errno = n;
    pthread_barrier_wait(&both);
    check("thread", "values of its own", holds(n, n + 1, n + 2, "mine", n + 3) && errno == n);
    pthread_setspecific(key, (void *)(intptr_t)(n + 2));
    return &aligned;
}

static void *short_lived(void *arg) {
    (void)arg;
    fresh("later thread");
    set(-1, -2, -3, "dirty", -4);
    return NULL;
}

static void native(void *arg) {
    fresh("native thread");
    set(11, 12, 13, "native", 14);
    check("native thread", "values of its own", holds(11, 12, 13, "native", 14));
    *(int *)arg += 1;
}

static _Alignas(16) char native_stack[65536];

static void run(void *(*body)(void *)) {
    pthread_t t;
    void *r;
    check("join", "a thread starts and ends",
          pthread_create(&t, NULL, body, NULL) == 0 && pthread_join(t, &r) == 0);
}

int main(int argc, char **argv) {
    /* The program that exec starts again from itself. */
    if (argc > 1 && strcmp(argv[1], "exec") == 0) {
        fresh("after exec");
        return bad;
    }
    fresh("main");
    set(1, 2, 3, "main", 4);
    check("main", "setup",
          pthread_barrier_init(&both, NULL, 2) == 0 &&
              pthread_key_create(&key, at_exit_of_thread) == 0);
    pthread_t t[2];
    void *block[2] = {0};
    for (int i = 0; i < 2; i++)
        if (pthread_create(&t[i], NULL, live, (void *)(intptr_t)(100 * (i + 1)))) return 2;
    for (int i = 0; i < 2; i++)
        if (pthread_join(t[i], &block[i])) return 2;
    check("main", "two threads had blocks of their own",
          block[0] != block[1] && block[0] != (void *)&aligned && block[1] != (void *)&aligned);
    check("main", "both destructors ran", destroyed[0] && destroyed[1]);
    for (int i = 0; i < 40; i++) run(short_lived);
    check("main", "values after the threads", holds(1, 2, 3, "main", 4));

    int ran = 0;
    check("main", "a native thread",
          stafeto_probe_native_thread(native, &ran, native_stack + sizeof native_stack) == 0 &&
              ran == 1);
    check("main", "values after the native thread", holds(1, 2, 3, "main", 4));

    char *again[] = {argv[0], (char *)"exec", NULL};
    int after = -1;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    pid_t replaced = vfork();
#pragma clang diagnostic pop
    if (replaced == 0) {
        execv("/bin/so-tls", again);
        _exit(3);
    }
    check("main", "exec of the child of vfork",
          replaced > 0 && waitpid(replaced, &after, 0) == replaced && WIFEXITED(after) &&
              WEXITSTATUS(after) == 0);
    check("main", "values after vfork", holds(1, 2, 3, "main", 4));

    pid_t child = fork();
    if (child == 0) {
        check("child", "values of the forking thread", holds(1, 2, 3, "main", 4));
        set(5, 6, 7, "child", 8);
        run(short_lived);
        check("child", "values after its new thread", holds(5, 6, 7, "child", 8));
        _exit(bad);
    }
    int status = -1;
    check("main", "the child of fork", child > 0 && waitpid(child, &status, 0) == child &&
                                           WIFEXITED(status) && WEXITSTATUS(status) == 0);
    check("main", "values after fork", holds(1, 2, 3, "main", 4));
    if (!bad) puts("so-tls: ok");
    return bad;
}
