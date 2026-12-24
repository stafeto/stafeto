/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* Dynamically linked programs on libc.so (spec 2, 3.12.3, 3.12.4), started
 * by this static one. The programs are in dyn/: /bin/so-hello and
 * /bin/so-image are good, the /bin/bad-* files are each refused in one way.
 * The result is one line with the bits of the checks that failed. */

#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <time.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int bits;
static char *envp[] = {(char *)"SO_PROBE=1", (char *)"PATH=/bin", NULL};

static void check(int bit, const char *what, int good) {
    if (!good) {
        printf("posix-so: %s failed (errno %d)\n", what, errno);
        bits |= bit;
    }
}

/* A child with its output and input on pipes. */
struct child {
    pid_t pid;
    int out;
    int in;
};

/* Starts `path` with `argv`; the return value of posix_spawn. */
static int start(struct child *c, char *const argv[]) {
    int out[2], in[2];
    c->pid = -1;
    c->out = c->in = -1;
    if (pipe(out) != 0 || pipe(in) != 0) return errno;
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, in[0], 0);
    posix_spawn_file_actions_adddup2(&actions, out[1], 1);
    posix_spawn_file_actions_adddup2(&actions, out[1], 2);
    posix_spawn_file_actions_addclose(&actions, in[0]);
    posix_spawn_file_actions_addclose(&actions, in[1]);
    posix_spawn_file_actions_addclose(&actions, out[0]);
    posix_spawn_file_actions_addclose(&actions, out[1]);
    int error = posix_spawn(&c->pid, argv[0], &actions, NULL, argv, envp);
    posix_spawn_file_actions_destroy(&actions);
    close(in[0]);
    close(out[1]);
    c->out = out[0];
    c->in = in[1];
    return error;
}

/* Reads what the child writes until `stop` (a newline for one line, 0 for the
 * end of its output). */
static size_t slurp(struct child *c, char *buf, size_t size, char stop) {
    size_t have = 0;
    while (have < size - 1) {
        ssize_t n = read(c->out, buf + have, size - 1 - have);
        if (n <= 0) break;
        have += (size_t)n;
        if (stop != 0 && memchr(buf, stop, have) != NULL) break;
    }
    buf[have] = 0;
    return have;
}

/* Closes the child's input, reads the rest of its output and waits; the
 * status, -1 for a failed wait. */
static int finish(struct child *c, char *buf, size_t size) {
    close(c->in);
    size_t have = strlen(buf);
    while (have < size - 1) {
        ssize_t n = read(c->out, buf + have, size - 1 - have);
        if (n <= 0) break;
        have += (size_t)n;
    }
    buf[have] = 0;
    close(c->out);
    int status = 0;
    return waitpid(c->pid, &status, 0) == c->pid ? status : -1;
}

static int exited_with(int status, int code) { return WIFEXITED(status) && WEXITSTATUS(status) == code; }

/* Runs `path` with the arguments to its end; returns the posix_spawn error
 * or the status in `status`. */
static int run(char *const argv[], char *buf, size_t size, int *status) {
    struct child c;
    buf[0] = 0;
    int error = start(&c, argv);
    if (error != 0) {
        /* No process: nothing may have been written. */
        close(c.in);
        size_t n = slurp(&c, buf, size, 0);
        close(c.out);
        if (n != 0) return -1;
        return error;
    }
    *status = finish(&c, buf, size);
    return 0;
}

/* 1: the good program starts, prints and ends with 0. */
static void hello(void) {
    char buf[512];
    int status = -1;
    char *argv[] = {(char *)"/bin/so-hello", NULL};
    int error = run(argv, buf, sizeof buf, &status);
    check(1, "so-hello starts", error == 0 && exited_with(status, 0));
    check(1, "so-hello sees arguments, environment, stdout, errno and the constructors",
          strstr(buf, "so-hello: argc=1 order=123 bits=0\n") != NULL);
    check(1, "the destructor of the program runs after main",
          strstr(buf, "so-hello: argc=1 order=123 bits=0\nso-hello: destructor\n") != NULL);
    if (bits & 1) printf("posix-so: so-hello said: %s", buf);
}

/* 2: two live processes share the objects of libc.so; a third shows at
 * least three mappings of each. */
static void shared(void) {
    struct child c[2];
    char line[2][128];
    char *argv[] = {(char *)"/bin/so-hello", (char *)"wait", NULL};
    int started = 0;
    for (int i = 0; i < 2; i++) {
        if (start(&c[i], argv) != 0) break;
        slurp(&c[i], line[i], sizeof line[i], '\n');
        if (strcmp(line[i], "so-hello: waiting\n") == 0) started++;
    }
    check(2, "two so-hello wait are alive", started == 2);
    if (started == 2) {
        char buf[256];
        int status = -1;
        char *image[] = {(char *)"/bin/so-image", NULL};
        int error = run(image, buf, sizeof buf, &status);
        unsigned long long code = 0, data = 0;
        const char *at = strstr(buf, "code=");
        if (at != NULL) sscanf(at, "code=%llu data=%llu", &code, &data);
        check(2, "so-image runs", error == 0 && exited_with(status, 0));
        check(2, "so-image sees three mappings of the code and of the data of libc.so",
              strstr(buf, "found=11") != NULL && code >= 3 && data >= 3);
        printf("posix-so: so-image says: %s", buf);
    }
    for (int i = 0; i < started; i++) {
        char rest[128];
        if (write(c[i].in, "x", 1) != 1) bits |= 2;
        rest[0] = 0;
        check(2, "so-hello wait ends with 0", exited_with(finish(&c[i], rest, sizeof rest), 0));
    }
}

/* 3: fork and exec from a dynamic program. */
static void fork_and_exec(void) {
    char buf[512];
    int status = -1;
    char *fork_argv[] = {(char *)"/bin/so-hello", (char *)"fork", NULL};
    int error = run(fork_argv, buf, sizeof buf, &status);
    check(4, "so-hello fork", error == 0 && exited_with(status, 0) &&
          strstr(buf, "so-hello: child ok\n") != NULL && strstr(buf, "so-hello: fork ok\n") != NULL);
    char *exec_argv[] = {(char *)"/bin/so-hello", (char *)"exec", NULL};
    error = run(exec_argv, buf, sizeof buf, &status);
    check(8, "so-hello exec", error == 0 && exited_with(status, 0) &&
          strstr(buf, "so-hello: argc=2 order=123 bits=0\n") != NULL);
}

/* 4: each bad program is refused with ENOEXEC and prints nothing. */
static void bad(void) {
    static const char *const names[] = {"bad-interp", "bad-copy", "bad-tls", "bad-tls-size",
                                        "bad-needed",
                                        "bad-symbol", "bad-ifunc", "bad-pie"};
    for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++) {
        char path[64], buf[128];
        int status = -1;
        snprintf(path, sizeof path, "/bin/%s", names[i]);
        char *argv[] = {path, NULL};
        int error = run(argv, buf, sizeof buf, &status);
        if (error != ENOEXEC) printf("posix-so: %s: posix_spawn gave %d, status %d\n", names[i], error, status);
        check(16, "a bad program is refused with ENOEXEC and prints nothing", error == ENOEXEC);
    }
}

/* 5: a set-ID library is refused; without the bits it works again. */
static void set_id(void) {
    char buf[512];
    int status = -1;
    char *argv[] = {(char *)"/bin/so-hello", NULL};
    if (getuid() != 0) {
        printf("posix-so: not root\n");
        bits |= 64;
        return;
    }
    check(64, "chmod 04755 libc.so", chmod("/lib/libc.so", 04755) == 0);
    int error = run(argv, buf, sizeof buf, &status);
    check(64, "so-hello with a set-ID libc.so is refused with ENOEXEC", error == ENOEXEC);
    check(64, "chmod 0755 libc.so", chmod("/lib/libc.so", 0755) == 0);
    error = run(argv, buf, sizeof buf, &status);
    check(64, "so-hello works again", error == 0 && exited_with(status, 0));
}

/* The time from posix_spawn to the main of the child, for a static child (this
 * program in the role "quick") and a dynamic one (so-hello quick), the first
 * run with no live process of the file (cold) and 20 more with one alive
 * (warm). The child writes its counter at main to its output. */
static uint64_t ticks(void) {
    uint64_t value;
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(value)::"memory");
    return value;
}

static uint64_t tick_ns(uint64_t t) {
    uint64_t hz;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(hz));
    return t / hz * 1000000000ULL + t % hz * 1000000000ULL / hz;
}

static uint64_t sample(const char *path, int *bad) {
    char *argv[] = {(char *)path, (char *)"quick", NULL};
    struct child c;
    uint64_t t0 = ticks();
    if (start(&c, argv) != 0) {
        *bad = 1;
        return 0;
    }
    uint64_t at = 0;
    size_t have = 0;
    while (have < sizeof at) {
        ssize_t n = read(c.out, (char *)&at + have, sizeof at - have);
        if (n <= 0) break;
        have += (size_t)n;
    }
    char rest[16] = "";
    int status = finish(&c, rest, sizeof rest);
    if (have != sizeof at || !exited_with(status, 0) || at < t0) {
        *bad = 1;
        return 0;
    }
    return tick_ns(at - t0);
}

static int by_ns(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static void spawn_times(void) {
    static const char *const paths[2] = {"/bin/procs-child", "/bin/so-hello"};
    static const char *const names[2] = {"static", "dynamic"};
    int bad = 0;
    for (int k = 0; k < 2; k++) {
        uint64_t cold = sample(paths[k], &bad);
        struct child holder;
        char *wait_argv[] = {(char *)paths[k], (char *)"wait", NULL};
        char line[64];
        uint64_t warm[20];
        if (start(&holder, wait_argv) != 0) {
            bad = 1;
            continue;
        }
        slurp(&holder, line, sizeof line, '\n');
        for (int i = 0; i < 20; i++) warm[i] = sample(paths[k], &bad);
        qsort(warm, 20, sizeof warm[0], by_ns);
        printf("posix-so: spawn to main, %s: cold %llu ns, warm p50 %llu ns min %llu ns\n", names[k],
               (unsigned long long)cold, (unsigned long long)warm[10], (unsigned long long)warm[0]);
        if (write(holder.in, "x", 1) != 1) bad = 1;
        finish(&holder, line, sizeof line);
    }
    check(128, "the spawn timing runs", !bad);
}

/* The pool of pages the process service has left, from /proc/meminfo (kB);
 * 0 when it cannot be read. */
static long pool_free(void) {
    char text[512];
    int fd = open("/proc/meminfo", O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    if (n <= 0) return 0;
    text[n] = 0;
    const char *at = strstr(text, "MemFree:");
    return at != NULL ? strtol(at + 8, NULL, 10) : 0;
}

/* 8: a libc.so that is replaced by rename gives the next program an object of
 * its own, while a live program keeps the old one; the next one shares again. */
static void rewrite(void) {
    if (getuid() != 0) return;
    struct child holder;
    char line[128], buf[512];
    int status = -1;
    char *wait_argv[] = {(char *)"/bin/so-hello", (char *)"wait", NULL};
    char *image[] = {(char *)"/bin/so-image", NULL};
    int copied = 0;
    if (start(&holder, wait_argv) != 0) {
        bits |= 256;
        return;
    }
    slurp(&holder, line, sizeof line, '\n');
    int from = open("/lib/libc.so", O_RDONLY);
    int to = open("/lib/libc.new", O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (from >= 0 && to >= 0) {
        static char chunk[16384];
        ssize_t n;
        copied = 1;
        while ((n = read(from, chunk, sizeof chunk)) > 0)
            if (write(to, chunk, (size_t)n) != n) copied = 0;
    }
    if (from >= 0) close(from);
    if (to >= 0) close(to);
    check(256, "libc.so is copied", copied);
    check(256, "libc.new is renamed over libc.so", copied && rename("/lib/libc.new", "/lib/libc.so") == 0);
    int error = run(image, buf, sizeof buf, &status);
    check(256, "so-image with a replaced libc.so has an object of its own",
          error == 0 && exited_with(status, 0) && strstr(buf, "code=1 data=1") != NULL);
    char *hello[] = {(char *)"/bin/so-hello", NULL};
    error = run(hello, buf, sizeof buf, &status);
    check(256, "so-hello runs on the new libc.so", error == 0 && exited_with(status, 0));
    if (write(holder.in, "x", 1) != 1) bits |= 256;
    check(256, "the old so-hello wait ends with 0", exited_with(finish(&holder, line, sizeof line), 0));
}

/* 9: a libc.so nobody may execute is EACCES; the same file with 0755 works. */
static void no_exec(void) {
    if (getuid() != 0) return;
    char buf[256];
    int status = -1;
    char *argv[] = {(char *)"/bin/so-hello", NULL};
    check(512, "chmod 0600 libc.so", chmod("/lib/libc.so", 0600) == 0);
    int error = run(argv, buf, sizeof buf, &status);
    check(512, "so-hello with a libc.so without x is refused with EACCES", error == EACCES);
    check(512, "chmod 0755 libc.so", chmod("/lib/libc.so", 0755) == 0);
}

/* 10: a set-ID dynamic program sees AT_SECURE with LD_PRELOAD in its
 * environment; the loader does not read the variable. */
static void secure(void) {
    if (getuid() != 0) return;
    check(1024, "chmod 04755 so-hello", chmod("/bin/so-hello", 04755) == 0);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        char *argv[] = {(char *)"/bin/so-hello", (char *)"secure", NULL};
        char *env[] = {(char *)"LD_PRELOAD=/nonexistent.so", (char *)"PATH=/bin", NULL};
        pid_t child;
        if (setgid(1000) != 0 || setuid(1000) != 0) _exit(2);
        if (posix_spawn(&child, argv[0], NULL, NULL, argv, env) != 0) _exit(3);
        int status = 0;
        waitpid(child, &status, 0);
        /* 40 + 2 * AT_SECURE + 1 for LD_PRELOAD set. */
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 43) printf("posix-so: set-ID so-hello status %#x\n", status);
        _exit(WIFEXITED(status) && WEXITSTATUS(status) == 43 ? 0 : 4);
    }
    int status = 0;
    check(1024, "a set-ID so-hello sees AT_SECURE with LD_PRELOAD set", waitpid(pid, &status, 0) == pid && exited_with(status, 0));
    check(1024, "chmod 0755 so-hello", chmod("/bin/so-hello", 0755) == 0);
}

/* 12: dlopen(NULL), dlsym and dl_iterate_phdr in a dynamic program. */
static void dl(void) {
    char buf[512];
    int status = -1;
    char *argv[] = {(char *)"/bin/so-hello", (char *)"dl", NULL};
    int error = run(argv, buf, sizeof buf, &status);
    check(4096, "so-hello dl: dlsym of the global scope and dl_iterate_phdr",
          error == 0 && exited_with(status, 0) &&
              strstr(buf, "so-hello: dl bits=0 modules=2 walk=0\n") != NULL);
    if (bits & 4096) printf("posix-so: so-hello dl said: %s", buf);
}

/* 14: the stack protector in a dynamic program. The canary the program sees is libc.so's and is
 * set; an overflow in a protected function ends the program by SIGABRT, which the parent sees. */
static void stack_protector(void) {
    char buf[512];
    int status = -1;
    char *guard_argv[] = {(char *)"/bin/so-hello", (char *)"guard", NULL};
    int error = run(guard_argv, buf, sizeof buf, &status);
    check(8192, "so-hello sees a canary that is set, with a zero low byte",
          error == 0 && exited_with(status, 0));
    char *smash_argv[] = {(char *)"/bin/so-hello", (char *)"smash", NULL};
    error = run(smash_argv, buf, sizeof buf, &status);
    check(8192, "an overflow in a protected function of so-hello ends it by SIGABRT",
          error == 0 && WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
    check(8192, "the dynamic program says stack smashing detected before it aborts",
          strstr(buf, "stack smashing detected\n") != NULL);
    if (!(bits & 8192))
        printf("posix-so: a stack overflow in a protected function of a dynamic program ended it by SIGABRT\n");
}


/* 15: the stack of the main thread: pthread_getattr_np of a dynamic program names the 1 MiB the
 * loader made, base and size. */
static void main_stack(void) {
    char buf[512];
    int status = -1;
    char *argv[] = {(char *)"/bin/so-hello", (char *)"stack", NULL};
    int error = run(argv, buf, sizeof buf, &status);
    check(16384, "pthread_getattr_np of the main thread of a dynamic program gives its stack",
          error == 0 && exited_with(status, 0));
}

/* A pathname of 4000 bytes under /proc: the library brings it down to the 511 bytes the services
 * take, and the files of /proc are made as for the short name. */
static void long_proc(void) {
    static char name[4096];
    const char *file = "meminfo";
    size_t at = 0;
    memcpy(name, "/proc/", 6);
    at = 6;
    while (at + strlen(file) + 2 <= 4000) { name[at++] = '.'; name[at++] = '/'; }
    memcpy(name + at, file, strlen(file) + 1);
    char buf[64];
    int fd = open(name, O_RDONLY);
    check(4096, "a long pathname under /proc opens", fd >= 0 && read(fd, buf, sizeof buf) > 0);
    if (fd >= 0) close(fd);
    struct stat info;
    errno = 0;
    int short_stat = stat("/proc/meminfo", &info);
    int short_errno = errno;
    errno = 0;
    int long_stat = stat(name, &info);
    int long_errno = errno;
    printf("posix-so: stat of /proc/meminfo gives %d (errno %d), the long name %d (errno %d)\n", short_stat, short_errno, long_stat, long_errno);
    check(4096, "a long pathname under /proc is stat as the short one is", (short_stat == 0) == (long_stat == 0));
    int dirfd = open("/proc", O_RDONLY | O_DIRECTORY);
    char rel[4096];
    at = 0;
    while (at + strlen(file) + 2 <= 3000) { rel[at++] = '.'; rel[at++] = '/'; }
    memcpy(rel + at, file, strlen(file) + 1);
    int short_fd = dirfd >= 0 ? openat(dirfd, "meminfo", O_RDONLY) : -1;
    fd = dirfd >= 0 ? openat(dirfd, rel, O_RDONLY) : -1;
    check(4096, "a long pathname against a descriptor of /proc opens as the short one does", (fd >= 0) == (short_fd >= 0));
    if (short_fd >= 0) close(short_fd);
    if (fd >= 0) close(fd);
    if (dirfd >= 0) close(dirfd);
}

/* 16: dynamic programs with a PT_TLS of their own (C with initial and zeroed
 * values, zeroes alone aligned to a page, Rust with std) start, check their
 * thread-locals in threads and after fork, and end with 0. */
static void thread_locals(void) {
    static const char *const names[] = {"so-tls", "so-tbss", "so-tls-rs"};
    /* A dynamic program that lives through these runs holds the code of
     * libc.so. Without one each program pays those 600 pages from the 832 of
     * this probe's processes, which leaves a second thread no room. */
    struct child holder;
    char line[128];
    char *wait_argv[] = {(char *)"/bin/so-hello", (char *)"wait", NULL};
    int held = start(&holder, wait_argv) == 0;
    check(32768, "a dynamic program holds libc.so", held);
    if (held) slurp(&holder, line, sizeof line, '\n');
    for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++) {
        char path[64], said[64], buf[1024];
        int status = -1;
        snprintf(path, sizeof path, "/bin/%s", names[i]);
        snprintf(said, sizeof said, "%s: ok\n", names[i]);
        char *argv[] = {path, NULL};
        int error = run(argv, buf, sizeof buf, &status);
        int good = error == 0 && exited_with(status, 0) && strstr(buf, said) != NULL;
        check(32768, "a dynamic program with thread-locals runs", good);
        if (!good)
            printf("posix-so: %s failed: posix_spawn %d, status %#x, said: %s\n", names[i], error, status, buf);
        else
            printf("posix-so: %s", buf);
    }
    if (held) {
        /* The holder ends with 0 when it reads its byte. */
        int told = write(holder.in, "x", 1) == 1;
        check(32768, "the holder of libc.so ends", told && exited_with(finish(&holder, line, sizeof line), 0));
    }
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "quick") == 0) {
        uint64_t at = ticks();
        return write(1, &at, sizeof at) == (ssize_t)sizeof at ? 0 : 1;
    }
    if (argc > 1 && strcmp(argv[1], "wait") == 0) {
        char byte;
        printf("posix-so: waiting\n");
        fflush(stdout);
        return read(0, &byte, 1) == 1 ? 0 : 1;
    }
    signal(SIGPIPE, SIG_IGN);
    hello();
    shared();
    fork_and_exec();
    thread_locals();
    long before = pool_free();
    bad();
    nanosleep(&(struct timespec){0, 100000000}, NULL);
    long after = pool_free();
    printf("posix-so: pool %ld kB before the bad programs, %ld kB after\n", before, after);
    check(2048, "the bad programs leak no pages", before == 0 || after + 128 >= before);
    set_id();
    no_exec();
    secure();
    dl();
    stack_protector();
    main_stack();
    rewrite();
    spawn_times();
    long_proc();
    if (bits) {
        printf("posix-so: failed checks, bits %d\n", bits);
        return 1;
    }
    printf("posix-so: dynamic programs on libc.so ok\n");
    return 0;
}
