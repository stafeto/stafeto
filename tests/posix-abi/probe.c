/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* POSIX through relibc over the Rust POSIX layer: files, metadata,
 * directories, threads, cancellation, keys, once, mutexes, clocks, sleeps,
 * allocation, signals and credentials. Sizes and numbers are those of
 * relibc's headers for AArch64 Linux. */
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <pthread.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/times.h>
#include <unistd.h>
#include <sched.h>
#include <time.h>

extern char **environ;
/* The layer's thread table: 64 places, one of them the main thread's. */
#define THREADS 64

_Static_assert(sizeof(pthread_t) == 8, "pthread ID ABI");
_Static_assert(sizeof(sigset_t) == 8, "signal set ABI");
_Static_assert(sizeof(struct sigaction) == 152, "signal action ABI of musl");
_Static_assert(offsetof(struct sigaction, sa_flags) == 136, "signal flags offset");
_Static_assert(offsetof(struct sigaction, sa_mask) == 8, "signal mask offset");
_Static_assert(sizeof(stack_t) == 24, "signal stack ABI");
_Static_assert(sizeof(mcontext_t) == 4384, "machine context ABI");
_Static_assert(_Alignof(mcontext_t) == 16, "machine context alignment");
_Static_assert(offsetof(mcontext_t, sp) == 256, "stack pointer offset");
_Static_assert(sizeof(ucontext_t) == 4560, "user context ABI");
_Static_assert(offsetof(ucontext_t, uc_sigmask) == 40, "context mask offset");
_Static_assert(offsetof(ucontext_t, uc_mcontext) == 176, "machine context offset");
_Static_assert(sizeof(siginfo_t) == 128, "signal information ABI");
_Static_assert(offsetof(siginfo_t, si_code) == 8, "signal cause offset");
_Static_assert(sizeof(void *) == 8, "pointer ABI");
_Static_assert(sizeof(pid_t) == 4, "signed process identity ABI");
_Static_assert(sizeof(int) == 4 && sizeof(long) == 8, "data model");
_Static_assert(sizeof(size_t) == 8 && sizeof(ssize_t) == 8 && sizeof(off_t) == 8, "file sizes");
_Static_assert(sizeof(struct stat) == 128, "stat of asm-generic");
_Static_assert(offsetof(struct stat, st_size) == 48, "stat size offset");
_Static_assert(offsetof(struct stat, st_atim) == 72, "stat timestamp offset");
_Static_assert(sizeof(struct timespec) == 16, "timespec ABI");
_Static_assert(offsetof(struct dirent, d_name) == 19, "dirent64 name offset");
_Static_assert(O_DIRECTORY == 040000, "arm64 O_DIRECTORY");
_Static_assert(PTHREAD_STACK_MIN == 2048, "minimum stack of musl");

static volatile sig_atomic_t signal_calls;
static volatile sig_atomic_t signal_bad;
static void signal_handler(int sig) {
    sigset_t mask;
    if (sig != SIGUSR1 || pthread_sigmask(-99, NULL, &mask)
            || !sigismember(&mask, SIGUSR1)) signal_bad = 1;
    signal_calls++;
    if (getpid() <= 1 || getppid() != 1) signal_bad = 1;
    errno = 901;
}
static volatile sig_atomic_t info_calls;
static volatile sig_atomic_t info_bad;
static void info_handler(int sig, siginfo_t *info, void *raw) {
    ucontext_t *context = raw;
    sigset_t mask;
    struct sigaction previous;
    if (sig != SIGUSR1 || !info || !context || info->si_signo != sig
            || info->si_code != SI_USER || info->si_pid != getpid() || info->si_uid != getuid() || info->si_errno || info->si_value.sival_ptr
            || context->uc_link || context->uc_sigmask || context->uc_stack.ss_sp
            || context->uc_stack.ss_size || context->uc_stack.ss_flags != SS_DISABLE
            || !context->uc_mcontext.sp || context->uc_mcontext.sp % 16
            || !context->uc_mcontext.pc || context->uc_mcontext.pc % 4
            || pthread_sigmask(-99, NULL, &mask) || !sigismember(&mask, SIGUSR1)
            || sigaction(SIGUSR1, NULL, &previous) || previous.sa_handler != SIG_DFL
            || (previous.sa_flags & SA_SIGINFO)) info_bad = 1;
    info_calls++;
    sigemptyset(&context->uc_sigmask);
    sigaddset(&context->uc_sigmask, SIGUSR2);
    errno = 901;
}
static int signals(void) {
    sigset_t set, old, pending;
    struct sigaction action = { .sa_handler = signal_handler, .sa_mask = 0, .sa_flags = 0, .sa_restorer = 0 }, previous;
    errno = 777;
    if (sigemptyset(&set) || sigaddset(&set, SIGUSR1) || !sigismember(&set, SIGUSR1)
            || sigismember(&set, SIGUSR2) || sigaction(SIGUSR1, &action, &previous)
            || previous.sa_handler != SIG_DFL || errno != 777) return 150;
    if (pthread_sigmask(SIG_BLOCK, &set, &old) || old || raise(SIGUSR1) || raise(SIGUSR1)
            || signal_calls || sigpending(&pending) || pending != set || errno != 777) return 151;
    if (pthread_sigmask(SIG_UNBLOCK, &set, NULL) || signal_calls != 1 || signal_bad || errno != 777) return 152;
    old = 999;
    if (pthread_sigmask(-99, &set, &old) != EINVAL || old != 999) return 153;
    if (sigprocmask(-99, &set, &old) != -1 || errno != EINVAL || old != 999) return 154;
    if (sigaction(SIGKILL, &action, NULL) != -1 || errno != EINVAL) return 155;
    if (signal(SIGUSR1, SIG_IGN) != signal_handler || raise(SIGUSR1) || signal_calls != 1) return 156;
    if (signal(SIGUSR1, SIG_DFL) != SIG_IGN || pthread_kill(pthread_self(), 0)) return 157;
    if (sigfillset(&set) || !sigismember(&set, SIGKILL) || !sigismember(&set, SIGSTOP)) return 158;
    if (pthread_sigmask(SIG_SETMASK, &set, NULL) || pthread_sigmask(-1, NULL, &old)
            || sigismember(&old, SIGKILL) || sigismember(&old, SIGSTOP)) return 159;
    if (sigemptyset(&set) || pthread_sigmask(SIG_SETMASK, &set, NULL)) return 160;
    if (sigaddset(&set, 0) != -1 || errno != EINVAL || set) return 161;
    if (sigaction(SIGUSR1, NULL, &previous) || previous.sa_handler != SIG_DFL) return 163;
    action.sa_flags = (int)SA_RESETHAND;
    if (sigaction(SIGUSR1, &action, NULL) || sigaddset(&set, SIGUSR1)
            || pthread_sigmask(SIG_BLOCK, &set, NULL) || raise(SIGUSR1) || raise(SIGUSR1)) return 164;
    int accepted = 999;
    errno = 777;
    if (sigwait(&set, &accepted) || accepted != SIGUSR1 || errno != 777
            || sigpending(&pending) || pending || signal_calls != 1
            || sigaction(SIGUSR1, NULL, &previous) || previous.sa_handler != signal_handler
            || previous.sa_flags != (int)SA_RESETHAND) return 165;
    // All 64 bits of a set are signals: SIGRTMAX, bit 63, works.
    {
        sigset_t top;
        int got = 0;
        if (sigemptyset(&top) || sigaddset(&top, SIGRTMAX) || pthread_sigmask(SIG_BLOCK, &top, NULL)
                || raise(SIGRTMAX) || sigwait(&top, &got) || got != SIGRTMAX
                || pthread_sigmask(SIG_UNBLOCK, &top, NULL)) return 166;
    }
    siginfo_t info = { .si_signo = 999, .si_code = -999, .si_value.sival_ptr = (void *)UINT64_C(18446744073709551615) };
    if (sigemptyset(&set) || sigaddset(&set, SIGUSR1) || raise(SIGUSR1) || raise(SIGUSR1)) return 170;
    errno = 777;
    if (sigwaitinfo(&set, &info) != SIGUSR1 || errno != 777 || info.si_signo != SIGUSR1
            || info.si_code != SI_USER || info.si_errno || info.si_pid != getpid() || info.si_uid != getuid()
            || sigpending(&pending)
            || pending || signal_calls != 1 || sigaction(SIGUSR1, NULL, &previous)
            || previous.sa_handler != signal_handler || previous.sa_flags != (int)SA_RESETHAND) return 171;
    if (raise(SIGUSR1) || sigwaitinfo(&set, NULL) != SIGUSR1 || errno != 777
            || sigpending(&pending) || pending || signal_calls != 1) return 172;
    if (sigemptyset(&set) || pthread_sigmask(SIG_SETMASK, &set, NULL)
            || signal(SIGUSR1, SIG_DFL) != signal_handler) return 167;
    action.sa_sigaction = info_handler;
    action.sa_flags = (int)(SA_SIGINFO | SA_RESETHAND);
    if (sigaction(SIGUSR1, &action, &previous) || previous.sa_handler != SIG_DFL
            || sigaction(SIGUSR1, NULL, &previous) || previous.sa_sigaction != info_handler
            || previous.sa_flags != (int)(SA_SIGINFO | SA_RESETHAND)) return 173;
    errno = 777;
    if (raise(SIGUSR1) || info_calls != 1 || info_bad || errno != 777
            || pthread_sigmask(-99, NULL, &set) || !sigismember(&set, SIGUSR2)
            || sigismember(&set, SIGUSR1)) return 174;
    if (sigemptyset(&set) || pthread_sigmask(SIG_SETMASK, &set, NULL)) return 175;
    if (sigaddset(&set, SIGUSR1) || pthread_sigmask(SIG_BLOCK, &set, NULL)) return 176;
    struct timespec timeout = { .tv_sec = 0, .tv_nsec = 0 };
    info.si_code = -999;
    info.si_value.sival_ptr = (void *)UINT64_C(18446744073709551615);
    if (sigtimedwait(&set, &info, &timeout) != -1 || errno != EAGAIN
            || info.si_code != -999 || info.si_value.sival_ptr != (void *)UINT64_C(18446744073709551615)) return 177;
    const struct timespec invalid[] = { { 0, -1 }, { 0, 1000000000 }, { -1, 0 } };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        if (sigtimedwait(&set, &info, &invalid[i]) != -1 || errno != EINVAL
                || info.si_code != -999 || info.si_value.sival_ptr != (void *)UINT64_C(18446744073709551615)) return 178;
        if (raise(SIGUSR1)) return 179;
        errno = 777;
        if (sigtimedwait(&set, &info, &invalid[i]) != SIGUSR1 || errno != 777
                || info.si_signo != SIGUSR1 || info.si_code != SI_USER || info.si_pid != getpid() || sigpending(&pending) || pending) return 180;
        info.si_code = -999;
        info.si_value.sival_ptr = (void *)UINT64_C(18446744073709551615);
    }
    if (raise(SIGUSR1) || sigtimedwait(&set, NULL, &timeout) != SIGUSR1 || errno != 777
            || raise(SIGUSR1) || sigtimedwait(&set, NULL, NULL) != SIGUSR1 || errno != 777) return 181;
    struct timespec before, after;
    timeout.tv_nsec = 2000000;
    if (clock_gettime(CLOCK_MONOTONIC, &before) || sigtimedwait(&set, &info, &timeout) != -1
            || errno != EAGAIN || info.si_code != -999 || clock_gettime(CLOCK_MONOTONIC, &after)
            || (after.tv_sec - before.tv_sec) * INT64_C(1000000000) + after.tv_nsec - before.tv_nsec < timeout.tv_nsec) return 182;
    if (sigemptyset(&set) || pthread_sigmask(SIG_SETMASK, &set, NULL)) return 184;
    return 0;
}

static int same(const char *a, const char *b, size_t count) {
    for (size_t i = 0; i < count; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static int metadata(void) {
    struct stat value, copy;
    errno = 123;
    if (stat("/", &value) || errno != 123 || !S_ISDIR(value.st_mode)
            || (value.st_mode & 07777) != 0555 || value.st_ino != 1
            || value.st_nlink != 4 || value.st_dev != 1 || value.st_uid || value.st_gid) return 40;
    if (stat("motd", &value) || !S_ISREG(value.st_mode) || value.st_ino != 4
            || value.st_size != 14 || value.st_nlink != 1 || value.st_blocks != 1
            || value.st_blksize != 4096 || (value.st_mode & 07777) != 0444) return 41;
    int fd = open("motd", O_RDONLY), alias = dup(fd);
    if (fd < 0 || alias < 0 || fstat(alias, &copy) || copy.st_ino != value.st_ino
            || copy.st_dev != value.st_dev || copy.st_size != value.st_size) return 42;
    if (close(fd) || fstat(alias, &copy) || close(alias)) return 43;
    if (lstat("motd", &copy) || copy.st_ino != value.st_ino) return 44;
    if (fstat(1, &copy) || !S_ISCHR(copy.st_mode) || copy.st_rdev != 1) return 45;
    if (open("motd", O_WRONLY) != -1 || errno != EROFS) return 46;
    value.st_ino = 987;
    if (stat("/missing", &value) != -1 || errno != ENOENT || value.st_ino != 987) return 47;
    if (stat("motd/", &value) != -1 || errno != ENOTDIR) return 48;
    if (fstat(-1, &value) != -1 || errno != EBADF || value.st_ino != 987) return 49;
    fd = open("/tmp/probe", O_RDWR);
    if (fd < 0 || lseek(fd, 10, SEEK_SET) != 10 || write(fd, "x", 1) != 1
            || fstat(fd, &value) || value.st_size != 11 || value.st_ino != 5) return 53;
    if (value.st_mtim.tv_nsec < 0 || value.st_mtim.tv_nsec >= 1000000000
            || value.st_mtim.tv_sec != value.st_ctim.tv_sec
            || value.st_mtim.tv_nsec != value.st_ctim.tv_nsec) return 54;
    if (write(fd, NULL, 0) != 0 || fstat(fd, &copy)
            || copy.st_mtim.tv_sec != value.st_mtim.tv_sec
            || copy.st_mtim.tv_nsec != value.st_mtim.tv_nsec) return 55;
    char byte;
    if (read(fd, &byte, 1) != 0 || fstat(fd, &copy)
            || copy.st_atim.tv_sec < value.st_atim.tv_sec
            || (copy.st_atim.tv_sec == value.st_atim.tv_sec
                && copy.st_atim.tv_nsec < value.st_atim.tv_nsec)) return 56;
    if (close(fd) || fstat(fd, &copy) != -1 || errno != EBADF) return 57;
    return 0;
}

static int directories(void) {
    if (opendir("motd") != NULL || errno != ENOTDIR) return 60;
    if (opendir("/absent") != NULL || errno != ENOENT) return 61;
    DIR *dir = opendir(".");
    if (!dir || dirfd(dir) != 0 || telldir(dir) != 0) return 63;
    struct stat info;
    if (fstat(dirfd(dir), &info) || !S_ISDIR(info.st_mode) || info.st_ino != 2) return 64;
    struct dirent *entry = readdir(dir);
    if (!entry || !same(entry->d_name, ".", 2) || entry->d_ino != 2 || entry->d_type != DT_DIR) return 65;
    long cookie = telldir(dir);
    DIR *other = opendir("/tmp");
    struct dirent *other_entry = readdir(other);
    if (!other || !other_entry || other_entry == entry || other_entry->d_ino != 3
            || entry->d_ino != 2 || !same(entry->d_name, ".", 2) || cookie != 1) return 66;
    entry = readdir(dir);
    if (!entry || !same(entry->d_name, "..", 3) || entry->d_ino != 1) return 67;
    entry = readdir(dir);
    if (!entry || !same(entry->d_name, "motd", 5) || entry->d_ino != 4 || entry->d_type != DT_REG) return 68;
    unsigned accounts = 0;
    for (int i = 0; i < 3; i++) {
        entry = readdir(dir);
        if (!entry || entry->d_type != DT_REG) return 69;
        unsigned account = same(entry->d_name, "group", 6) ? 1
            : same(entry->d_name, "passwd", 7) ? 2
            : same(entry->d_name, "shadow", 7) ? 4 : 0;
        if (!account || (accounts & account) || stat(entry->d_name, &info)
                || !S_ISREG(info.st_mode) || entry->d_ino != info.st_ino) return 69;
        accounts |= account;
    }
    long final_cookie = telldir(dir);
    if (accounts != 7 || final_cookie <= cookie) return 69;
    errno = 123;
    if (readdir(dir) != NULL || errno != 123 || telldir(dir) != final_cookie) return 69;
    seekdir(dir, final_cookie);
    errno = 123;
    if (readdir(dir) != NULL || errno != 123 || telldir(dir) != final_cookie) return 69;
    seekdir(dir, cookie);
    entry = readdir(dir);
    if (!entry || !same(entry->d_name, "..", 3)) return 70;
    rewinddir(dir);
    if (telldir(dir) != 0 || !readdir(dir)) return 71;
    int saved_fd = dirfd(dir), duplicate = dup(saved_fd);
    if (closedir(other) || closedir(dir) || fstat(saved_fd, &info) != -1 || errno != EBADF) return 72;
    if (fstat(duplicate, &info) || !S_ISDIR(info.st_mode)) return 73;
    dir = fdopendir(duplicate);
    if (!dir || dirfd(dir) != duplicate) return 74;
    /* relibc reads ahead by getdents: rewinding starts the directory over. */
    rewinddir(dir);
    entry = readdir(dir);
    if (!entry || entry->d_ino != 2 || !same(entry->d_name, ".", 2) || closedir(dir)) return 75;
    int fd = open("motd", O_RDONLY);
    if (fdopendir(fd) != NULL || errno != ENOTDIR || fstat(fd, &info) || close(fd)) return 76;
    if (fdopendir(-1) != NULL || errno != EBADF) return 77;
    if (open("motd", O_RDONLY | O_DIRECTORY) != -1 || errno != ENOTDIR) return 79;
    fd = open("/", O_RDONLY | O_DIRECTORY);
    if (fd < 0 || (dir = fdopendir(fd)) == NULL || dirfd(dir) != fd || closedir(dir)) return 80;
    /* The file service gives a session 1 072 places, more than the 1 024 numbers
     * of the layer's table: the directories run out at the layer's limit (EMFILE
     * of the process), whatever the service still has. */
    static DIR *held[1100];
    int held_count = 0;
    while (held_count < 1100 && (held[held_count] = opendir("/")) != NULL) held_count++;
    if (held_count < 1000 || held_count > 1024) return 81;
    if (errno != EMFILE || open("motd", O_RDONLY) != -1 || errno != EMFILE) return 82;
    saved_fd = dirfd(held[7]);
    if (closedir(held[7]) || (held[7] = opendir("/tmp")) == NULL || dirfd(held[7]) != saved_fd) return 83;
    for (int i = 0; i < held_count; i++) if (closedir(held[i])) return 84;
    fd = open("motd", O_RDONLY);
    if (fd != 0 || close(fd)) return 85;
    return 0;
}

static int allocations(void) {
    errno = 123;
    unsigned char *p = malloc(37);
    if (!p || (uintptr_t)p % 16 || errno != 123) return 90;
    for (size_t i = 0; i < 37; i++) p[i] = (unsigned char)(i + 1);
    unsigned char *q = realloc(p, 127);
    if (!q) return 91;
    for (size_t i = 0; i < 37; i++) if (q[i] != i + 1) return 92;
    if (realloc(q, SIZE_MAX) != NULL || errno != ENOMEM) return 94;
    if (reallocarray(q, SIZE_MAX, 2) != NULL || errno != ENOMEM) return 95;
    for (size_t i = 0; i < 37; i++) if (q[i] != i + 1) return 96;
    free(q);
    p = calloc(83, 5);
    if (!p) return 98;
    for (size_t i = 0; i < 415; i++) if (p[i]) return 99;
    free(p);
    if (calloc(SIZE_MAX, 2) != NULL || errno != ENOMEM) return 100;
    void *out = NULL;
    if (posix_memalign(&out, 3, 128) != EINVAL) return 105;
    if (posix_memalign(&out, 4096, 300) || (uintptr_t)out % 4096) return 106;
    free(out);
    /* Large blocks come from mmap over the layer's heap and go back on free:
     * eight rounds of 700 KB fit only if they do. */
    for (int round = 0; round < 8; round++) {
        p = calloc(700000, 1);
        if (!p) return 108;
        for (size_t i = 0; i < 700000; i += 4096) if (p[i]) return 109;
        p[699999] = 1;
        free(p);
    }
    p = malloc(64);
    if (!p) return 110;
    p[0] = 77;
    if (malloc(SIZE_MAX / 2) != NULL || errno != ENOMEM || p[0] != 77) return 111;
    free(p);
    return 0;
}

static uint64_t fp_environment(void) {
    uint64_t control, status;
    __asm__ volatile ("mrs %0, fpcr; mrs %1, fpsr" : "=r"(control), "=r"(status));
    return control | (status << 32);
}
static void set_fp_environment(uint64_t environment) {
    uint64_t control = (uint32_t)environment, status = environment >> 32;
    __asm__ volatile ("msr fpcr, %0; msr fpsr, %1" : : "r"(control), "r"(status) : "memory");
}
struct thread_context { pthread_t parent, self; int fd; char byte; int failure; uint64_t floating; pid_t pid, ppid; };

static void *thread_files(void *argument) {
    struct thread_context *context = argument;
    context->self = pthread_self();
    if (!context->self || pthread_equal(context->self, context->parent) || errno != 0) {
        context->failure = 1;
        return NULL;
    }
    if (fp_environment() != context->floating) { context->failure = 4; return NULL; }
    set_fp_environment(0);
    errno = 777;
    if (getpid() != context->pid || getppid() != context->ppid || errno != 777) {
        context->failure = 5;
        return NULL;
    }
    if (read(context->fd, &context->byte, 1) != 1 || context->byte != 's' || errno != 777) {
        context->failure = 2;
        return NULL;
    }
    char *owned = malloc(32);
    if (!owned || errno != 777) { context->failure = 3; return NULL; }
    owned[0] = 'p'; owned[31] = 't';
    return owned;
}

static void *thread_exit_value(void *argument) { pthread_exit(argument); }
static void *thread_return(void *argument) { return argument; }
static void *thread_nested(void *argument) {
    pthread_t child;
    void *value = NULL;
    errno = 777;
    if (pthread_join(pthread_self(), &value) != EDEADLK || value != NULL
            || pthread_create(&child, NULL, thread_exit_value, argument)
            || pthread_join(child, &value) || value != argument || errno != 777) return NULL;
    return value;
}

static int threads(void) {
    pthread_t main_thread = pthread_self(), child = 0;
    pthread_attr_t attr;
    size_t size = 0;
    int state = -1;
    void *value = (void *)(uintptr_t)1234;
    errno = 123;
    if (getpid() <= 1 || getppid() != 1 || getpid() == getppid() || errno != 123) return 199;
    if (!main_thread || !pthread_equal(main_thread, main_thread)
            || pthread_join(main_thread, &value) != EDEADLK
            || value != (void *)(uintptr_t)1234 || errno != 123) return 200;
    if (pthread_attr_init(&attr) || pthread_attr_getstacksize(&attr, &size) || size < PTHREAD_STACK_MIN
            || pthread_attr_getdetachstate(&attr, &state) || state != PTHREAD_CREATE_JOINABLE) return 201;
    if (pthread_attr_setdetachstate(&attr, 123) != EINVAL
            || pthread_attr_setstacksize(&attr, PTHREAD_STACK_MIN)
            || pthread_attr_getstacksize(&attr, &size) || size != PTHREAD_STACK_MIN || errno != 123) return 202;
    uint64_t original_floating = fp_environment();
    // Non-default rounding mode and exception status must be inherited.
    set_fp_environment((1ULL << 22) | (1ULL << 32));
    struct thread_context context = { .parent = main_thread, .fd = open("/etc/motd", O_RDONLY),
        .floating = fp_environment(), .pid = getpid(), .ppid = getppid() };
    if (context.fd < 0 || pthread_create(&child, NULL, thread_files, &context)
            || pthread_join(child, &value) || context.failure || context.self != child
            || !value || ((char *)value)[0] != 'p' || ((char *)value)[31] != 't' || errno != 123
            || fp_environment() != context.floating) return 204;
    set_fp_environment(original_floating);
    free(value);
    char byte;
    if (read(context.fd, &byte, 1) != 1 || byte != 't' || close(context.fd)) return 205;
    /* 200 threads one after another: each place and stack comes back. */
    for (unsigned int i = 0; i < 200; i++) {
        void *expected = (void *)(uintptr_t)(i + 1);
        if (pthread_create(&child, &attr, thread_exit_value, expected)
                || pthread_join(child, &value) || value != expected) return 207;
    }
    if (pthread_create(&child, NULL, thread_nested, &context)
            || pthread_join(child, &value) || value != &context || errno != 123) return 208;
    if (pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED)
            || pthread_create(&child, &attr, thread_return, NULL)) return 209;
    // The witness join lets the detached child finish before testing slot reuse.
    if (pthread_create(&child, NULL, thread_return, &context)
            || pthread_detach(child)) return 211;
    pthread_t witness;
    if (pthread_create(&witness, NULL, thread_return, &context)
            || pthread_join(witness, &value) || value != &context) return 212;
    if (pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_JOINABLE)) return 213;
    pthread_t children[THREADS - 1];
    for (size_t i = 0; i < THREADS - 1; i++) {
        if (pthread_create(&children[i], &attr, thread_return, (void *)(uintptr_t)(i + 1))) return 214;
    }
    child = (pthread_t)987;
    if (pthread_create(&child, &attr, thread_return, NULL) != EAGAIN || child != (pthread_t)987 || errno != 123) return 215;
    for (size_t i = 0; i < THREADS - 1; i++) {
        if (pthread_join(children[i], &value) || value != (void *)(uintptr_t)(i + 1)) return 216;
    }
    if (pthread_create(&child, &attr, thread_return, NULL) || pthread_join(child, NULL)
            || pthread_attr_destroy(&attr) || errno != 123) return 217;
    return 0;
}

struct cancellation_context { int errors, sequence[4], count, survived, fd, output, mode; };
static void cleanup_first(void *argument) {
    struct cancellation_context *context = argument;
    context->sequence[context->count++] = 1;
}
static void cleanup_second(void *argument) {
    struct cancellation_context *context = argument;
    int old = 99;
    context->sequence[context->count++] = 2;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old) || old != PTHREAD_CANCEL_DISABLE) context->errors++;
    pthread_testcancel();
    // Cancellation must stay disabled throughout exit handlers, so this code runs.
    context->survived++;
    void *block = malloc(32);
    if (!block) context->errors++;
    free(block);
}
static void *cancel_pending(void *argument) {
    struct cancellation_context *context = argument;
    int old = 99, type = 99;
    char byte;
    errno = 777;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old) || old != PTHREAD_CANCEL_ENABLE
            || pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, &type) || type != PTHREAD_CANCEL_DEFERRED) context->errors++;
    old = 99; type = 99;
    if (pthread_setcancelstate(123, &old) != EINVAL || old != 99
            || pthread_setcanceltype(123, &type) != EINVAL || type != 99
            || errno != 777) context->errors++;
    pthread_cleanup_push(cleanup_first, context);
    pthread_cleanup_push(cleanup_second, context);
    if (pthread_cancel(pthread_self())) context->errors++;
    pthread_testcancel();
    if (read(context->fd, &byte, 1) != 1 || byte != 's') context->errors++;
    context->survived++;
    if (pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, &old) || old != PTHREAD_CANCEL_DISABLE
            || lseek(context->fd, 0, SEEK_CUR) != 1 || errno != 777) context->errors++;
    // Deferred enabling and lseek are not cancellation points.
    context->survived++;
    if (context->mode == 0) pthread_testcancel();
    if (context->mode == 1) (void)read(context->fd, &byte, 1);
    if (context->mode == 2) (void)write(context->output, "z", 1);
    context->errors++;
    pthread_cleanup_pop(0);
    pthread_cleanup_pop(0);
    return NULL;
}
static void *cleanup_exit(void *argument) {
    struct cancellation_context *context = argument;
    pthread_cleanup_push(cleanup_first, context);
    pthread_cleanup_push(cleanup_first, context);
    pthread_cleanup_pop(0);
    pthread_cleanup_push(cleanup_first, context);
    pthread_cleanup_pop(1);
    pthread_cleanup_push(cleanup_second, context);
    // Explicit exit retains its supplied value even with a pending request.
    if (pthread_cancel(pthread_self())) context->errors++;
    pthread_exit(argument);
    pthread_cleanup_pop(0);
    pthread_cleanup_pop(0);
}
static void *fresh_cancel_state(void *argument) {
    int old = 99, type = 99;
    if (pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, &old) || old != PTHREAD_CANCEL_ENABLE
            || pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, &type) || type != PTHREAD_CANCEL_DEFERRED) return NULL;
    pthread_testcancel();
    return argument;
}
static int cancellation(void) {
    pthread_t child;
    void *value = NULL;
    errno = 123;
    for (int mode = 0; mode < 3; mode++) {
        struct cancellation_context context = { .fd = open("/etc/motd", O_RDONLY),
            .output = open("/tmp/probe", O_RDWR), .mode = mode };
        if (context.fd < 0 || context.output < 0
                || pthread_create(&child, NULL, cancel_pending, &context)
                || pthread_join(child, &value) || value != PTHREAD_CANCELED
                || context.errors || context.count != 2 || context.sequence[0] != 2
                || context.sequence[1] != 1 || context.survived != 3
                || lseek(context.fd, 0, SEEK_CUR) != 1 || lseek(context.output, 0, SEEK_CUR) != 0
                || close(context.fd) || close(context.output) || errno != 123) return 220 + mode;
        if (pthread_create(&child, NULL, fresh_cancel_state, &context)
                || pthread_join(child, &value) || value != &context) return 223;
    }
    struct cancellation_context context = {0};
    if (pthread_create(&child, NULL, cleanup_exit, &context)
            || pthread_join(child, &value) || value != &context || context.errors
            || context.count != 3 || context.sequence[0] != 1 || context.sequence[1] != 2
            || context.sequence[2] != 1 || context.survived != 1 || errno != 123) return 224;
    return 0;
}


_Static_assert(PTHREAD_KEYS_MAX >= _POSIX_THREAD_KEYS_MAX, "minimum key capacity");
_Static_assert(PTHREAD_DESTRUCTOR_ITERATIONS >= _POSIX_THREAD_DESTRUCTOR_ITERATIONS, "minimum destructor iterations");

struct specific_context {
    pthread_key_t key, plain;
    int calls, cleaned, errors, mode;
};
static void specific_cleanup(void *argument) {
    struct specific_context *context = argument;
    if (pthread_getspecific(context->key) != context) context->errors++;
    context->cleaned++;
}
static void specific_destructor(void *argument) {
    struct specific_context *context = argument;
    int old = 99;
    if (pthread_getspecific(context->key) != NULL
            || pthread_getspecific(context->plain) != context
            || context->cleaned != (context->mode == 1 || context->mode == 2)
            || pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old)
            || old != PTHREAD_CANCEL_DISABLE || errno != 777) context->errors++;
    pthread_testcancel();
    pthread_key_t temporary;
    if (pthread_key_create(&temporary, NULL)
            || pthread_getspecific(temporary) != NULL
            || pthread_setspecific(temporary, context)
            || pthread_key_delete(temporary)) context->errors++;
    void *block = malloc(64);
    if (!block) context->errors++;
    free(block);
    context->calls++;
    if (context->mode == 3) {
        if (pthread_key_delete(context->key)
                || pthread_key_create(&context->key, specific_destructor)
                || pthread_getspecific(context->key) != NULL) context->errors++;
        return;
    }
    /* Re-arm even the final pass: the implementation must bound destruction. */
    if (pthread_setspecific(context->key, context)) context->errors++;
}
static void *specific_thread(void *argument) {
    struct specific_context *context = argument;
    errno = 777;
    if (pthread_getspecific(context->key) != NULL || pthread_getspecific(context->plain) != NULL
            || pthread_setspecific(context->key, context)
            || pthread_setspecific(context->plain, context)) context->errors++;
    pthread_cleanup_push(specific_cleanup, context);
    if (context->mode == 1) pthread_exit(context);
    if (context->mode == 2) {
        if (pthread_cancel(pthread_self())
                || pthread_setspecific(context->plain, NULL)
                || pthread_getspecific(context->plain) != NULL
                || pthread_setspecific(context->plain, context)) context->errors++;
        /* The key operations above must return before the cancellation point. */
        pthread_testcancel();
        context->errors++;
    }
    pthread_cleanup_pop(0);
    return context;
}
static int specifics(void) {
    errno = 123;
    enum { KEYS = _POSIX_THREAD_KEYS_MAX };
    pthread_key_t keys[KEYS];
    for (unsigned i = 0; i < KEYS; i++) {
        if (pthread_key_create(&keys[i], NULL) || pthread_getspecific(keys[i]) != NULL) return 230;
    }
    pthread_key_t extra = 987;
    if (pthread_setspecific(keys[0], keys) || pthread_key_delete(keys[0])
            || pthread_key_create(&extra, NULL)
            || pthread_getspecific(extra) != NULL || pthread_key_delete(extra) || errno != 123) return 232;
    for (unsigned i = 1; i < KEYS; i++) {
        if (pthread_key_delete(keys[i])) return 233;
    }
    struct specific_context context = {0};
    if (pthread_key_create(&context.key, specific_destructor)
            || pthread_key_create(&context.plain, NULL)
            || pthread_setspecific(context.key, &extra)) return 234;
    for (int mode = 0; mode < 4; mode++) {
        context.mode = mode;
        context.calls = context.cleaned = context.errors = 0;
        pthread_t thread;
        void *result = NULL;
        if (pthread_create(&thread, NULL, specific_thread, &context)
                || pthread_join(thread, &result)
                || result != (mode == 2 ? PTHREAD_CANCELED : &context)
                || context.calls != (mode == 3 ? 1 : PTHREAD_DESTRUCTOR_ITERATIONS)
                || context.cleaned != (mode == 1 || mode == 2) || context.errors
                || pthread_getspecific(context.key) != (mode == 3 ? NULL : &extra) || errno != 123) return 235 + mode;
    }
    if (pthread_setspecific(context.key, NULL) || pthread_key_delete(context.key)
            || pthread_key_delete(context.plain) || errno != 123) return 238;
    return 0;
}


static pthread_once_t basic_once = PTHREAD_ONCE_INIT;
static pthread_once_t inner_once = PTHREAD_ONCE_INIT;
static pthread_once_t pending_once = PTHREAD_ONCE_INIT;
static pthread_once_t exited_once = PTHREAD_ONCE_INIT;
static int once_calls, inner_calls, pending_calls, exit_calls, once_errors, many_calls;
static pthread_once_t many_once[129] = { PTHREAD_ONCE_INIT };
static void initialize_many(void) { many_calls++; }
static void initialize_inner(void) { inner_calls++; }
static void initialize_basic(void) {
    once_calls++;
    if (pthread_once(&inner_once, initialize_inner)) once_errors++;
    pthread_key_t key;
    if (pthread_key_create(&key, NULL) || pthread_setspecific(key, &once_calls)
            || pthread_getspecific(key) != &once_calls || pthread_key_delete(key)) once_errors++;
    void *block = malloc(64);
    if (!block) once_errors++;
    free(block);
}
static void initialize_pending(void) { pending_calls++; }
static void initialize_exit(void) {
    exit_calls++;
    pthread_exit(&exit_calls);
}
static void initialize_retry(void) { exit_calls++; }
static void *once_pending_thread(void *argument) {
    if (pthread_cancel(pthread_self()) || pthread_once(&pending_once, initialize_pending)
            || pending_calls != 1 || errno != 0) once_errors++;
    /* A pending request survives both initialization and the completed fast path. */
    if (pthread_once(&pending_once, initialize_pending)) once_errors++;
    pthread_testcancel();
    return argument;
}
static void *once_exit_thread(void *argument) {
    (void)argument;
    pthread_once(&exited_once, initialize_exit);
    return NULL;
}
static int once_initialization(void) {
    errno = 123;
    if (pthread_once(&basic_once, initialize_basic) || pthread_once(&basic_once, initialize_basic)
            || pthread_once(&inner_once, initialize_inner) || once_calls != 1 || inner_calls != 1
            || once_errors || errno != 123) return 240;
    for (unsigned i = 0; i < 129; i++) {
        if (pthread_once(&many_once[i], initialize_many)
                || pthread_once(&many_once[i], initialize_many)) return 243;
    }
    if (many_calls != 129) return 243;
    pthread_t thread;
    void *value = NULL;
    if (pthread_create(&thread, NULL, once_pending_thread, NULL) || pthread_join(thread, &value)
            || value != PTHREAD_CANCELED || once_errors || pending_calls != 1
            || pthread_once(&pending_once, initialize_pending) || pending_calls != 1) return 241;
    if (pthread_create(&thread, NULL, once_exit_thread, NULL) || pthread_join(thread, &value)
            || value != &exit_calls || exit_calls != 1
            || pthread_once(&exited_once, initialize_retry) || exit_calls != 2 || errno != 123) return 242;
    return 0;
}

static pthread_mutex_t static_mutex = PTHREAD_MUTEX_INITIALIZER;
static void *foreign_mutex(void *argument) {
    pthread_mutex_t *mutex = argument;
    errno = 777;
    if (pthread_mutex_trylock(mutex) != EBUSY || pthread_mutex_unlock(mutex) != EPERM
            || errno != 777) return (void *)1;
    return NULL;
}
static int mutexes(void) {
    pthread_mutexattr_t attr;
    pthread_mutex_t mutex;
    int kind = 99;
    errno = 123;
    if (pthread_mutexattr_init(&attr) || pthread_mutexattr_gettype(&attr, &kind)
            || kind != PTHREAD_MUTEX_DEFAULT || errno != 123) return 250;
    if (pthread_mutexattr_settype(&attr, 99) != EINVAL
            || pthread_mutexattr_gettype(&attr, &kind) || kind != PTHREAD_MUTEX_DEFAULT) return 251;
    if (pthread_mutex_lock(&static_mutex) || pthread_mutex_trylock(&static_mutex) != EBUSY
            || pthread_mutex_unlock(&static_mutex) || pthread_mutex_destroy(&static_mutex)) return 252;
    if (pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK)
            || pthread_mutex_init(&mutex, &attr) || pthread_mutex_lock(&mutex)
            || pthread_mutex_lock(&mutex) != EDEADLK || pthread_mutex_trylock(&mutex) != EBUSY) return 254;
    pthread_t child;
    void *value = (void *)99;
    if (pthread_create(&child, NULL, foreign_mutex, &mutex) || pthread_join(child, &value)
            || value != NULL || pthread_mutex_unlock(&mutex)
            || pthread_mutex_unlock(&mutex) != EPERM || pthread_mutex_destroy(&mutex)) return 255;
    if (pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE)
            || pthread_mutex_init(&mutex, &attr) || pthread_mutex_lock(&mutex)
            || pthread_mutex_trylock(&mutex) || pthread_mutex_lock(&mutex)
            || pthread_mutex_unlock(&mutex) || pthread_mutex_unlock(&mutex)
            || pthread_mutex_unlock(&mutex) || pthread_mutex_destroy(&mutex)) return 256;
    if (pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_NORMAL)
            || pthread_mutexattr_gettype(&attr, &kind) || kind != PTHREAD_MUTEX_NORMAL
            || pthread_mutex_init(&mutex, &attr) || pthread_mutex_trylock(&mutex)
            || pthread_mutex_unlock(&mutex) || pthread_mutex_destroy(&mutex)
            || pthread_mutexattr_destroy(&attr) || errno != 123) return 257;
    pthread_mutex_t many[129];
    for (unsigned int i = 0; i < 129; ++i) {
        if (pthread_mutex_init(&many[i], NULL) || pthread_mutex_trylock(&many[i])) return 259;
    }
    for (unsigned int i = 0; i < 129; ++i) {
        if (pthread_mutex_unlock(&many[i]) || pthread_mutex_destroy(&many[i])) return 260;
    }
    return errno == 123 ? 0 : 261;
}

static int timed_mutexes(void) {
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    const struct timespec invalid = {0, 1000000000}, past = {0, 0};
    struct timespec soon;
    errno = 123;
    if (pthread_mutex_timedlock(&mutex, &invalid) || errno != 123
            || pthread_mutex_unlock(&mutex) || pthread_mutex_destroy(&mutex)) return 282;
    if (pthread_mutex_init(&mutex, NULL) || pthread_mutex_lock(&mutex)
            || pthread_mutex_timedlock(&mutex, &invalid) != EINVAL
            || pthread_mutex_timedlock(&mutex, &past) != ETIMEDOUT || errno != 123) return 284;
    /* A deadline 20 ms on, on the calendar clock: the futex wait ends by
     * the thread's timer. */
    if (clock_gettime(CLOCK_REALTIME, &soon)) return 283;
    soon.tv_nsec += 20000000;
    if (soon.tv_nsec >= 1000000000) { soon.tv_sec++; soon.tv_nsec -= 1000000000; }
    if (pthread_mutex_timedlock(&mutex, &soon) != ETIMEDOUT
            || pthread_mutex_unlock(&mutex) || pthread_mutex_destroy(&mutex)) return 285;
    pthread_mutexattr_t attr;
    if (pthread_mutexattr_init(&attr) || pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE)
            || pthread_mutex_init(&mutex, &attr) || pthread_mutex_lock(&mutex)
            || pthread_mutex_timedlock(&mutex, &past)
            || pthread_mutex_unlock(&mutex) || pthread_mutex_unlock(&mutex)
            || pthread_mutex_destroy(&mutex) || pthread_mutexattr_destroy(&attr) || errno != 123) return 286;
    return 0;
}

static void *clock_reader(void *expected) {
    struct timespec value;
    errno = 777;
    if (clock_gettime(CLOCK_REALTIME, &value) || errno != 777
            || value.tv_sec < *(time_t *)expected || value.tv_sec > *(time_t *)expected + 1)
        return (void *)1;
    return NULL;
}
static int sleeps(void) {
    struct timespec request = {0, 0};
    struct timespec remaining = {777, 888};
    errno = 123;
    if (nanosleep(&request, 0) || errno != 123) return 287;
    if (nanosleep(&request, &remaining) || errno != 123
        || remaining.tv_sec != 777 || remaining.tv_nsec != 888) return 287;
    if (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &request, &remaining)
        || errno != 123 || remaining.tv_sec != 777 || remaining.tv_nsec != 888) return 288;
    request.tv_nsec = 1000000000;
    if (nanosleep(&request, &remaining) != -1 || errno != EINVAL
        || remaining.tv_sec != 777 || remaining.tv_nsec != 888) return 289;
    errno = 123;
    if (clock_nanosleep(CLOCK_REALTIME, 0, &request, &remaining) != EINVAL
        || errno != 123 || remaining.tv_sec != 777 || remaining.tv_nsec != 888) return 290;
    request.tv_nsec = 0;
    request.tv_sec = -1;
    if (clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &request, &remaining) != EINVAL
        || errno != 123) return 291;
    request.tv_sec = 0;
    if (clock_nanosleep(17, 0, &request, &remaining) != EINVAL
        || clock_nanosleep(CLOCK_MONOTONIC, 2, &request, &remaining) != EINVAL
        || errno != 123) return 292;
    errno = 123;
    if (clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &request, &remaining)
        || errno != 123 || remaining.tv_sec != 777 || remaining.tv_nsec != 888) return 294;
    return 0;
}

static int clocks(void) {
    struct timespec saved, before, after, value = {987, 654}, resolution;
    errno = 123;
    if (clock_getres(CLOCK_REALTIME, NULL) || clock_getres(CLOCK_MONOTONIC, &resolution)
            || errno != 123 || resolution.tv_sec || resolution.tv_nsec < 1
            || resolution.tv_nsec > 20000000 || sizeof(clockid_t) != 4) return 270;
    if (clock_gettime(CLOCK_REALTIME, &saved) || clock_gettime(CLOCK_MONOTONIC, &before)
            || errno != 123 || saved.tv_nsec < 0 || saved.tv_nsec >= 1000000000) return 271;
    if (clock_gettime(99, &value) != -1 || errno != EINVAL || value.tv_sec != 987
            || value.tv_nsec != 654 || clock_getres(99, NULL) != -1 || errno != EINVAL) return 272;
    if (clock_settime(CLOCK_REALTIME, NULL) != -1 || errno != EFAULT) return 273;
    if (clock_settime(CLOCK_MONOTONIC, &value) != -1 || errno != EINVAL) return 274;
    const struct timespec invalid[] = {{-1, 0}, {0, -1}, {0, 1000000000}};
    for (unsigned int i = 0; i < 3; i++)
        if (clock_settime(CLOCK_REALTIME, &invalid[i]) != -1 || errno != EINVAL) return 275;
    value.tv_sec = 20000000000LL; value.tv_nsec = 12345;
    errno = 123;
    if (clock_settime(CLOCK_REALTIME, &value) || errno != 123
            || clock_gettime(CLOCK_REALTIME, &after) || errno != 123
            || after.tv_sec < value.tv_sec - 1 || after.tv_sec > value.tv_sec + 1) return 276;
    pthread_t child;
    time_t expected = value.tv_sec - 1;
    void *result = (void *)99;
    if (pthread_create(&child, NULL, clock_reader, &expected)
            || pthread_join(child, &result) || result) return 277;
    value.tv_sec = 2; value.tv_nsec = 0;
    if (clock_settime(CLOCK_REALTIME, &value) || clock_gettime(CLOCK_REALTIME, &after)
            || after.tv_sec < 1 || after.tv_sec > 3
            || clock_gettime(CLOCK_MONOTONIC, &after) || after.tv_sec < before.tv_sec
            || (after.tv_sec == before.tv_sec && after.tv_nsec < before.tv_nsec)) return 278;
    value.tv_sec = INT64_MAX; value.tv_nsec = 999999999;
    if (clock_settime(CLOCK_REALTIME, &value)) return 279;
    after.tv_sec = 987; after.tv_nsec = 654;
    if (clock_gettime(CLOCK_REALTIME, &after) != -1 || errno != EOVERFLOW
            || after.tv_sec != 987 || after.tv_nsec != 654) return 280;
    if (clock_settime(CLOCK_REALTIME, &saved)) return 281;
    return 0;
}

static int credentials(void) {
    errno = 777;
    if (getuid() || geteuid() || getgid() || getegid() || errno != 777) return 185;
    if (setuid((uid_t)-1) != -1 || errno != EINVAL
            || seteuid((uid_t)-1) != -1 || errno != EINVAL
            || setgid((gid_t)-1) != -1 || errno != EINVAL
            || setegid((gid_t)-1) != -1 || errno != EINVAL) return 186;
    errno = 888;
    if (getuid() || geteuid() || getgid() || getegid() || errno != 888) return 187;
    if (setegid(77) || getgid() || getegid() != 77 || errno != 888) return 188;
    if (setgid(33) || getgid() != 33 || getegid() != 33 || errno != 888) return 189;
    if (seteuid(1000) || getuid() || geteuid() != 1000 || errno != 888) return 190;
    if (setgid(0) != -1 || errno != EPERM || getgid() != 33 || getegid() != 33) return 191;
    errno = 999;
    if (setegid(33) || seteuid(0) || getuid() || geteuid() || errno != 999) return 192;
    if (setgid(0) || setegid(0) || getgid() || getegid() || errno != 999) return 193;
    if (setuid(1000) || getuid() != 1000 || geteuid() != 1000 || errno != 999) return 194;
    if (setuid(0) != -1 || errno != EPERM || seteuid(0) != -1 || errno != EPERM
            || getuid() != 1000 || geteuid() != 1000) return 195;
    return 0;
}

/* The part of the CPU time of the process spent in the kernel, which the
 * layer gives apart from the whole (the system time of getrusage and times):
 * a loop with no call grows the user time, a loop of calls the system time. */
extern long stafeto_cpu_system_ns(int who);
extern int stafeto_cpu_split_ns(int who, unsigned long long *user, unsigned long long *system);

static long long monotonic_ns(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    return (long long)now.tv_sec * 1000000000LL + now.tv_nsec;
}

/* Writes "text value\n" to the console, for a probe that is about to fail. */
static void note(const char *text, long long value) {
    char line[96];
    size_t n = 0;
    while (*text && n < 60) line[n++] = *text++;
    line[n++] = ' ';
    char digits[24];
    size_t d = 0;
    unsigned long long magnitude = value < 0 ? 0ULL - (unsigned long long)value : (unsigned long long)value;
    do digits[d++] = (char)('0' + magnitude % 10); while ((magnitude /= 10) != 0);
    if (value < 0) line[n++] = '-';
    while (d) line[n++] = digits[--d];
    line[n++] = '\n';
    (void)!write(1, line, n);
}

/* A host that is busy stalls the guest, and a stall inside the kernel (the
 * interrupt of the timer, a call) is counted as system time; the handler of
 * the timer also takes as many nanoseconds more as the host makes the guest
 * slower. A split probe therefore runs pairs of a loop with no call and a
 * loop of calls, back to back so that both see the same host, and the
 * verdict is the first pair in which both loops show what the probe asks
 * for (at most SPLIT_PAIRS). A kernel that counts the time wrong fails every
 * pair; a stall spoils some. */
#define SPLIT_PAIRS 12

/* A loop of calls that enter the kernel and return to the same thread with
 * no switch: clock_gettime of the CPU-time clock of the thread is one
 * kernel call (THREAD_STATE) that neither blocks nor reschedules. Its whole
 * way in the kernel is the thread's system time. A sched_yield ends the
 * stint where the scheduler decides, and the switch after it is the
 * system's: a loop of yields shows too little to hold to the bounds. */
static void thread_clock_call(void) {
    struct timespec t;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
}

static int cpu_split(void) {
    long long thread0 = stafeto_cpu_system_ns(1);
    long long thread2 = 0, system2 = 0, call_system = 0;
    long long spin_elapsed = 0, spin_user = 0, spin_system = 0, calls_elapsed = 0;
    int shown = 0;
    for (int pair = 0; pair < SPLIT_PAIRS && !shown; pair++) {
        /* 20 ms at EL0: the counter is read at EL0, so no call enters the
         * kernel, and the interrupts of the timer are all that the loop
         * gets in the kernel. Each reading is one call: the user and the
         * system time of two calls drift apart by what the kernel counts
         * between them. */
        unsigned long long user0, system0, user1, system1;
        if (stafeto_cpu_split_ns(0, &user0, &system0) || thread0 < 0) return 296;
        long long began = monotonic_ns();
        while (monotonic_ns() - began < 20000000LL) {}
        spin_elapsed = monotonic_ns() - began;
        if (stafeto_cpu_split_ns(0, &user1, &system1)) return 297;
        spin_user = (long long)(user1 - user0);
        spin_system = (long long)(system1 - system0);
        /* 20 ms of calls into the kernel. The entry and the return of a call
         * count as the program's time, and on a slow host most of a call is
         * that: the loop of calls shows only that the system time grows with
         * the calls, per nanosecond that each loop ran. */
        began = monotonic_ns();
        while (monotonic_ns() - began < 20000000LL) thread_clock_call();
        calls_elapsed = monotonic_ns() - began;
        /* The thread first: the window of the process holds the window of
         * the thread, as in usage_split. */
        thread2 = stafeto_cpu_system_ns(1);
        system2 = stafeto_cpu_system_ns(0);
        call_system = system2 - (long long)system1;
        shown = spin_user >= 10000000LL && spin_system <= spin_user / 8
            && system2 >= 0 && call_system >= 1000000LL
            && call_system * spin_elapsed >= 20 * spin_system * calls_elapsed
            && thread2 >= thread0 + call_system / 2 && thread2 <= system2;
    }
    if (!shown) {
        note("cpu_split: spin ns", spin_elapsed);
        note("cpu_split: spin user ns", spin_user);
        note("cpu_split: spin system ns", spin_system);
        note("cpu_split: calls ns", calls_elapsed);
        note("cpu_split: calls system ns", call_system);
        note("cpu_split: thread system ns", thread2 - thread0);
        if (spin_user < 10000000LL || spin_system > spin_user / 8) return 297;
        return call_system * spin_elapsed < 20 * spin_system * calls_elapsed ? 298 : 299;
    }
    /* Children that were waited for: none yet, and the call is whole. */
    long long children = stafeto_cpu_system_ns(-1);
    if (children < 0 || stafeto_cpu_system_ns(7) != -EINVAL) return 300;
    return 0;
}

/* getrusage (self, thread, children) and times read the same split: a loop
 * with no call grows ru_utime and tms_utime, a loop of calls grows ru_stime
 * and tms_stime. */
static long long microseconds(struct timeval t) {
    return (long long)t.tv_sec * 1000000LL + t.tv_usec;
}

/* Spins for `nanoseconds` and gives the time that passed, a little more
 * (more still when the host stalls the guest). */
static long long spin_user(long long nanoseconds) {
    long long began = monotonic_ns();
    while (monotonic_ns() - began < nanoseconds) {}
    return monotonic_ns() - began;
}

static long long spin_calls(long long nanoseconds) {
    long long began = monotonic_ns();
    while (monotonic_ns() - began < nanoseconds) thread_clock_call();
    return monotonic_ns() - began;
}

static int usage_split(void) {
    struct rusage self0, self1, self2, thread0, thread1, thread2, children;
    long long spin_ns = 0, system_self = 0, calls_ns = 0, calls_self = 0, calls_thread = 0;
    int clean = 0, shown = 0;
    for (int pair = 0; pair < SPLIT_PAIRS && !shown; pair++) {
        /* The loop with no call: the interrupts of the timer are all that
         * it gets in the kernel. */
        if (getrusage(RUSAGE_SELF, &self0) || getrusage(RUSAGE_THREAD, &thread0)) return 301;
        spin_ns = spin_user(20000000LL);
        if (getrusage(RUSAGE_SELF, &self1) || getrusage(RUSAGE_THREAD, &thread1)) return 301;
        long long user_self = microseconds(self1.ru_utime) - microseconds(self0.ru_utime);
        long long user_thread = microseconds(thread1.ru_utime) - microseconds(thread0.ru_utime);
        system_self = microseconds(self1.ru_stime) - microseconds(self0.ru_stime);
        long long system_thread = microseconds(thread1.ru_stime) - microseconds(thread0.ru_stime);
        clean = user_self >= 10000 && user_thread >= 10000
            && system_self <= user_self / 8 && system_thread <= user_thread / 8;
        /* The loop of calls grows the system time 20 times as fast as the
         * loop with no call, per nanosecond that each of them ran. The
         * thread is read before the process after the loop, and after it
         * before: the window of the process holds the window of the thread,
         * so that a host that stalls the guest between two reads cannot put
         * the time of the thread above the time of the process. */
        calls_ns = spin_calls(20000000LL);
        if (getrusage(RUSAGE_THREAD, &thread2) || getrusage(RUSAGE_SELF, &self2)) return 301;
        calls_self = microseconds(self2.ru_stime) - microseconds(self1.ru_stime);
        calls_thread = microseconds(thread2.ru_stime) - microseconds(thread1.ru_stime);
        shown = clean && calls_self >= 1000
            && calls_self * spin_ns >= 20 * system_self * calls_ns
            && calls_thread >= 500 && calls_thread <= calls_self;
    }
    if (!shown) {
        note("usage_split: spin ns", spin_ns);
        note("usage_split: spin system us", system_self);
        note("usage_split: calls ns", calls_ns);
        note("usage_split: calls system us", calls_self);
        note("usage_split: calls thread system us", calls_thread);
        if (!clean) return 303;
        if (calls_self < 1000 || calls_self * spin_ns < 20 * system_self * calls_ns) return 304;
        return 305;
    }
    if (getrusage(RUSAGE_CHILDREN, &children) || microseconds(children.ru_utime) < 0
            || microseconds(children.ru_stime) < 0) return 306;
    if (getrusage(77, &children) != -1 || errno != EINVAL) return 307;
    /* A tick of times is 10 ms: wait for one tick of each kind. */
    struct tms before, after;
    if (times(&before) == (clock_t)-1) return 308;
    long long began = monotonic_ns();
    do {
        spin_user(2000000LL);
        if (times(&after) == (clock_t)-1) return 308;
    } while (after.tms_utime == before.tms_utime && monotonic_ns() - began < 1000000000LL);
    if (after.tms_utime <= before.tms_utime) {
        note("times: utime before", before.tms_utime);
        note("times: utime after", after.tms_utime);
        note("times: ns waited", monotonic_ns() - began);
        return 309;
    }
    before = after;
    began = monotonic_ns();
    do {
        spin_calls(2000000LL);
        if (times(&after) == (clock_t)-1) return 308;
    } while (after.tms_stime == before.tms_stime && monotonic_ns() - began < 1000000000LL);
    if (after.tms_stime <= before.tms_stime) {
        note("times: stime before", before.tms_stime);
        note("times: stime after", after.tms_stime);
        note("times: ns waited", monotonic_ns() - began);
        return 310;
    }
    if (after.tms_cutime < 0 || after.tms_cstime < 0) return 311;
    return 0;
}

/* Reads of more than one message of the file service (1,016 bytes) go in portions of up to
 * 12 KiB, one step of the service each: the bytes against the pattern written, the position
 * and the end of the file, an appending writer beside, and the atomicity of XSH 2.9.7: a read
 * of a portion sees a write of a message whole or not at all. */
unsigned long long stafeto_probe_file_reads(void);
#define LARGE_SIZE 40000
static unsigned char large_byte(size_t i) { return (unsigned char)((i * 7 + (i >> 8)) & 0xff); }

static int large_same(const unsigned char *bytes, size_t at, size_t count) {
    for (size_t i = 0; i < count; i++) if (bytes[i] != large_byte(at + i)) return 0;
    return 1;
}

struct torn_context { int fd; volatile int stop; volatile int failure; };

/* A write of 1,000 bytes at 504 is one message; its bytes cross the 1,016 of the old cut. */
static void *torn_writer(void *argument) {
    struct torn_context *context = argument;
    unsigned char block[1000];
    for (unsigned int round = 0; !__atomic_load_n(&context->stop, __ATOMIC_ACQUIRE) && round < 20000; round++) {
        memset(block, (int)('a' + round % 26), sizeof block);
        if (pwrite(context->fd, block, sizeof block, 504) != (ssize_t)sizeof block) {
            context->failure = 1;
            break;
        }
    }
    return NULL;
}

static int torn_region(const unsigned char *bytes) {
    for (size_t i = 505; i < 1504; i++) if (bytes[i] != bytes[504]) return 1;
    return 0;
}

static int large_reads(void) {
    static unsigned char pattern[LARGE_SIZE], buffer[LARGE_SIZE + 4096];
    for (size_t i = 0; i < LARGE_SIZE; i++) pattern[i] = large_byte(i);
    int fd = open("/tmp/large", O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return 400;
    size_t done = 0;
    while (done < LARGE_SIZE) {
        ssize_t n = write(fd, pattern + done, LARGE_SIZE - done);
        if (n <= 0) return 401;
        done += (size_t)n;
    }
    if (lseek(fd, 0, SEEK_CUR) != LARGE_SIZE || lseek(fd, 0, SEEK_SET) != 0) return 402;
    /* read: a portion and a few, each filled whole unless the file ends. */
    unsigned long long through = stafeto_probe_file_reads();
    if (read(fd, buffer, 1017) != 1017 || !large_same(buffer, 0, 1017)) return 403;
    /* The read went through a cell of the buffer, not by messages. */
    if (stafeto_probe_file_reads() != through + 1) return 429;
    if (read(fd, buffer, 5000) != 5000 || !large_same(buffer, 1017, 5000)) return 404;
    if (lseek(fd, 0, SEEK_CUR) != 6017) return 405;
    if (read(fd, buffer, 12288) != 12288 || !large_same(buffer, 6017, 12288)) return 406;
    if (read(fd, buffer, 12289) != 12289 || !large_same(buffer, 18305, 12289)) return 407;
    size_t at = 30594;
    if (read(fd, buffer, 20000) != (ssize_t)(LARGE_SIZE - at) || !large_same(buffer, at, LARGE_SIZE - at)) return 408;
    if (read(fd, buffer, 20000) != 0 || read(fd, buffer, 1017) != 0 || lseek(fd, 0, SEEK_CUR) != LARGE_SIZE) return 409;
    /* pread: the position stays; the rest is short at the end; nothing at or past it. */
    through = stafeto_probe_file_reads();
    if (pread(fd, buffer, 1017, 1) != 1017 || !large_same(buffer, 1, 1017)) return 410;
    if (stafeto_probe_file_reads() != through + 1) return 430;
    if (pread(fd, buffer, 12289, 100) != 12289 || !large_same(buffer, 100, 12289)) return 411;
    if (pread(fd, buffer, LARGE_SIZE, 0) != LARGE_SIZE || !large_same(buffer, 0, LARGE_SIZE)) return 412;
    if (pread(fd, buffer, LARGE_SIZE + 4096, 100) != LARGE_SIZE - 100 || !large_same(buffer, 100, LARGE_SIZE - 100)) return 413;
    if (pread(fd, buffer, 3000, LARGE_SIZE - 10) != 10 || !large_same(buffer, LARGE_SIZE - 10, 10)) return 414;
    if (pread(fd, buffer, 3000, LARGE_SIZE) != 0 || pread(fd, buffer, 3000, LARGE_SIZE + 5) != 0) return 415;
    if (lseek(fd, 0, SEEK_CUR) != LARGE_SIZE) return 416;
    /* An appending writer beside: the size grows and the reader sees the new end. */
    int appender = open("/tmp/large", O_WRONLY | O_APPEND);
    if (appender < 0) return 417;
    unsigned char more[100];
    memset(more, 'Z', sizeof more);
    if (write(appender, more, sizeof more) != (ssize_t)sizeof more) return 418;
    if (pread(fd, buffer, 3000, LARGE_SIZE - 10) != 110 || !large_same(buffer, LARGE_SIZE - 10, 10)
            || buffer[10] != 'Z' || buffer[109] != 'Z') return 419;
    if (lseek(fd, LARGE_SIZE - 10, SEEK_SET) != LARGE_SIZE - 10 || read(fd, buffer, 3000) != 110) return 420;
    if (close(appender)) return 421;
    /* Reads of the portion never see half of a message. The writer rewrites 1,000 bytes at
     * 504 with one letter after another while this thread reads 4,096 and 12,288 bytes by
     * pread and by read. */
    struct torn_context context = { .fd = fd };
    int reader = open("/tmp/large", O_RDONLY);
    if (reader < 0) return 422;
    unsigned char first[1000];
    memset(first, 'a', sizeof first);
    if (pwrite(fd, first, sizeof first, 504) != (ssize_t)sizeof first) return 428;
    pthread_t writer;
    if (pthread_create(&writer, NULL, torn_writer, &context)) return 423;
    int torn = 0;
    for (unsigned int round = 0; round < 3000 && !torn && !context.failure; round++) {
        size_t count = (round & 1) ? 12288 : 4096;
        if (pread(reader, buffer, count, 0) != (ssize_t)count) { torn = 2; break; }
        if (torn_region(buffer)) { torn = 1; break; }
        if (lseek(reader, 0, SEEK_SET) != 0 || read(reader, buffer, count) != (ssize_t)count) { torn = 2; break; }
        if (torn_region(buffer)) torn = 1;
    }
    __atomic_store_n(&context.stop, 1, __ATOMIC_RELEASE);
    if (pthread_join(writer, NULL) || context.failure) return 424;
    if (torn == 2) return 425;
    if (torn) return 426;
    if (close(reader) || close(fd) || unlink("/tmp/large")) return 427;
    return 0;
}

static int probe(int argc, char **argv) {
    if (argc != 2 || !argv || argv[2] != NULL || !same(argv[0], "posix-abi-probe", 15)
            || !same(argv[1], "argument", 9) || !environ || environ[0] != NULL) return 1;
    /* errno is relibc's, in the static TLS of this thread: TPIDR_EL0 names
     * a word, the word the TCB, whose first two words are the end of the
     * TLS and its length. */
    char **tcb = *(char ***)__builtin_thread_pointer();
    char *tls_end = tcb[0], *errno_at = (char *)&errno;
    size_t tls_length = (size_t)tcb[1];
    if (!tls_length || errno_at < tls_end - tls_length
            || errno_at + sizeof(int) > tls_end) return 33;
    errno = 123;
    int fd = open("/etc/motd", O_RDONLY | O_CLOEXEC);
    if (fd != 3 || errno != 123) return 2;
    int copy = dup(fd);
    char text[32] = {0};
    if (copy != 4 || read(fd, text, 3) != 3 || !same(text, "sta", 3)) return 3;
    if (read(copy, text, 4) != 4 || !same(text, "feto", 4)) return 4;
    if (close(fd) != 0 || read(copy, text, 7) != 7 || !same(text, " ramfs\n", 7)) return 5;
    if (read(fd, NULL, 0) != -1 || errno != EBADF || close(copy) != 0) return 6;
    if (open("/missing", O_RDONLY) != -1 || errno != ENOENT) return 7;
    if (open("/etc/motd", O_ACCMODE) != -1 || errno != EINVAL) return 9;
    /* The layer takes 512 bytes with the terminator: 511 bytes of path are the most
       (PATH_MAX is 4096, musl's, and pathconf says 512). */
    char too_long[513 + 1];
    too_long[0] = '/';
    for (size_t i = 1; i < sizeof(too_long) - 1; i++) too_long[i] = 'x';
    too_long[512] = 0;
    if (open(too_long, O_RDONLY) != -1 || errno != ENAMETOOLONG) return 10;
    too_long[511] = 0;
    /* Keep this PATH_MAX fixture within NAME_MAX for each component. */
    too_long[255] = '/';
    if (open(too_long, O_RDONLY) != -1 || errno != ENOENT) return 34;
    if (chdir("/etc") != 0 || getcwd(text, sizeof(text)) != text || !same(text, "/etc", 5)) return 11;
    if (getcwd(text, 4) != NULL || errno != ERANGE) return 12;
    fd = open("motd", O_RDONLY);
    if (fd != 3 || lseek(fd, -1, SEEK_END) != 13 || read(fd, text, 1) != 1 || text[0] != '\n') return 13;
    if (lseek(fd, INT64_MAX, SEEK_SET) != INT64_MAX) return 14;
    if (lseek(fd, 1, SEEK_CUR) != -1 || errno != EOVERFLOW || lseek(fd, 0, SEEK_CUR) != INT64_MAX) return 15;
    if (lseek(fd, -1, SEEK_SET) != -1 || errno != EINVAL) return 16;
    if (lseek(fd, 0, 99) != -1 || errno != EINVAL) return 17;
    if (write(fd, NULL, 0) != -1 || errno != EBADF || close(fd) != 0) return 19;
    int saved = dup(STDOUT_FILENO);
    fd = open("/tmp/probe", O_RDWR);
    if (saved != 3 || fd != 4 || dup2(fd, 1) != 1 || close(fd) != 0) return 20;
    if (write(1, "Rust C ABI", 10) != 10 || lseek(1, 0, SEEK_SET) != 0
            || read(1, text, 10) != 10 || !same(text, "Rust C ABI", 10)) return 21;
    if (dup2(-1, 1) != -1 || errno != EBADF || lseek(1, 0, SEEK_CUR) != 10) return 22;
    if (dup2(saved, 1) != 1 || close(saved) != 0) return 25;
    if (lseek(1, 0, SEEK_SET) != -1 || errno != ESPIPE) return 26;
    if (read(1, text, sizeof(text)) != -1 || errno != EBADF) return 27;
    if (read(-1, text, sizeof(text)) != -1 || errno != EBADF) return 28;
    if (close(0) != 0 || open("motd", O_RDONLY) != 0 || read(0, text, 1) != 1 || text[0] != 's') return 30;
    if (close(0) != 0 || close(0) != -1 || errno != EBADF) return 31;
    int metadata_result = metadata();
    if (metadata_result) return metadata_result;
    int directory_result = directories();
    if (directory_result) return directory_result;
    int thread_result = threads();
    if (thread_result) return thread_result;
    int cancellation_result = cancellation();
    if (cancellation_result) return cancellation_result;
    int specific_result = specifics();
    if (specific_result) return specific_result;
    int once_result = once_initialization();
    if (once_result) return once_result;
    int mutex_result = mutexes();
    if (mutex_result) return mutex_result;
    int clock_result = clocks();
    if (clock_result) return clock_result;
    int sleep_result = sleeps();
    if (sleep_result) return sleep_result;
    int timed_result = timed_mutexes();
    if (timed_result) return timed_result;
    int allocation_result = allocations();
    if (allocation_result) return allocation_result;
    int signal_result = signals();
    if (signal_result) return signal_result;
    int credentials_result = credentials();
    if (credentials_result) return credentials_result;
    int split_result = cpu_split();
    if (split_result) return split_result;
    int usage_result = usage_split();
    if (usage_result) return usage_result;
    int large_result = large_reads();
    if (large_result) return large_result;
    const char result[] = "posix-abi-probe: ok\n";
    if (write(1, result, sizeof(result) - 1) != (ssize_t)(sizeof(result) - 1)) return 32;
    return 0;
}

int main(int argc, char **argv) {
    int code = probe(argc, argv);
    /* The exit status keeps 8 bits: say a code of 256 or more whole. */
    if (code > 255) note("posix-abi-probe: failed with code", code);
    return code;
}
