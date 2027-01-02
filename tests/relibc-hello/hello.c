/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The first C program on relibc over the Rust POSIX layer: stdio with a
 * float, malloc, a file of the RAM file service through fopen and fread,
 * ENOENT, clock_gettime, and errno in the static TLS relibc built. */
#define _GNU_SOURCE
#include <aio.h>
#include <sched.h>
#include <stdatomic.h>
#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <langinfo.h>
#include <locale.h>
#include <complex.h>
#include <sys/select.h>
#include <math.h>
#include <stddef.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

/* The TCB relibc installed: TPIDR_EL0 names a word that holds it; the TCB
 * starts with the end of the static TLS and its length (generic-rt). */
struct tcb {
    char *tls_end;
    size_t tls_len;
};

static int errno_in_tls(void) {
    uintptr_t word;
    __asm__("mrs %0, tpidr_el0" : "=r"(word));
    if (word == 0) return 0;
    const struct tcb *tcb = *(const struct tcb *const *)word;
    const char *at = (const char *)&errno;
    return tcb->tls_len != 0 && at >= tcb->tls_end - tcb->tls_len &&
           at + sizeof errno <= tcb->tls_end;
}

static void *exits_at_once(void *arg) { return arg; }

/* The numbers and structures relibc gives C are those of AArch64 Linux,
 * which the layer's posix-platform writes (its const assertions say the
 * same on the Rust side). */
_Static_assert(sizeof(struct stat) == 128, "struct stat of asm-generic");
_Static_assert(offsetof(struct stat, st_nlink) == 20, "st_nlink");
_Static_assert(offsetof(struct stat, st_size) == 48, "st_size");
_Static_assert(offsetof(struct stat, st_mtim) == 88, "st_mtim");
_Static_assert(O_DIRECTORY == 040000, "O_DIRECTORY of arm64");
_Static_assert(O_NOFOLLOW == 0100000, "O_NOFOLLOW of arm64");
_Static_assert(SIGRTMIN == 35 && SIGRTMAX == 64, "relibc's real-time signals");
_Static_assert(O_CLOEXEC == 02000000, "O_CLOEXEC of Linux");
_Static_assert(F_DUPFD_CLOEXEC == 1030, "F_DUPFD_CLOEXEC of Linux");
_Static_assert(sizeof(struct termios) == 60, "termios of Linux");
_Static_assert(sizeof(sigjmp_buf) == 312, "sigjmp_buf: 39 words, the mask at word 23");

#define CHECK(cond) do { if (!(cond)) { \
    printf("relibc-hello: check failed at line %d: %s (errno %d)\n", __LINE__, #cond, errno); \
    return 20; } } while (0)

/* Directories, metadata, descriptors and anonymous memory. */
static int files(void) {
    DIR *etc = opendir("/etc");
    CHECK(etc != NULL);
    int seen = 0;
    struct dirent *entry;
    while ((entry = readdir(etc)) != NULL) {
        int bit = 0;
        if (strcmp(entry->d_name, ".") == 0) { CHECK(entry->d_type == DT_DIR); bit = 1; }
        else if (strcmp(entry->d_name, "..") == 0) { CHECK(entry->d_type == DT_DIR); bit = 2; }
        else if (strcmp(entry->d_name, "motd") == 0) { CHECK(entry->d_type == DT_REG); bit = 4; }
        else if (strcmp(entry->d_name, "passwd") == 0) { CHECK(entry->d_type == DT_REG); bit = 8; }
        else if (strcmp(entry->d_name, "group") == 0) { CHECK(entry->d_type == DT_REG); bit = 16; }
        else if (strcmp(entry->d_name, "shadow") == 0) { CHECK(entry->d_type == DT_REG); bit = 32; }
        else CHECK(!"an entry /etc does not have");
        CHECK((seen & bit) == 0);
        seen |= bit;
    }
    CHECK(seen == 63);
    rewinddir(etc);
    CHECK(readdir(etc) != NULL);
    CHECK(closedir(etc) == 0);

    struct stat info;
    CHECK(stat("/etc", &info) == 0 && S_ISDIR(info.st_mode));
    CHECK(stat("/etc/motd", &info) == 0 && S_ISREG(info.st_mode) && info.st_size == 14);
    CHECK(stat("/absent", &info) == -1 && errno == ENOENT);
    errno = 0;
    CHECK(open("/etc/motd", O_RDONLY | O_DIRECTORY) == -1 && errno == ENOTDIR);
    int fd = open("/etc/motd", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    CHECK(fstat(fd, &info) == 0 && info.st_size == 14);
    int high = fcntl(fd, F_DUPFD_CLOEXEC, 10);
    CHECK(high >= 10 && (fcntl(high, F_GETFD) & FD_CLOEXEC));
    int copy = dup(fd);
    CHECK(copy >= 0 && copy < 10 && !(fcntl(copy, F_GETFD) & FD_CLOEXEC));
    char text[8] = {0};
    CHECK(pread(high, text, 7, 8) == 6 && strcmp(text, "ramfs\n") == 0);
    CHECK(close(high) == 0 && close(copy) == 0 && close(fd) == 0);
    CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF);

    char cwd[64];
    CHECK(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/") == 0);
    CHECK(chdir("/etc") == 0 && getcwd(cwd, sizeof cwd) && strcmp(cwd, "/etc") == 0);
    CHECK(chdir("/") == 0);
    CHECK(isatty(1));
    struct utsname name;
    CHECK(uname(&name) == 0 && strcmp(name.sysname, "stafeto") == 0);
    struct rlimit limit;
    CHECK(getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur == 1024);

    /* Pages back from an edge and from the middle, which splits the
     * mapping: then each piece left goes alone. */
    long page = 4096;
    char *pages = mmap(NULL, 5 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(pages != MAP_FAILED && pages[4 * page] == 0);
    memset(pages, 'x', 5 * page);
    CHECK(munmap(pages, page) == 0);
    CHECK(munmap(pages + 2 * page, page) == 0);
    CHECK(pages[page] == 'x' && pages[3 * page] == 'x');
    CHECK(munmap(pages + 4 * page, page) == 0);
    CHECK(munmap(pages + 3 * page, page) == 0);
    CHECK(munmap(pages + page, page) == 0);
    /* A range with no mapping left: nothing to do, success (POSIX). */
    CHECK(munmap(pages + page, page) == 0);

    /* The access mode follows the descriptor: a file moved onto standard
     * input is no longer the console's input. F_SETFL takes no change. */
    int input = dup(0), file = open("/etc/motd", O_RDONLY);
    CHECK(input >= 0 && file >= 0 && (fcntl(0, F_GETFL) & O_ACCMODE) == O_RDONLY);
    CHECK(dup2(file, 0) == 0 && (fcntl(0, F_GETFL) & (O_ACCMODE | O_APPEND)) == O_RDONLY);
    CHECK(fcntl(0, F_SETFL, fcntl(0, F_GETFL)) == 0);
    CHECK(fcntl(0, F_SETFL, O_NONBLOCK) == -1 && errno == EINVAL);
    CHECK(dup2(input, 0) == 0 && close(input) == 0 && close(file) == 0);
    /* F_GETFL gives the flags the file was opened with: the access mode and
     * O_APPEND, shared by a duplicate; mkostemp passes O_APPEND on. */
    int appended = open("/tmp/probe-flags", O_WRONLY | O_CREAT | O_APPEND, 0600);
    int readwrite = open("/tmp/probe-flags", O_RDWR);
    CHECK(appended >= 0 && readwrite >= 0);
    CHECK((fcntl(appended, F_GETFL) & (O_ACCMODE | O_APPEND)) == (O_WRONLY | O_APPEND));
    CHECK((fcntl(readwrite, F_GETFL) & (O_ACCMODE | O_APPEND)) == O_RDWR);
    int shared = dup(appended);
    CHECK(shared >= 0 && (fcntl(shared, F_GETFL) & (O_ACCMODE | O_APPEND)) == (O_WRONLY | O_APPEND));
    char temp[] = "/tmp/probe-XXXXXX";
    int made = mkostemp(temp, O_CLOEXEC | O_APPEND);
    CHECK(made >= 0 && (fcntl(made, F_GETFL) & (O_ACCMODE | O_APPEND)) == (O_RDWR | O_APPEND));
    CHECK(unlink(temp) == 0 && close(made) == 0 && close(shared) == 0);
    CHECK(close(appended) == 0 && close(readwrite) == 0 && unlink("/tmp/probe-flags") == 0);

    /* The table holds 1 024 descriptors: numbers up to 1 023 are taken by
     * dup2, dup3 and F_DUPFD (those past 63 lie in pages of the table), and
     * 1 024 is EBADF (EINVAL for the minimum of F_DUPFD). */
    CHECK(dup2(2, 42) == 42 && (fcntl(42, F_GETFL) & O_ACCMODE) == O_WRONLY);
    CHECK(dup3(1, 1023, O_CLOEXEC) == 1023 && fcntl(1023, F_GETFD) == FD_CLOEXEC);
    CHECK(dup2(2, 1024) == -1 && errno == EBADF && dup3(1, 1024, 0) == -1 && errno == EBADF);
    CHECK(fcntl(2, F_DUPFD, 1024) == -1 && errno == EINVAL);
    int far = fcntl(2, F_DUPFD, 50);
    CHECK(far == 50 && close(far) == 0 && close(42) == 0 && close(1023) == 0);
    far = fcntl(2, F_DUPFD, 300);
    CHECK(far == 300 && close(far) == 0);

    /* writev keeps the bytes of the parts before one that fails; a count
     * of parts outside 1 to IOV_MAX is EINVAL. */
    int scratch = open("/tmp/probe", O_RDWR);
    struct iovec parts[2] = {{"ab", 2}, {NULL, 5}};
    CHECK(scratch >= 0 && writev(scratch, parts, 2) == 2);
    CHECK(writev(scratch, parts, 0) == -1 && errno == EINVAL && close(scratch) == 0);

    /* strtod converts a decimal constant whole, whatever its exponent: the
     * digits are not accumulated in floating point, the string past the
     * constant stays, no conversion leaves *endptr at the string, and the
     * range errors say ERANGE. */
    char *end;
    errno = 0;
    CHECK(strtod("1e308", &end) == 1e308 && *end == 0 && errno == 0);
    CHECK(strtod("1.7976931348623157e308x", &end) == 1.7976931348623157e308 && *end == 'x');
    CHECK(strtod("123456789012345678901234567890e-10", &end) == 123456789012345678901234567890e-10);
    CHECK(strtod("0.1", &end) == 0.1 && strtod("2.2250738585072014e-308", &end) == 2.2250738585072014e-308);
    CHECK(strtod("4.9e-324", &end) == 4.9e-324 && strtod("  -.5e1z", &end) == -5.0 && *end == 'z');
    CHECK(strtod("1e", &end) == 1.0 && *end == 'e' && strtod("1.e+", &end) == 1.0 && *end == 'e');
    CHECK(strtod("1e400", &end) > 1e308 && errno == ERANGE && *end == 0);
    errno = 0;
    CHECK(strtod("-1e400", &end) < -1e308 && errno == ERANGE);
    errno = 0;
    CHECK(strtod("1e-400", &end) == 0.0 && errno == ERANGE);
    errno = 0;
    CHECK(strtod("-abc", &end) == 0.0 && strcmp(end, "-abc") == 0 && errno == 0);
    CHECK(strtod("0x1p-1074", &end) == 4.9e-324 && *end == 0);
    CHECK(strtod("0x1.8p3", &end) == 12.0 && strtod("0x1p1000", &end) == 0x1p1000);
    CHECK(strtod("0xg", &end) == 0.0 && strcmp(end, "xg") == 0);
    CHECK(strtof("3.4028234e38", &end) == 3.4028234e38f && strtof("1.17549435e-38", &end) == 1.17549435e-38f);
    CHECK(strtof("16777217", &end) == 16777216.0f && strtof("0.1", &end) == 0.1f);
    /* clog near the unit circle: x*x + y*y - 1 is about 2^-70 here, and the
     * real part -0x1.16ea2fa2cp-72 needs it formed without cancelling (the
     * sum of logl(x) and log1pl(t*t)/2 gave -0x1.16ea2fa2bfcp-72). */
    double complex near_one = CMPLX(0.7071067257624838, 0.7071068366106069);
    CHECK(creal(clog(near_one)) == -0x1.16ea2fa2c0000p-72);
    /* select names more descriptors than a watch takes: a descriptor that is
     * none gives EBADF before EINVAL does. */
    fd_set many;
    FD_ZERO(&many);
    for (int i = 0; i < 41; i++) FD_SET(i, &many);
    struct timeval none = {0, 0};
    errno = 0;
    CHECK(select(41, &many, NULL, NULL, &none) == -1 && errno == EBADF);
    volatile double two = 2.0, ten = 10.0, zero = 0.0;
    /* Two neighbours the cbrt of openlibm had in the wrong order (#1656). */
    volatile double before = 0x1.5c13ab122e36bp+0, after = 0x1.5c13ab122e36cp+0;
    CHECK(cbrt(before) <= cbrt(after) && cbrt(-27.0) == -3.0);
    CHECK(fabs(sqrt(two) - 1.41421356) < 1e-6 && pow(two, ten) == 1024.0 && sin(zero) == 0.0);
    printf("relibc-hello: directories, stat, descriptors, mmap, math\n");
    return 0;
}

/* Streams over memory: an fmemopen stream ends with its buffer (a write
 * past it is short with ENOSPC, a seek past it EINVAL), and the file behind
 * a memory stream does not outlive an exec. */
static int memory_streams(void) {
    char buffer[8];
    memset(buffer, 'x', sizeof buffer);
    FILE *fixed = fmemopen(buffer, sizeof buffer, "w");
    CHECK(fixed != NULL);
    errno = 0;
    CHECK(fwrite("0123456789ab", 1, 12, fixed) == 8 && ferror(fixed) && errno == ENOSPC);
    CHECK(fflush(fixed) == 0);
    CHECK(memcmp(buffer, "01234567", 8) == 0);
    CHECK(fclose(fixed) == 0);

    char update[8] = "abc";
    FILE *seekable = fmemopen(update, sizeof update, "r+");
    CHECK(seekable != NULL);
    errno = 0;
    CHECK(fseek(seekable, 9, SEEK_SET) == -1 && errno == EINVAL);
    CHECK(fseek(seekable, 8, SEEK_SET) == 0 && ftell(seekable) == 8);
    CHECK(fseek(seekable, 2, SEEK_SET) == 0 && fgetc(seekable) == 'c');
    CHECK(fclose(seekable) == 0);

    char *text = NULL;
    size_t length = 0;
    FILE *growing = open_memstream(&text, &length);
    CHECK(growing != NULL && fprintf(growing, "grown %d", 7) > 0 && fflush(growing) == 0);
    CHECK(length == 7 && strcmp(text, "grown 7") == 0);
    errno = 0;
    CHECK(fileno(growing) == -1 && errno == EBADF); /* it has no descriptor */
    CHECK(fclose(growing) == 0);
    free(text);
    printf("relibc-hello: memory streams: short write ENOSPC, seek EINVAL, no descriptor\n");
    return 0;
}

static volatile int aio_told;
static void aio_tell(union sigval value) { aio_told = (int)(intptr_t)value.sival_ptr; }

static atomic_int aio_notices;
static void aio_count(union sigval value) {
    (void)value;
    atomic_fetch_add(&aio_notices, 1);
}

/* Waits up to 2 s for the notices of `count` requests. */
static int wait_notices(int count) {
    for (int i = 0; i < 2000 && atomic_load(&aio_notices) < count; i++) {
        struct timespec nap = {0, 1000000};
        nanosleep(&nap, NULL);
    }
    int came = atomic_load(&aio_notices);
    if (came != count)
        printf("relibc-hello: %d of %d notices came\n", came, count);
    return came == count;
}

#define AIO_QUEUED 100
#define AIO_TOLD 12 /* on one CPU the threads of 16 notices fill the quota of the program */
struct aio_watch {
    int fd;
    struct aiocb *first, *last;
    int answer, error;
};

/* Waits for the end of the first cancelled request and asks for the last one at once. */
static void *aio_watcher(void *arg) {
    struct aio_watch *watch = arg;
    while (aio_error(watch->first) == EINPROGRESS)
        sched_yield();
    watch->answer = aio_cancel(watch->fd, watch->last);
    watch->error = aio_error(watch->last);
    return NULL;
}

static int wait_aio(struct aiocb *cb) {
    for (int i = 0; i < 2000 && aio_error(cb) == EINPROGRESS; i++) {
        struct timespec nap = {0, 1000000};
        nanosleep(&nap, NULL);
    }
    return aio_error(cb);
}

/* aio_cancel of a whole descriptor ends its queued requests in one step: a second
 * thread that sees one of them cancelled finds the last one cancelled too. The last
 * AIO_TOLD have notices, each of which makes a thread. Eight rounds count; one whose
 * requests ran before they were cancelled shows nothing and is done again. */
static int cancel_in_one_step(int fd, void *bytes, size_t size) {
    static struct aiocb queued[AIO_QUEUED];
    int rounds = 0;
    for (int tries = 0; tries < 40 && rounds < 8; tries++) {
        atomic_store(&aio_notices, 0);
        memset(queued, 0, sizeof queued);
        for (int i = 0; i < AIO_QUEUED; i++) {
            queued[i].aio_fildes = fd;
            queued[i].aio_buf = bytes;
            queued[i].aio_nbytes = size;
            queued[i].aio_sigevent.sigev_notify = SIGEV_NONE;
            if (i >= AIO_QUEUED - AIO_TOLD) {
                queued[i].aio_sigevent.sigev_notify = SIGEV_THREAD;
                queued[i].aio_sigevent.sigev_notify_function = aio_count;
            }
            CHECK(aio_write(&queued[i]) == 0);
        }
        struct aio_watch watch = {fd, &queued[AIO_QUEUED - AIO_TOLD], &queued[AIO_QUEUED - 1], -1, -1};
        pthread_t watcher;
        CHECK(pthread_create(&watcher, NULL, aio_watcher, &watch) == 0);
        sched_yield();
        CHECK(aio_cancel(fd, NULL) != -1);
        CHECK(pthread_join(watcher, NULL) == 0);
        CHECK(wait_notices(AIO_TOLD));
        int shown = aio_error(watch.first) == ECANCELED;
        if (shown && (watch.answer != AIO_ALLDONE || watch.error != ECANCELED))
            printf("relibc-hello: the last of a cancelled queue: aio_cancel %d, aio_error %d\n", watch.answer,
                   watch.error);
        CHECK(!shown || (watch.answer == AIO_ALLDONE && watch.error == ECANCELED));
        for (int i = 0; i < AIO_QUEUED; i++) {
            int error = wait_aio(&queued[i]);
            CHECK(error == 0 || error == ECANCELED);
            CHECK(aio_return(&queued[i]) == (error == 0 ? (ssize_t)size : -1));
        }
        rounds += shown;
    }
    CHECK(rounds == 8);
    return 0;
}

/* Reads and writes of a file take all that is asked, whatever the size of
 * a message of the file service; O_SYNC opens; aio runs on threads. */
static int long_transfers_and_aio(void) {
    static unsigned char pattern[6000], back[6000];
    for (int i = 0; i < 6000; i++) pattern[i] = (unsigned char)(i * 7 + (i >> 8));
    int fd = open("/tmp-long", O_RDWR | O_CREAT | O_TRUNC | O_SYNC, 0600);
    CHECK(fd >= 0);
    CHECK(write(fd, pattern, 3000) == 3000);
    CHECK(pwrite(fd, pattern + 3000, 3000, 3000) == 3000);
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(read(fd, back, 6000) == 6000 && memcmp(back, pattern, 6000) == 0);
    memset(back, 0, sizeof back);
    CHECK(pread(fd, back, 5000, 500) == 5000 && memcmp(back, pattern + 500, 5000) == 0);
    CHECK(read(fd, back, 10) == 0);

#if !defined(_POSIX_ASYNCHRONOUS_IO) || _POSIX_ASYNCHRONOUS_IO < 200112L
    CHECK(!"_POSIX_ASYNCHRONOUS_IO is claimed");
#endif
    CHECK(sysconf(_SC_ASYNCHRONOUS_IO) == _POSIX_ASYNCHRONOUS_IO);
    CHECK(sysconf(_SC_AIO_MAX) == 128 && sysconf(_SC_AIO_LISTIO_MAX) == 128);

    struct aiocb fresh;
    memset(&fresh, 0, sizeof fresh);
    CHECK(aio_error(&fresh) == EINVAL);
    errno = 0;
    CHECK(aio_return(&fresh) == -1 && errno == EINVAL);

    struct aiocb cb;
    memset(&cb, 0, sizeof cb);
    cb.aio_fildes = fd;
    cb.aio_buf = pattern;
    cb.aio_nbytes = 2500;
    cb.aio_offset = 6000;
    cb.aio_sigevent.sigev_notify = SIGEV_THREAD;
    cb.aio_sigevent.sigev_notify_function = aio_tell;
    cb.aio_sigevent.sigev_value.sival_ptr = (void *)(intptr_t)42;
    CHECK(aio_write(&cb) == 0);
    CHECK(wait_aio(&cb) == 0);
    CHECK(aio_return(&cb) == 2500);
    errno = 0;
    CHECK(aio_return(&cb) == -1 && errno == EINVAL && aio_error(&cb) == EINVAL);
    for (int i = 0; i < 2000 && aio_told == 0; i++) {
        struct timespec nap = {0, 1000000};
        nanosleep(&nap, NULL);
    }
    CHECK(aio_told == 42);
    CHECK(aio_cancel(fd, &cb) == AIO_ALLDONE && aio_cancel(fd, NULL) == AIO_ALLDONE);
    /* A request that aio_error calls ended is no longer one that runs, also
     * while the thread of its notice is being made: no wait between the two
     * calls. On several CPUs this loop meets that moment. Each round waits for
     * its notice, so the threads of the notices do not pile up. */
    atomic_store(&aio_notices, 0);
    cb.aio_sigevent.sigev_notify_function = aio_count;
    for (int i = 0; i < 64; i++) {
        CHECK(aio_write(&cb) == 0);
        while (aio_error(&cb) == EINPROGRESS)
            sched_yield();
        int all = aio_cancel(fd, NULL);
        int one = aio_cancel(fd, &cb);
        if (all != AIO_ALLDONE || one != AIO_ALLDONE)
            printf("relibc-hello: round %d: aio_cancel after the end: %d for all, %d for the one\n", i, all, one);
        CHECK(all == AIO_ALLDONE && one == AIO_ALLDONE);
        CHECK(aio_return(&cb) == 2500);
        CHECK(wait_notices(i + 1));
    }
    int step = cancel_in_one_step(fd, pattern, sizeof pattern);
    if (step != 0)
        return step;

    memset(back, 0, sizeof back);
    struct aiocb rd;
    memset(&rd, 0, sizeof rd);
    rd.aio_fildes = fd;
    rd.aio_buf = back;
    rd.aio_nbytes = 2500;
    rd.aio_offset = 6000;
    CHECK(aio_read(&rd) == 0 && wait_aio(&rd) == 0 && aio_return(&rd) == 2500);
    CHECK(memcmp(back, pattern, 2500) == 0);

    /* A bad descriptor is the error of the request, not of the call. */
    struct aiocb bad;
    memset(&bad, 0, sizeof bad);
    bad.aio_fildes = -1;
    bad.aio_buf = back;
    bad.aio_nbytes = 1;
    CHECK(aio_read(&bad) == 0 && wait_aio(&bad) == EBADF && aio_return(&bad) == -1);
    CHECK(aio_fsync(O_SYNC, &bad) == -1 && errno == EBADF);

    /* A list that waits: a write then a read of the bytes, in order. */
    struct aiocb w2, r2;
    memset(&w2, 0, sizeof w2);
    memset(&r2, 0, sizeof r2);
    unsigned char out[16] = "list of two....", in[16] = {0};
    w2.aio_fildes = fd; w2.aio_buf = out; w2.aio_nbytes = 16; w2.aio_offset = 9000;
    w2.aio_lio_opcode = LIO_WRITE;
    r2.aio_fildes = fd; r2.aio_buf = in; r2.aio_nbytes = 16; r2.aio_offset = 9000;
    r2.aio_lio_opcode = LIO_READ;
    struct aiocb *many_list[1] = {&w2};
    errno = 0;
    CHECK(lio_listio(LIO_NOWAIT, many_list, (int)sysconf(_SC_AIO_LISTIO_MAX) + 1, NULL) == -1
          && errno == EINVAL);
    struct aiocb *list[2] = {&w2, &r2};
    CHECK(lio_listio(LIO_WAIT, list, 2, NULL) == 0);
    CHECK(aio_return(&w2) == 16 && aio_return(&r2) == 16 && memcmp(in, out, 16) == 0);

    /* Requests queued for one descriptor end with a result or ECANCELED. */
    struct aiocb many[8];
    for (int i = 0; i < 8; i++) {
        memset(&many[i], 0, sizeof many[i]);
        many[i].aio_fildes = fd; many[i].aio_buf = pattern; many[i].aio_nbytes = 2000;
        many[i].aio_offset = 10000 + 2000 * i;
        CHECK(aio_write(&many[i]) == 0);
    }
    int cancelled = aio_cancel(fd, NULL);
    CHECK(cancelled == AIO_CANCELED || cancelled == AIO_NOTCANCELED || cancelled == AIO_ALLDONE);
    for (int i = 0; i < 8; i++) {
        int err = wait_aio(&many[i]);
        CHECK(err == 0 || err == ECANCELED);
        CHECK(aio_return(&many[i]) == (err == 0 ? 2000 : -1));
    }
    /* A wait for a request ends when it does, and a wait that nothing ends
     * times out with EAGAIN. */
    CHECK(aio_write(&many[0]) == 0);
    const struct aiocb *wait_list[2] = {NULL, &many[0]};
    CHECK(aio_suspend(wait_list, 2, NULL) == 0 && aio_error(&many[0]) == 0);
    CHECK(aio_return(&many[0]) == 2000);
    struct aiocb idle;
    memset(&idle, 0, sizeof idle);
    const struct aiocb *idle_list[1] = {&idle};
    struct timespec shortly = {0, 20000000};
    errno = 0;
    CHECK(aio_suspend(idle_list, 1, &shortly) == -1 && errno == EAGAIN);
    CHECK(close(fd) == 0 && unlink("/tmp-long") == 0);
    printf("relibc-hello: long transfers, O_SYNC, aio on threads\n");
    return 0;
}

static volatile int timer_fired;
static volatile int timer_value;
static void timer_tell(union sigval value) {
    timer_value = (int)(intptr_t)value.sival_ptr;
    timer_fired++;
}

static int wait_fired(int count) {
    for (int i = 0; i < 3000 && timer_fired < count; i++) {
        struct timespec nap = {0, 1000000};
        nanosleep(&nap, NULL);
    }
    return timer_fired >= count;
}

/* A timer whose notice is a function in a thread: it fires at its period,
 * stops when disarmed, and takes an absolute time. */
static int thread_timers(void) {
    struct sigevent event;
    memset(&event, 0, sizeof event);
    event.sigev_notify = SIGEV_THREAD;
    event.sigev_notify_function = NULL;
    timer_t timer;
    errno = 0;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == -1 && errno == EINVAL);
    event.sigev_notify_function = timer_tell;
    event.sigev_value.sival_ptr = (void *)(intptr_t)7;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    struct itimerspec none = {{0, 0}, {0, 0}}, every = {{0, 10000000}, {0, 10000000}}, seen;
    CHECK(timer_gettime(timer, &seen) == 0 && seen.it_value.tv_sec == 0 && seen.it_value.tv_nsec == 0);
    struct itimerspec bad = {{0, 0}, {0, 1000000000}};
    errno = 0;
    CHECK(timer_settime(timer, 0, &bad, NULL) == -1 && errno == EINVAL);
    CHECK(timer_settime(timer, 0, &every, NULL) == 0);
    CHECK(wait_fired(3) && timer_value == 7);
    CHECK(timer_gettime(timer, &seen) == 0 && seen.it_interval.tv_nsec == 10000000);
    struct itimerspec old;
    CHECK(timer_settime(timer, 0, &none, &old) == 0 && old.it_interval.tv_nsec == 10000000);
    struct timespec nap = {0, 50000000};
    nanosleep(&nap, NULL);
    int stopped = timer_fired;
    nanosleep(&nap, NULL);
    CHECK(timer_fired == stopped);
    /* Once, at an absolute time. */
    struct itimerspec at = {{0, 0}, {0, 0}};
    CHECK(clock_gettime(CLOCK_MONOTONIC, &at.it_value) == 0);
    at.it_value.tv_nsec += 20000000;
    if (at.it_value.tv_nsec >= 1000000000) { at.it_value.tv_sec++; at.it_value.tv_nsec -= 1000000000; }
    CHECK(timer_settime(timer, TIMER_ABSTIME, &at, NULL) == 0);
    CHECK(wait_fired(stopped + 1));
    nanosleep(&nap, NULL);
    CHECK(timer_fired == stopped + 1 && timer_getoverrun(timer) == 0);
    CHECK(timer_delete(timer) == 0);
    /* Deleting a timer that fires all the time: the helper frees it. */
    for (int round = 0; round < 40; round++) {
        timer_t fast;
        struct itimerspec rapid = {{0, 200000}, {0, 200000}};
        CHECK(timer_create(CLOCK_MONOTONIC, &event, &fast) == 0);
        CHECK(timer_settime(fast, 0, &rapid, NULL) == 0);
        struct timespec brief = {0, 300000 + round * 50000};
        nanosleep(&brief, NULL);
        CHECK(timer_delete(fast) == 0);
    }
    printf("relibc-hello: timers with a function in a thread\n");
    return 0;
}

/* The ways a C program ends badly: each ends the process with status
 * 134, as SIGABRT would, after a word on fd 2 where there is one. */
static int end_badly(const char *how) {
    if (strcmp(how, "abort") == 0) abort();
    if (strcmp(how, "assert") == 0) assert(how == NULL);
    if (strcmp(how, "panic") == 0) {
        /* A broken attribute object: relibc's pthread_create panics on a
         * detach state it does not know. */
        pthread_attr_t attr, detached;
        pthread_t thread;
        pthread_attr_init(&attr);
        pthread_attr_init(&detached);
        pthread_attr_setdetachstate(&detached, PTHREAD_CREATE_DETACHED);
        /* The byte the detach state changes is the state. */
        for (size_t i = 0; i < sizeof attr; i++)
            if (((unsigned char *)&attr)[i] != ((unsigned char *)&detached)[i])
                ((unsigned char *)&attr)[i] = 99;
        pthread_create(&thread, &attr, exits_at_once, NULL);
    }
    return 1;
}

/* The constants of <unistd.h> and what sysconf answers, for every option of
 * POSIX.1-2024 that has an _SC_ name. The system claims a subprofile: the
 * version is 202405; a macro is defined only for an option that works, with
 * the value the standard allows (202405L, or any positive value for
 * JOB_CONTROL, REGEXP, SAVED_IDS and SHELL); sysconf then gives the macro's
 * value, and -1 with errno untouched for an option without a macro, except
 * the few that work at run time without a macro (runtime = 1). The XSI
 * option is not claimed. */
#ifndef _POSIX_SUBPROFILE
#error "unistd.h does not define _POSIX_SUBPROFILE"
#endif
#ifndef _POSIX_TIMERS
#error "unistd.h does not define _POSIX_TIMERS while the process service keeps timers"
#endif
#if defined(_XOPEN_UNIX) || defined(_XOPEN_VERSION) || defined(_XOPEN_SHM)
#error "unistd.h claims the XSI option"
#endif
_Static_assert(_POSIX_VERSION == 202405L, "_POSIX_VERSION is not POSIX.1-2024");

/* pthread.h after unistd.h: it must not define _POSIX_THREADS again. */
#include <pthread.h>
_Static_assert(_POSIX_THREADS == 202405L, "_POSIX_THREADS changed with the include order");

/* setlocale reads the variable of each category, a query of LC_ALL gives a
 * string that restores the categories, and CODESET follows the encoding of
 * LC_CTYPE (POSIX setlocale; ASCII in the C locale, as in musl). Each row
 * starts from the C locale with no locale variable, and every row runs.
 * Prints "relibc-hello: locales ok" and returns 0, or names each failure and
 * returns the code of the first. */
static int c_locale(void) {
    unsetenv("LC_ALL");
    unsetenv("LANG");
    unsetenv("LC_CTYPE");
    unsetenv("LC_MESSAGES");
    return setlocale(LC_ALL, "C") != NULL;
}

static int is(int category, const char *name) {
    const char *got = setlocale(category, NULL);
    return got != NULL && strcmp(got, name) == 0;
}

static int row_c_codeset(void) {
    return strcmp(nl_langinfo(CODESET), "ASCII") == 0 && MB_CUR_MAX == 1;
}

static int row_utf8_codeset(void) {
    return setlocale(LC_CTYPE, "C.UTF-8") != NULL && strcmp(nl_langinfo(CODESET), "UTF-8") == 0;
}

static int row_mixed_restores(void) {
    char mixed[128];
    if (setlocale(LC_CTYPE, "C.UTF-8") == NULL) return 0;
    const char *all = setlocale(LC_ALL, NULL);
    if (all == NULL || strlen(all) >= sizeof mixed) return 0;
    strcpy(mixed, all);
    return setlocale(LC_ALL, "C") != NULL && setlocale(LC_ALL, mixed) != NULL &&
           is(LC_CTYPE, "C.UTF-8") && is(LC_NUMERIC, "C");
}

static int row_ctype_variable(void) {
    return setenv("LANG", "C", 1) == 0 && setenv("LC_CTYPE", "C.UTF-8", 1) == 0 &&
           setlocale(LC_ALL, "") != NULL && is(LC_CTYPE, "C.UTF-8") && is(LC_TIME, "C");
}

static int row_messages_variable(void) {
    return setenv("LANG", "C", 1) == 0 && setenv("LC_MESSAGES", "POSIX", 1) == 0 &&
           setlocale(LC_ALL, "") != NULL && is(LC_MESSAGES, "POSIX");
}

/* A name of the environment with no definition file: what a query gave is
 * taken back by name. */
static int row_kept_name_restores(void) {
    char saved[128];
    if (setenv("LANG", "en_US.UTF-8", 1) != 0 || setlocale(LC_ALL, "") == NULL) return 0;
    const char *all = setlocale(LC_ALL, NULL);
    if (all == NULL || strlen(all) >= sizeof saved) return 0;
    strcpy(saved, all);
    return strcmp(saved, "en_US.UTF-8") == 0 && setlocale(LC_ALL, "C") != NULL &&
           setlocale(LC_ALL, saved) != NULL && strcmp(nl_langinfo(CODESET), "UTF-8") == 0;
}

static int row_unknown_name_refused(void) {
    return setlocale(LC_ALL, "xx_XX.UTF-8") == NULL;
}

static int row_empty_parts_refused(void) {
    return setlocale(LC_ALL, ";;;;;") == NULL;
}

static int row_no_such_category(void) {
    return setlocale(-1, NULL) == NULL && setlocale(100, NULL) == NULL;
}

/* Rows 41, 46 and 47 passed before the locales by category too: they guard
 * what must stay. The others failed there. */
static int locales(void) {
    static const struct {
        int code;
        const char *name;
        int (*row)(void);
    } rows[] = {
        {40, "the C locale is ASCII", row_c_codeset},
        {41, "C.UTF-8 is UTF-8", row_utf8_codeset},
        {42, "the string of LC_ALL restores mixed categories", row_mixed_restores},
        {43, "\"\" reads LC_CTYPE", row_ctype_variable},
        {44, "\"\" reads LC_MESSAGES", row_messages_variable},
        {45, "a saved name of the environment is taken back", row_kept_name_restores},
        {46, "a name with no data is refused", row_unknown_name_refused},
        {47, "empty names are refused", row_empty_parts_refused},
        {48, "a category that does not exist gives NULL", row_no_such_category},
    };
    int first = 0;
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        fflush(stdout);
        if (!c_locale() || !rows[i].row()) {
            printf("relibc-hello: locales: %s: failed\n", rows[i].name);
            if (!first) first = rows[i].code;
        }
    }
    if (first) return first;
    printf("relibc-hello: locales ok\n");
    return 0;
}

/* An open that fails keeps its errno beside threads that end. A thread that ends helps to
 * cancel the opens of the process, the one of a live thread too: before, its own EIO became the
 * result of that open (a missing file, once in some hundreds of opens). */
static atomic_int enders_stop;

static void *ends_threads(void *arg) {
    while (!atomic_load(&enders_stop)) {
        pthread_t one;
        if (pthread_create(&one, NULL, exits_at_once, NULL) != 0 || pthread_join(one, NULL) != 0)
            break;
    }
    return arg;
}

static int opens_beside_ending_threads(void) {
    pthread_t enders[2];
    int started = 0, wrong = 0, first = 0;
    atomic_store(&enders_stop, 0);
    while (started < 2 && pthread_create(&enders[started], NULL, ends_threads, NULL) == 0) started++;
    for (int i = 0; i < 1500; i++) {
        errno = 0;
        int fd = open("/no/such/file", O_RDONLY);
        if (fd >= 0) {
            close(fd);
            wrong++;
        } else if (errno != ENOENT) {
            if (!wrong++) first = errno;
        }
    }
    atomic_store(&enders_stop, 1);
    for (int i = 0; i < started; i++) pthread_join(enders[i], NULL);
    if (started != 2 || wrong) {
        printf("relibc-hello: opens beside ending threads: %d of 1500 gave another error, first errno %d\n",
               wrong, first);
        return 58;
    }
    printf("relibc-hello: opens beside ending threads keep their errno\n");
    return 0;
}

/* dladdr in a program with no dynamic section: the object is the program, and
 * there is no symbol to name. An address of no object gives 0. */
static int object_of_an_address(void) {
    Dl_info info;
    int local = 0;
    memset(&info, 0xff, sizeof info);
    if (dladdr((void *)object_of_an_address, &info) == 0 || info.dli_fname == NULL ||
        info.dli_fbase == NULL || info.dli_sname != NULL || info.dli_saddr != NULL) {
        printf("relibc-hello: dladdr of a function of the program failed\n");
        return 49;
    }
    if (dladdr(&local, &info) != 0 || dlerror() == NULL) {
        printf("relibc-hello: dladdr of an address of no object failed\n");
        return 50;
    }
    printf("relibc-hello: dladdr ok\n");
    return 0;
}

static int constants(void) {
    struct {
        const char *name;
        int key;
        long macro;
        char kind; /* V and O: 202405L when claimed (O is optional, V mandatory); P: positive */
        int runtime;
        int defined;
    } options[] = {
#ifdef _POSIX_ADVISORY_INFO
    {"_POSIX_ADVISORY_INFO", _SC_ADVISORY_INFO, _POSIX_ADVISORY_INFO, 'O', 0, 1},
#else
    {"_POSIX_ADVISORY_INFO", _SC_ADVISORY_INFO, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_ASYNCHRONOUS_IO
    {"_POSIX_ASYNCHRONOUS_IO", _SC_ASYNCHRONOUS_IO, _POSIX_ASYNCHRONOUS_IO, 'V', 0, 1},
#else
    {"_POSIX_ASYNCHRONOUS_IO", _SC_ASYNCHRONOUS_IO, -1, 'V', 0, 0},
#endif
#ifdef _POSIX_BARRIERS
    {"_POSIX_BARRIERS", _SC_BARRIERS, _POSIX_BARRIERS, 'V', 0, 1},
#else
    {"_POSIX_BARRIERS", _SC_BARRIERS, -1, 'V', 0, 0},
#endif
#ifdef _POSIX_CLOCK_SELECTION
    {"_POSIX_CLOCK_SELECTION", _SC_CLOCK_SELECTION, _POSIX_CLOCK_SELECTION, 'V', 1, 1},
#else
    {"_POSIX_CLOCK_SELECTION", _SC_CLOCK_SELECTION, -1, 'V', 1, 0},
#endif
#ifdef _POSIX_CPUTIME
    {"_POSIX_CPUTIME", _SC_CPUTIME, _POSIX_CPUTIME, 'O', 0, 1},
#else
    {"_POSIX_CPUTIME", _SC_CPUTIME, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_FSYNC
    {"_POSIX_FSYNC", _SC_FSYNC, _POSIX_FSYNC, 'O', 0, 1},
#else
    {"_POSIX_FSYNC", _SC_FSYNC, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_IPV6
    {"_POSIX_IPV6", _SC_IPV6, _POSIX_IPV6, 'O', 0, 1},
#else
    {"_POSIX_IPV6", _SC_IPV6, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_JOB_CONTROL
    {"_POSIX_JOB_CONTROL", _SC_JOB_CONTROL, _POSIX_JOB_CONTROL, 'P', 0, 1},
#else
    {"_POSIX_JOB_CONTROL", _SC_JOB_CONTROL, -1, 'P', 0, 0},
#endif
#ifdef _POSIX_MAPPED_FILES
    {"_POSIX_MAPPED_FILES", _SC_MAPPED_FILES, _POSIX_MAPPED_FILES, 'V', 0, 1},
#else
    {"_POSIX_MAPPED_FILES", _SC_MAPPED_FILES, -1, 'V', 0, 0},
#endif
#ifdef _POSIX_MEMLOCK
    {"_POSIX_MEMLOCK", _SC_MEMLOCK, _POSIX_MEMLOCK, 'O', 0, 1},
#else
    {"_POSIX_MEMLOCK", _SC_MEMLOCK, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_MEMLOCK_RANGE
    {"_POSIX_MEMLOCK_RANGE", _SC_MEMLOCK_RANGE, _POSIX_MEMLOCK_RANGE, 'O', 0, 1},
#else
    {"_POSIX_MEMLOCK_RANGE", _SC_MEMLOCK_RANGE, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_MEMORY_PROTECTION
    {"_POSIX_MEMORY_PROTECTION", _SC_MEMORY_PROTECTION, _POSIX_MEMORY_PROTECTION, 'V', 0, 1},
#else
    {"_POSIX_MEMORY_PROTECTION", _SC_MEMORY_PROTECTION, -1, 'V', 0, 0},
#endif
#ifdef _POSIX_MESSAGE_PASSING
    {"_POSIX_MESSAGE_PASSING", _SC_MESSAGE_PASSING, _POSIX_MESSAGE_PASSING, 'O', 0, 1},
#else
    {"_POSIX_MESSAGE_PASSING", _SC_MESSAGE_PASSING, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_MONOTONIC_CLOCK
    {"_POSIX_MONOTONIC_CLOCK", _SC_MONOTONIC_CLOCK, _POSIX_MONOTONIC_CLOCK, 'V', 0, 1},
#else
    {"_POSIX_MONOTONIC_CLOCK", _SC_MONOTONIC_CLOCK, -1, 'V', 0, 0},
#endif
#ifdef _POSIX_PRIORITIZED_IO
    {"_POSIX_PRIORITIZED_IO", _SC_PRIORITIZED_IO, _POSIX_PRIORITIZED_IO, 'O', 0, 1},
#else
    {"_POSIX_PRIORITIZED_IO", _SC_PRIORITIZED_IO, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_PRIORITY_SCHEDULING
    {"_POSIX_PRIORITY_SCHEDULING", _SC_PRIORITY_SCHEDULING, _POSIX_PRIORITY_SCHEDULING, 'O', 0, 1},
#else
    {"_POSIX_PRIORITY_SCHEDULING", _SC_PRIORITY_SCHEDULING, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_RAW_SOCKETS
    {"_POSIX_RAW_SOCKETS", _SC_RAW_SOCKETS, _POSIX_RAW_SOCKETS, 'O', 0, 1},
#else
    {"_POSIX_RAW_SOCKETS", _SC_RAW_SOCKETS, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_READER_WRITER_LOCKS
    {"_POSIX_READER_WRITER_LOCKS", _SC_READER_WRITER_LOCKS, _POSIX_READER_WRITER_LOCKS, 'V', 1, 1},
#else
    {"_POSIX_READER_WRITER_LOCKS", _SC_READER_WRITER_LOCKS, -1, 'V', 1, 0},
#endif
#ifdef _POSIX_REALTIME_SIGNALS
    {"_POSIX_REALTIME_SIGNALS", _SC_REALTIME_SIGNALS, _POSIX_REALTIME_SIGNALS, 'V', 0, 1},
#else
    {"_POSIX_REALTIME_SIGNALS", _SC_REALTIME_SIGNALS, -1, 'V', 0, 0},
#endif
#ifdef _POSIX_REGEXP
    {"_POSIX_REGEXP", _SC_REGEXP, _POSIX_REGEXP, 'P', 1, 1},
#else
    {"_POSIX_REGEXP", _SC_REGEXP, -1, 'P', 1, 0},
#endif
#ifdef _POSIX_SAVED_IDS
    {"_POSIX_SAVED_IDS", _SC_SAVED_IDS, _POSIX_SAVED_IDS, 'P', 0, 1},
#else
    {"_POSIX_SAVED_IDS", _SC_SAVED_IDS, -1, 'P', 0, 0},
#endif
#ifdef _POSIX_SEMAPHORES
    {"_POSIX_SEMAPHORES", _SC_SEMAPHORES, _POSIX_SEMAPHORES, 'V', 0, 1},
#else
    {"_POSIX_SEMAPHORES", _SC_SEMAPHORES, -1, 'V', 0, 0},
#endif
#ifdef _POSIX_SHARED_MEMORY_OBJECTS
    {"_POSIX_SHARED_MEMORY_OBJECTS", _SC_SHARED_MEMORY_OBJECTS, _POSIX_SHARED_MEMORY_OBJECTS, 'O', 0, 1},
#else
    {"_POSIX_SHARED_MEMORY_OBJECTS", _SC_SHARED_MEMORY_OBJECTS, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_SHELL
    {"_POSIX_SHELL", _SC_SHELL, _POSIX_SHELL, 'P', 0, 1},
#else
    {"_POSIX_SHELL", _SC_SHELL, -1, 'P', 0, 0},
#endif
#ifdef _POSIX_SPAWN
    {"_POSIX_SPAWN", _SC_SPAWN, _POSIX_SPAWN, 'O', 0, 1},
#else
    {"_POSIX_SPAWN", _SC_SPAWN, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_SPIN_LOCKS
    {"_POSIX_SPIN_LOCKS", _SC_SPIN_LOCKS, _POSIX_SPIN_LOCKS, 'V', 1, 1},
#else
    {"_POSIX_SPIN_LOCKS", _SC_SPIN_LOCKS, -1, 'V', 1, 0},
#endif
/* -1 says the option is not supported. */
#if defined(_POSIX_SPORADIC_SERVER) && _POSIX_SPORADIC_SERVER > 0
    {"_POSIX_SPORADIC_SERVER", _SC_SPORADIC_SERVER, _POSIX_SPORADIC_SERVER, 'O', 0, 1},
#else
    {"_POSIX_SPORADIC_SERVER", _SC_SPORADIC_SERVER, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_SYNCHRONIZED_IO
    {"_POSIX_SYNCHRONIZED_IO", _SC_SYNCHRONIZED_IO, _POSIX_SYNCHRONIZED_IO, 'O', 0, 1},
#else
    {"_POSIX_SYNCHRONIZED_IO", _SC_SYNCHRONIZED_IO, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_THREAD_ATTR_STACKADDR
    {"_POSIX_THREAD_ATTR_STACKADDR", _SC_THREAD_ATTR_STACKADDR, _POSIX_THREAD_ATTR_STACKADDR, 'O', 0, 1},
#else
    {"_POSIX_THREAD_ATTR_STACKADDR", _SC_THREAD_ATTR_STACKADDR, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_THREAD_ATTR_STACKSIZE
    {"_POSIX_THREAD_ATTR_STACKSIZE", _SC_THREAD_ATTR_STACKSIZE, _POSIX_THREAD_ATTR_STACKSIZE, 'O', 0, 1},
#else
    {"_POSIX_THREAD_ATTR_STACKSIZE", _SC_THREAD_ATTR_STACKSIZE, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_THREAD_CPUTIME
    {"_POSIX_THREAD_CPUTIME", _SC_THREAD_CPUTIME, _POSIX_THREAD_CPUTIME, 'O', 0, 1},
#else
    {"_POSIX_THREAD_CPUTIME", _SC_THREAD_CPUTIME, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_THREAD_PRIO_INHERIT
    {"_POSIX_THREAD_PRIO_INHERIT", _SC_THREAD_PRIO_INHERIT, _POSIX_THREAD_PRIO_INHERIT, 'O', 0, 1},
#else
    {"_POSIX_THREAD_PRIO_INHERIT", _SC_THREAD_PRIO_INHERIT, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_THREAD_PRIO_PROTECT
    {"_POSIX_THREAD_PRIO_PROTECT", _SC_THREAD_PRIO_PROTECT, _POSIX_THREAD_PRIO_PROTECT, 'O', 0, 1},
#else
    {"_POSIX_THREAD_PRIO_PROTECT", _SC_THREAD_PRIO_PROTECT, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_THREAD_PRIORITY_SCHEDULING
    {"_POSIX_THREAD_PRIORITY_SCHEDULING", _SC_THREAD_PRIORITY_SCHEDULING, _POSIX_THREAD_PRIORITY_SCHEDULING, 'O', 0, 1},
#else
    {"_POSIX_THREAD_PRIORITY_SCHEDULING", _SC_THREAD_PRIORITY_SCHEDULING, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_THREAD_PROCESS_SHARED
    {"_POSIX_THREAD_PROCESS_SHARED", _SC_THREAD_PROCESS_SHARED, _POSIX_THREAD_PROCESS_SHARED, 'O', 0, 1},
#else
    {"_POSIX_THREAD_PROCESS_SHARED", _SC_THREAD_PROCESS_SHARED, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_THREAD_SAFE_FUNCTIONS
    {"_POSIX_THREAD_SAFE_FUNCTIONS", _SC_THREAD_SAFE_FUNCTIONS, _POSIX_THREAD_SAFE_FUNCTIONS, 'V', 1, 1},
#else
    {"_POSIX_THREAD_SAFE_FUNCTIONS", _SC_THREAD_SAFE_FUNCTIONS, -1, 'V', 1, 0},
#endif
/* -1 says the option is not supported. */
#if defined(_POSIX_THREAD_SPORADIC_SERVER) && _POSIX_THREAD_SPORADIC_SERVER > 0
    {"_POSIX_THREAD_SPORADIC_SERVER", _SC_THREAD_SPORADIC_SERVER, _POSIX_THREAD_SPORADIC_SERVER, 'O', 0, 1},
#else
    {"_POSIX_THREAD_SPORADIC_SERVER", _SC_THREAD_SPORADIC_SERVER, -1, 'O', 0, 0},
#endif
#ifdef _POSIX_THREADS
    {"_POSIX_THREADS", _SC_THREADS, _POSIX_THREADS, 'V', 0, 1},
#else
    {"_POSIX_THREADS", _SC_THREADS, -1, 'V', 0, 0},
#endif
#ifdef _POSIX_TIMEOUTS
    {"_POSIX_TIMEOUTS", _SC_TIMEOUTS, _POSIX_TIMEOUTS, 'V', 0, 1},
#else
    {"_POSIX_TIMEOUTS", _SC_TIMEOUTS, -1, 'V', 0, 0},
#endif
#ifdef _POSIX_TIMERS
    {"_POSIX_TIMERS", _SC_TIMERS, _POSIX_TIMERS, 'V', 0, 1},
#else
    {"_POSIX_TIMERS", _SC_TIMERS, -1, 'V', 0, 0},
#endif
#ifdef _POSIX_TYPED_MEMORY_OBJECTS
    {"_POSIX_TYPED_MEMORY_OBJECTS", _SC_TYPED_MEMORY_OBJECTS, _POSIX_TYPED_MEMORY_OBJECTS, 'O', 0, 1},
#else
    {"_POSIX_TYPED_MEMORY_OBJECTS", _SC_TYPED_MEMORY_OBJECTS, -1, 'O', 0, 0},
#endif
    };
    int claimed = 0;
    for (size_t i = 0; i < sizeof options / sizeof options[0]; i++) {
        long macro = options[i].macro;
        if (options[i].defined) {
            int fits = options[i].kind == 'P' ? macro > 0 : macro == 202405L;
            if (!fits) {
                printf("relibc-hello: %s is %ld, which the standard does not allow\n",
                       options[i].name, macro);
                return 21;
            }
            claimed++;
        }
        errno = 0;
        long got = sysconf(options[i].key);
        if (options[i].defined ? got != macro : (options[i].runtime
                                  ? (options[i].kind == 'P' ? got <= 0 : got != 202405L)
                                  : got != -1)) {
            printf("relibc-hello: sysconf(%s) is %ld, the header says %ld\n", options[i].name,
                   got, macro);
            return 22;
        }
        if (got == -1 && errno != 0) {
            printf("relibc-hello: sysconf(%s) set errno %d\n", options[i].name, errno);
            return 23;
        }
    }
    errno = 0;
    if (sysconf(_SC_XOPEN_UNIX) != -1 || sysconf(_SC_XOPEN_VERSION) != -1 ||
        sysconf(_SC_XOPEN_SHM) != -1 || sysconf(_SC_VERSION) != 202405L || errno != 0) {
        printf("relibc-hello: sysconf claims the XSI option or the wrong version\n");
        return 24;
    }
    /* The layer's descriptor table holds 1 024 (the limit above). */
    if (sysconf(_SC_OPEN_MAX) != 1024 || errno != 0) {
        printf("relibc-hello: sysconf(_SC_OPEN_MAX) is %ld, expected 1024\n", sysconf(_SC_OPEN_MAX));
        return 25;
    }
    /* The CPUs: sysconf, the mask of sched_getaffinity and the CPU the thread
       runs on agree, and the CPU is one of those that are up. */
    {
        long conf = sysconf(_SC_NPROCESSORS_CONF), online = sysconf(_SC_NPROCESSORS_ONLN);
        cpu_set_t set;
        CPU_ZERO(&set);
        if (sched_getaffinity(0, sizeof set, &set) != 0) {
            printf("relibc-hello: sched_getaffinity failed, errno %d\n", errno);
            return 26;
        }
        int cpu = sched_getcpu();
        printf("relibc-hello: cpus conf=%ld online=%ld mask=%d on=%d\n", conf, online, CPU_COUNT(&set),
               cpu >= 0 && cpu < conf ? 1 : 0);
    }
    printf("relibc-hello: constants: _POSIX_VERSION %ld, _POSIX_SUBPROFILE %ld, %d options claimed, timers %ld\n",
           sysconf(_SC_VERSION), (long)_POSIX_SUBPROFILE, claimed, sysconf(_SC_TIMERS));
    return 0;
}

/* gettimeofday is clock_gettime(CLOCK_REALTIME) in microseconds; putenv puts
 * a new variable where the list ends, also after the idiom of clearenv
 * (environ[0] = NULL); mkstemp in a directory that is not there fails with
 * ENOENT at the first try. */
extern char **environ;

static int small_calls(void) {
    struct timeval tv;
    struct timespec ts;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CHECK(gettimeofday(&tv, NULL) == 0);
#pragma clang diagnostic pop
    CHECK(clock_gettime(CLOCK_REALTIME, &ts) == 0);
    CHECK(tv.tv_usec >= 0 && tv.tv_usec < 1000000);
    long long apart = ((long long)ts.tv_sec - tv.tv_sec) * 1000000
                      + (ts.tv_nsec / 1000 - tv.tv_usec);
    CHECK(apart >= 0 && apart < 1000000);
    CHECK(setenv("SMALL_FIRST", "1", 1) == 0);
    CHECK(setenv("SMALL_SECOND", "2", 1) == 0);
    environ[0] = NULL;
    static char entry[] = "SMALL_NEW=3";
    CHECK(putenv(entry) == 0);
    CHECK(environ[0] != NULL && strcmp(environ[0], "SMALL_NEW=3") == 0);
    CHECK(environ[1] == NULL);
    CHECK(getenv("SMALL_NEW") != NULL && strcmp(getenv("SMALL_NEW"), "3") == 0);
    char name[] = "/absent-directory/file.XXXXXX";
    errno = 0;
    CHECK(mkstemp(name) == -1 && errno == ENOENT);
    char dir[] = "/absent-directory/dir.XXXXXX";
    errno = 0;
    CHECK(mkdtemp(dir) == NULL && errno == ENOENT);
    printf("relibc-hello: gettimeofday, putenv after clearenv, mkstemp errno\n");
    return 0;
}

/* A byte pushed back is part of the next line, the end of the file stays, and a line read from a
 * standard stream leaves the stream what it was. */
static int pushed_back(void) {
    char line[32], *grown = NULL;
    size_t room = 0;
    int number;
    FILE *f = fopen("/tmp/hello-lines", "w+");
    if (!f || fputs("12\nnext\n7\nlast\n5\n", f) < 0) return 80;
    rewind(f);
    if (fscanf(f, "%d", &number) != 1 || number != 12) return 81;
    if (!fgets(line, sizeof line, f) || strcmp(line, "\n")) {
        printf("relibc-hello: FAIL the rest of a line after fscanf is \"%s\"\n", line);
        return 82;
    }
    if (!fgets(line, sizeof line, f) || strcmp(line, "next\n")) return 83;
    if (fscanf(f, "%d", &number) != 1 || number != 7) return 84;
    if (getline(&grown, &room, f) != 1 || strcmp(grown, "\n")) {
        printf("relibc-hello: FAIL getline after fscanf gave \"%s\"\n", grown);
        return 85;
    }
    if (getline(&grown, &room, f) != 5 || strcmp(grown, "last\n") || feof(f)) return 86;
    if (fscanf(f, "%d", &number) != 1 || !fgets(line, sizeof line, f) || strcmp(line, "\n")) return 87;
    /* Nothing is left: the end is told, stays when the file grows, and goes with ungetc. */
    if (fgetc(f) != EOF || !feof(f) || ungetc(EOF, f) != EOF || !feof(f)) return 88;
    int fd = open("/tmp/hello-lines", O_WRONLY | O_APPEND);
    if (fd < 0 || write(fd, "more", 4) != 4 || close(fd) || fgetc(f) != EOF) return 89;
    if (ungetc('x', f) != 'x' || feof(f) || fgetc(f) != 'x' || fgetc(f) != 'm') return 90;
    /* fgets with nothing left leaves the array alone; one byte of room holds the empty string. */
    while (fgetc(f) != EOF) {}
    strcpy(line, "kept");
    if (fgets(line, sizeof line, f) || strcmp(line, "kept")) return 95;
    if (fseek(f, 0, SEEK_SET) || !fgets(line, 1, f) || line[0]) return 96;
    /* Another file under the same stream: nothing of the first is left, the end of it neither. */
    FILE *other = fopen("/tmp/hello-other", "w");
    if (!other || fputs("other\n", other) < 0 || fclose(other)) return 97;
    if (fgetc(f) != '1' || ungetc('Q', f) != 'Q' || !freopen("/tmp/hello-other", "r", f)) return 98;
    if (!fgets(line, sizeof line, f) || strcmp(line, "other\n")) {
        printf("relibc-hello: FAIL after freopen the first line is \"%s\"\n", line);
        return 99;
    }
    if (fgetc(f) != EOF || !freopen("/tmp/hello-other", "r", f) || feof(f) || fgetc(f) != 'o') return 100;
    if (!freopen(NULL, "r", f) || fgetc(f) != 't' || unlink("/tmp/hello-other")) return 101;
    if (fclose(f)) return 91;
    /* The standard input: after a getline it is still no stream of the heap. */
    if (!freopen("/tmp/hello-lines", "r", stdin) || getline(&grown, &room, stdin) != 3) return 92;
    if (fclose(stdin) || unlink("/tmp/hello-lines")) return 93;
    free(grown);
    void *after = malloc(64);
    if (!after) return 94;
    free(after);
    printf("relibc-hello: lines after a byte pushed back, and the end of a file ok\n");
    return 0;
}

/* An input stream with no buffer reads its file and takes no more of it than it gives. */
static int unbuffered_input(void) {
    static const char text[] = "abcdef\nsecond line\nend";
    char got[32] = {0};
    FILE *f = fopen("/tmp/hello-unbuffered", "w");
    if (!f || fwrite(text, 1, sizeof text - 1, f) != sizeof text - 1 || fclose(f)) return 60;
    f = fopen("/tmp/hello-unbuffered", "r");
    if (!f) return 61;
    setbuf(f, NULL);
    size_t n = fread(got, 1, 3, f);
    if (n != 3 || memcmp(got, "abc", 3) || lseek(fileno(f), 0, SEEK_CUR) != 3) {
        printf("relibc-hello: FAIL an unbuffered fread gave %zu bytes\n", n);
        return 62;
    }
    if (fgetc(f) != 'd' || ungetc('D', f) != 'D' || fgetc(f) != 'D') return 63;
    if (!fgets(got, sizeof got, f) || strcmp(got, "ef\n") || lseek(fileno(f), 0, SEEK_CUR) != 7) return 64;
    char word[8];
    if (fscanf(f, "%7s", word) != 1 || strcmp(word, "second")) return 65;
    /* A buffer given later starts empty: what follows comes from the file. */
    if (setvbuf(f, NULL, _IOFBF, 16)) return 66;
    n = fread(got, 1, sizeof got, f);
    if (n != 9 || memcmp(got + n - 3, "end", 3) || !feof(f) || ferror(f)) {
        printf("relibc-hello: FAIL %zu bytes after a new buffer\n", n);
        return 67;
    }
    if (fclose(f)) return 68;
    /* The end of the file, met with no buffer, and the one buffered byte a new buffer drops. */
    f = fopen("/tmp/hello-unbuffered", "r");
    if (!f || setvbuf(f, NULL, _IONBF, 0) || fseek(f, -1, SEEK_END)) return 69;
    if (fgetc(f) != 'd' || feof(f) || fgetc(f) != EOF || !feof(f) || ferror(f)) return 70;
    if (fclose(f) || !(f = fopen("/tmp/hello-unbuffered", "r")) || fgetc(f) != 'a') return 71;
    if (setvbuf(f, NULL, _IOFBF, 4) || fgetc(f) != EOF) return 72;
    if (fclose(f) || unlink("/tmp/hello-unbuffered")) return 73;
    printf("relibc-hello: an input stream with no buffer ok\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1) return end_badly(argv[1]);
    printf("relibc-hello: printf argc=%d argv0=%s pi=%.3f\n", argc, argv[0], 3.14159);
    if (!errno_in_tls()) {
        printf("relibc-hello: errno at %p is outside the static TLS\n", (void *)&errno);
        return 2;
    }
    errno = 0;
    if (close(-1) != -1 || errno != EBADF) {
        printf("relibc-hello: close(-1) left errno %d\n", errno);
        return 3;
    }
    char *block = malloc(100000);
    char *small = malloc(24);
    if (!block || !small) return 4;
    memset(block, 'x', 100000);
    strcpy(small, "heap");
    printf("relibc-hello: malloc %s %c\n", small, block[99999]);
    free(small);
    free(block);
    FILE *motd = fopen("/etc/motd", "r");
    if (!motd) {
        printf("relibc-hello: fopen /etc/motd failed, errno %d\n", errno);
        return 5;
    }
    char text[128] = {0};
    size_t got = fread(text, 1, sizeof text - 1, motd);
    fclose(motd);
    printf("relibc-hello: fread %zu bytes: %s", got, text);
    if (got == 0) return 6;
    errno = 0;
    if (fopen("/absent", "r") || errno != ENOENT) {
        printf("relibc-hello: /absent left errno %d\n", errno);
        return 7;
    }
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return 8;
    printf("relibc-hello: monotonic %lld.%09ld\n", (long long)now.tv_sec, now.tv_nsec);
    int status = unbuffered_input();
    if (status) return status;
    status = small_calls();
    if (status) return status;
    status = files();
    if (status) return status;
    status = memory_streams();
    if (status) return status;
    /* Before every row that ends a thread: under the break any later open may fail. */
    status = opens_beside_ending_threads();
    if (status) return status;
    status = long_transfers_and_aio();
    if (status) return status;
    status = thread_timers();
    if (status) return status;
    status = constants();
    if (status) return status;
    status = locales();
    if (status) return status;
    status = object_of_an_address();
    if (status) return status;
    /* The image has the entropy service (a program on relibc needs it for its stack canary). */
    unsigned char random_bytes[16];
    unsigned char zero[16] = {0};
    errno = 0;
    int got_entropy = getentropy(random_bytes, sizeof random_bytes);
    if (got_entropy != 0 || memcmp(random_bytes, zero, sizeof zero) == 0) {
        printf("relibc-hello: getentropy gave %d, errno %d\n", got_entropy, errno);
        return 9;
    }
    printf("relibc-hello: getentropy gives bytes from the service\n");
    int byte_order(void);
    status = byte_order();
    if (status) return status;
    /* The last of all: it closes the standard input. */
    status = pushed_back();
    if (status) return status;
    printf("relibc-hello: ok\n");
    return 0;
}

/* <byteswap.h> and the names of <endian.h> that programs of Linux test. */
#include <byteswap.h>
#include <endian.h>

#if __BYTE_ORDER != __LITTLE_ENDIAN || __BYTE_ORDER == __BIG_ENDIAN
#error "the byte order of AArch64"
#endif

int byte_order(void) {
    volatile uint16_t half = 0x0102;
    volatile uint32_t word = 0x01020304;
    volatile uint64_t wide = 0x0102030405060708;
    uint16_t a = bswap_16(half);
    uint32_t b = bswap_32(word);
    uint64_t c = bswap_64(wide);
    if (a != 0x0201 || b != 0x04030201 || c != 0x0807060504030201) {
        printf("relibc-hello: bytes turned %x %x %llx\n", a, b, (unsigned long long)c);
        return 10;
    }
    printf("relibc-hello: byteswap.h turns the bytes around\n");
    return 0;
}
