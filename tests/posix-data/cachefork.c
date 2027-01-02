// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

/*
 * `cargo xtask data-posix cache-fork` (#1888): a handler forks in the middle of a read that uses
 * memory of the layer's own (the copies of files, their generation page, the data window, the
 * buffer of the large reads), and the child returns into the read. The layer calls the hook of
 * the probe at each place; the hook raises SIGUSR1 once, and the handler forks or jumps.
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern void stafeto_probe_read_hook(void (*hook)(int));
extern void stafeto_probe_read_state(unsigned long long *out);
extern void stafeto_probe_file_cache(unsigned long long *out);
extern void stafeto_probe_file_cache_budget(unsigned long kib);
extern void stafeto_probe_fork_fail_copy(unsigned int n);

/* The places of inflight.rs. */
enum { AT_LOCK = 1, AT_HIT, AT_IMMUTABLE, AT_FILL, AT_PORTION, AT_CELL, AT_BUFFER, AT_ENTERED };

#define CHECK(cond)                                                                          \
    do {                                                                                     \
        if (!(cond)) {                                                                       \
            printf("posix-data: check failed at line %d: %s (errno %d)\n", __LINE__, #cond,   \
                   errno);                                                                   \
            return 20;                                                                       \
        }                                                                                    \
    } while (0)

#define SMALL 5000
#define BIG (300 * 1024)
#define PART (128 * 1024)
/* The file of the boot image, its bytes made by `rootfs::CACHE_FORK_FILE`. */
#define IMAGE_BYTES (150 * 1024)
/* More than a message carries and one portion of the service: one call of it, which moves the
 * position once. */
#define BUFFERED 10000

static unsigned char image_byte(long at) { return (unsigned char)(at % 251); }
static unsigned char data_byte(long at) { return (unsigned char)(at * 7 + 3); }

static unsigned char out[IMAGE_BYTES], given[PART];
static int small_fd, big_fd, image_fd, other_fd;

static volatile int wanted, armed, depth, deeper, ended_badly, fork_errno, jumping;
static sigjmp_buf jumped;
/* The signal the hook raises. With `leaving` set the thread ends (1) in the hook or is
 * cancelled (2). */
static volatile int raised = SIGUSR1, leaving, stayed, reached;

static int exit_of(pid_t pid) {
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return -1;
    if (WIFSIGNALED(status)) {
        printf("posix-data: a child ended with the signal %d\n", WTERMSIG(status));
        return -2;
    }
    if (!WIFEXITED(status)) return -3;
    if (WEXITSTATUS(status) != 0)
        printf("posix-data: a child ended with the code %d\n", WEXITSTATUS(status));
    return WEXITSTATUS(status);
}

/* The parent waits for its child here, in the middle of its read. `deeper` more forks follow in
 * the child's own handler, so a child of the child returns into the read as well. */
static void on_signal(int signal) {
    (void)signal;
    int saved = errno;
    if (jumping) siglongjmp(jumped, 1);
    for (;;) {
        pid_t pid = fork();
        if (pid < 0) fork_errno = errno;
        if (pid == 0) {
            depth++;
            if (deeper > 0) {
                deeper--;
                continue;
            }
        } else if (pid > 0 && exit_of(pid) != 0) {
            ended_badly = 1;
        }
        break;
    }
    errno = saved;
}

static void hook(int place) {
    if (armed && place == wanted) {
        armed = 0;
        if (leaving == 1) pthread_exit(NULL);
        if (leaving == 2) {
            /* No cancellation point from here on: the cancel takes the thread anywhere. */
            pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, NULL);
            reached = 1;
            for (volatile long spin = 0; spin < 400000000L; spin++) {
            }
            stayed = 1;
            return;
        }
        raise(raised);
    }
}

static int all(const unsigned char *bytes, long at, long count, unsigned char (*byte)(long)) {
    for (long i = 0; i < count; i++)
        if (bytes[i] != byte(at + i)) return 0;
    return 1;
}

static int hit_read(void) {
    return pread(small_fd, out, 100, 300) == 100 && all(out, 300, 100, data_byte);
}

static int fill_read(void) {
    unsigned char first = data_byte(0);
    if (pwrite(small_fd, &first, 1, 0) != 1) return 0;
    return pread(small_fd, out, SMALL, 0) == SMALL && all(out, 0, SMALL, data_byte);
}

static int parts_read(void) {
    return pread(big_fd, out, PART, 4096) == PART && all(out, 4096, PART, data_byte);
}

static int parts_write(void) { return pwrite(big_fd, given, PART, 0) == PART; }

/* A read of the image's file may come short, from the service, in a child. */
static int image_read(void) {
    long done = 0;
    memset(out, 0, sizeof out);
    while (done < IMAGE_BYTES) {
        ssize_t n = pread(image_fd, out + done, IMAGE_BYTES - done, done);
        if (n <= 0) {
            printf("posix-data: cache-fork: pread at %ld gave %zd (errno %d)\n", done, n, errno);
            return 0;
        }
        done += n;
    }
    return all(out, 0, IMAGE_BYTES, image_byte);
}

static int buffer_read(void) {
    if (lseek(image_fd, 0, SEEK_SET) != 0) return 0;
    memset(out, 0, BUFFERED);
    errno = 0;
    ssize_t n = read(image_fd, out, BUFFERED);
    if (n == BUFFERED && all(out, 0, BUFFERED, image_byte)) return 1;
    long right = 0;
    while (right < n && out[right] == image_byte(right)) right++;
    printf("posix-data: cache-fork: read gave %zd, right to %ld (errno %d)\n", n, right, errno);
    return 0;
}

static int nothing_held(void) {
    unsigned long long state[3];
    stafeto_probe_read_state(state);
    if (state[0] != 0 || state[1] != 0)
        printf("posix-data: %llu records, %llu pins are left\n", state[0], state[1]);
    return state[0] == 0 && state[1] == 0;
}

static int cache_off(void) {
    unsigned long long state[3];
    stafeto_probe_read_state(state);
    return state[2] != 0;
}

static unsigned long long fills(void) {
    unsigned long long cache[6];
    stafeto_probe_file_cache(cache);
    return cache[1];
}

/* The copies the rows hit: a pread of the whole data file twice, and the image's file. */
static int prime(void) {
    return pread(small_fd, out, SMALL, 0) == SMALL && pread(small_fd, out, SMALL, 0) == SMALL &&
           image_read();
}

/* No pin is left in the parent: with room for one copy of two pages, another file's copy takes
 * the place of this one, which is then made anew with the right bytes. */
static int evicted_and_filled(void) {
    stafeto_probe_file_cache_budget(8);
    CHECK(pread(other_fd, out, SMALL, 0) == SMALL && all(out, 0, SMALL, data_byte));
    unsigned long long before = fills();
    CHECK(pread(small_fd, out, SMALL, 0) == SMALL && all(out, 0, SMALL, data_byte));
    CHECK(fills() == before + 1);
    stafeto_probe_file_cache_budget(2048);
    CHECK(prime());
    return 0;
}

/* One fork at `place` inside `once`, and `more` forks inside the children. `strict`: the child's
 * call gives the bytes too (a call of parts may end short or in EIO there). */
static int forks_in(int place, int (*once)(void), int more, int strict) {
    wanted = place, deeper = more, depth = 0, ended_badly = 0, fork_errno = 0, armed = 1;
    errno = 0;
    int right = once();
    if (depth > 0) {
        /* A child, back from the read: it reads again, and forks from plain code. */
        if (strict && !right) {
            printf("posix-data: cache-fork: the child's call failed (errno %d)\n", errno);
            fflush(stdout);
            _exit(31);
        }
        /* The read gave its pin back to the copy the child kept as it was. */
        if (!nothing_held()) _exit(39);
        if (!once()) _exit(32);
        pid_t pid = fork();
        if (pid == 0) _exit(once() ? 0 : 33);
        if (pid < 0 || exit_of(pid) != 0) _exit(34);
        _exit(ended_badly ? 35 : 0);
    }
    CHECK(!armed);
    CHECK(fork_errno == 0 && !ended_badly);
    CHECK(right);
    CHECK(nothing_held());
    CHECK(once());
    CHECK(evicted_and_filled() == 0);
    return 0;
}

static int jump_at(int place, int (*once)(void)) {
    wanted = place;
    jumping = 1;
    if (sigsetjmp(jumped, 1) == 0) {
        armed = 1;
        once();
        jumping = 0;
        CHECK(!"the handler did not jump");
    }
    jumping = 0;
    CHECK(nothing_held());
    return 0;
}

/* A jump out of the read at `place` gives its record and its pin back: a fork after it copies
 * nothing, and its child starts with an empty cache. */
static int jump_out_of(int place, int (*once)(void)) {
    unsigned long long cache[6];
    CHECK(jump_at(place, once) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        stafeto_probe_file_cache(cache);
        if (cache[4] != 0 || cache[5] != 0) _exit(36);
        _exit(once() ? 0 : 37);
    }
    CHECK(exit_of(pid) == 0);
    CHECK(once());
    CHECK(evicted_and_filled() == 0);
    return 0;
}

/* More jumps than the read buffer has cells: each gives its cell back, and the next read still
 * goes through the buffer. */
static int jumps_out_of_the_buffer(void) {
    for (int i = 0; i < 6; i++) CHECK(jump_at(AT_BUFFER, buffer_read) == 0);
    CHECK(forks_in(AT_BUFFER, buffer_read, 0, 1) == 0);
    return 0;
}

/* A jump out of a read under the lock of the copies turns the cache off, in this process and in
 * its children; the reads go on by the service. In a child: the cache of the parent stays. */
static int jump_under_the_lock(void) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        if (!prime() || cache_off()) _exit(41);
        if (jump_at(AT_LOCK, hit_read) != 0) _exit(42);
        if (!cache_off()) _exit(43);
        if (!hit_read() || !fill_read()) _exit(44);
        pid_t below = fork();
        if (below == 0) _exit(cache_off() && hit_read() ? 0 : 45);
        _exit(below > 0 && exit_of(below) == 0 ? 0 : 46);
    }
    CHECK(exit_of(pid) == 0);
    CHECK(!cache_off());
    return 0;
}

/* The handler of SIGUSR1 in the nested rows, on the alternate stack: it reads the image's file
 * itself, and the hit of that read raises SIGUSR2, whose handler forks or jumps. */
static volatile int inner_right;

static void read_inside(int signal) {
    (void)signal;
    int saved = errno;
    wanted = AT_IMMUTABLE, raised = SIGUSR2, armed = 1;
    inner_right = image_read();
    errno = saved;
}

static int nested(int jumps) {
    static char stack[64 * 1024];
    stack_t alternate = {.ss_sp = stack, .ss_size = sizeof stack}, old;
    struct sigaction outer = {.sa_handler = read_inside, .sa_flags = SA_RESTART | SA_ONSTACK},
                     inner = {.sa_handler = on_signal, .sa_flags = SA_RESTART | SA_ONSTACK},
                     was;
    CHECK(sigaltstack(&alternate, &old) == 0);
    CHECK(sigaction(SIGUSR2, &inner, NULL) == 0);
    CHECK(sigaction(SIGUSR1, &outer, &was) == 0);
    inner_right = 0;
    int result = jumps ? jump_out_of(AT_HIT, hit_read) : forks_in(AT_HIT, hit_read, 0, 1);
    raised = SIGUSR1;
    CHECK(sigaction(SIGUSR1, &was, NULL) == 0);
    CHECK(sigaltstack(&old, NULL) == 0);
    CHECK(result == 0);
    CHECK(jumps || inner_right);
    return 0;
}

static void *reads_and_leaves(void *unused) {
    wanted = AT_HIT, armed = 1;
    hit_read();
    return unused;
}

static void *reads_after(void *unused) {
    return nothing_held() && hit_read() && nothing_held() ? NULL : unused;
}

/* A thread that ends (`how` 1) or is cancelled (2) in the middle of a hit gives back its record,
 * its pin and its cell; the next thread, in the same place, finds none. */
static int left_by_the_thread(int how) {
    pthread_t thread;
    void *result = NULL;
    leaving = how, stayed = 0, reached = 0;
    CHECK(pthread_create(&thread, NULL, reads_and_leaves, &thread) == 0);
    if (how == 2) {
        while (!reached) sched_yield();
        CHECK(pthread_cancel(thread) == 0);
    }
    CHECK(pthread_join(thread, &result) == 0);
    leaving = 0;
    CHECK(!armed && !stayed);
    CHECK(how != 2 || result == PTHREAD_CANCELED);
    CHECK(pthread_create(&thread, NULL, reads_after, &thread) == 0);
    CHECK(pthread_join(thread, &result) == 0);
    CHECK(result == NULL);
    CHECK(nothing_held());
    CHECK(evicted_and_filled() == 0);
    return 0;
}

/* A fork between the record of a read and what it reads next, two deep: the row runs in a child,
 * whose own child takes its handles at the same numbers, the session's among them. */
static int between_record_and_generation(void) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) _exit(prime() && forks_in(AT_ENTERED, hit_read, 1, 1) == 0 ? 0 : 47);
    CHECK(exit_of(pid) == 0);
    return 0;
}

/* A fork that gets no handle for a copy of a region answers ENOMEM, and the read and the process
 * go on. */
static int no_copy(void) {
    for (unsigned int n = 1; n <= 6; n++) {
        wanted = AT_HIT, deeper = 0, depth = 0, ended_badly = 0, fork_errno = 0, armed = 1;
        stafeto_probe_fork_fail_copy(n);
        int right = hit_read();
        stafeto_probe_fork_fail_copy(0);
        if (depth > 0) _exit(38);
        CHECK(!armed && right);
        CHECK(fork_errno == ENOMEM);
        CHECK(!ended_badly);
        CHECK(nothing_held());
    }
    CHECK(forks_in(AT_HIT, hit_read, 0, 1) == 0);
    return 0;
}

static int prepare(void) {
    for (long i = 0; i < PART; i++) given[i] = data_byte(i);
    small_fd = open("/data/cf-small", O_RDWR | O_CREAT | O_EXCL, 0644);
    big_fd = open("/data/cf-big", O_RDWR | O_CREAT | O_EXCL, 0644);
    image_fd = open("/etc/cache-fork", O_RDONLY);
    other_fd = open("/data/cf-other", O_RDWR | O_CREAT | O_EXCL, 0644);
    CHECK(small_fd >= 0 && big_fd >= 0 && image_fd >= 0 && other_fd >= 0);
    CHECK(pwrite(small_fd, given, SMALL, 0) == SMALL);
    CHECK(pwrite(other_fd, given, SMALL, 0) == SMALL);
    for (long at = 0; at < BIG; at += PART) {
        long count = BIG - at < PART ? BIG - at : PART;
        for (long i = 0; i < count; i++) out[i] = data_byte(at + i);
        CHECK(pwrite(big_fd, out, count, at) == count);
    }
    CHECK(pread(small_fd, out, SMALL, 0) == SMALL && pread(small_fd, out, SMALL, 0) == SMALL);
    struct sigaction action = {.sa_handler = on_signal, .sa_flags = SA_RESTART};
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    stafeto_probe_read_hook(hook);
    return 0;
}

static int failures;

static void row(const char *name, int result) {
    armed = 0;
    printf("posix-data: %s %s\n", name, result == 0 ? "ok" : "FAILED");
    failures += result != 0;
}

int cache_fork_run(void) {
    if (prepare() != 0) return 20;
    /* The first read of the image's file fills its copy, in portions. */
    row("a fork between the portions of a fill", forks_in(AT_PORTION, image_read, 0, 0));
    row("a fork inside a hit of a file of the image",
        forks_in(AT_IMMUTABLE, image_read, 1, 1));
    row("a jump out of a hit of a file of the image", jump_out_of(AT_IMMUTABLE, image_read));
    row("a fork inside a read through the buffer", forks_in(AT_BUFFER, buffer_read, 1, 1));
    row("the position moves once for a forked read",
        forks_in(AT_BUFFER, buffer_read, 0, 1) == 0 && lseek(image_fd, 0, SEEK_CUR) == BUFFERED
            ? 0
            : 20);
    row("a fork with the lock of the copies held", forks_in(AT_LOCK, hit_read, 1, 1));
    row("a fork inside a hit of a data file", forks_in(AT_HIT, hit_read, 1, 1));
    row("a jump out of a hit of a data file", jump_out_of(AT_HIT, hit_read));
    row("a fork before a fill is published", forks_in(AT_FILL, fill_read, 1, 1));
    row("a jump out of a fill", jump_out_of(AT_FILL, fill_read));
    row("jumps out of reads through the buffer", jumps_out_of_the_buffer());
    row("a jump with the lock of the copies held", jump_under_the_lock());
    row("a fork inside the read of a fill", forks_in(AT_CELL, fill_read, 0, 1));
    row("a fork between the record and the generation", between_record_and_generation());
    row("a fork inside a handler's read inside a read", nested(0));
    row("a jump past a handler's read and the read under it", nested(1));
    row("a thread ends inside a read", left_by_the_thread(1));
    row("a thread is cancelled inside a read", left_by_the_thread(2));
    row("a fork inside a cell of a read in parts", forks_in(AT_CELL, parts_read, 1, 0));
    row("a fork inside a cell of a pwrite", forks_in(AT_CELL, parts_write, 0, 0));
    row("a fork with no handle for a copy", no_copy());
    stafeto_probe_read_hook(NULL);
    if (failures != 0) return 20;
    printf("posix-data: cache-fork checks passed\n");
    return 0;
}
