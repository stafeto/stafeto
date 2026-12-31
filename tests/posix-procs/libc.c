/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* Cases of relibc itself (step 6, part 1).
 *
 * The role "libc" forks one child per case and reaps it, as the role
 * "timers" does: an exit code names the failed check (0 passes).
 *
 * - exit: two threads write fixed lines into one FILE and the main thread
 *   calls exit: the file ends with a whole line, however the exit lands (#320).
 * - fclose with a write that failed, among threads that flush all streams and
 *   open files, leaves nothing for a file that takes the number (#327).
 * - execvp, execlp and posix_spawnp run a file that is no program with the
 *   shell, execv does not (#375).
 * - aio_cancel and timer_gettime in a child of fork do not wait for a lock
 *   that a thread of the parent held at the fork (#376).
 * - stdatomic.h, the C11 operations of the header, in Clang (#203).
 * - execvpe searches the PATH of the caller and never changes environ;
 *   wait3 and wait4 fill the processor times of the child (#1166).
 * - streams over memory use no descriptor and no file: fmemopen and
 *   open_memstream work when the descriptors are all used up, fileno says
 *   EBADF (#285).
 */
#include <aio.h>
#include <stdatomic.h>
#include <stdint.h>

extern char **environ;

#if !CHANGE_STEPS

static void lc_nap(long ms) {
    struct timespec d = {.tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L};
    while (nanosleep(&d, &d) < 0 && errno == EINTR) {}
}

/* The text of a file, up to `size` bytes; its length, or -1. */
static long lc_slurp(const char *path, char *out, size_t size) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    long got = 0;
    for (;;) {
        ssize_t n = read(fd, out + got, size - (size_t)got);
        if (n <= 0) break;
        got += n;
    }
    close(fd);
    return got;
}

/* A child that must end within `ms` milliseconds: waits for it with WNOHANG
 * and kills it when the time is up (a hang is a failure that the probe reports).
 * Returns its exit status, or -1 for a kill or a status that is no exit. */
static int lc_wait(pid_t pid, long ms) {
    int status = 0;
    for (long waited = 0; waited <= ms; waited += 5) {
        pid_t got = waitpid(pid, &status, WNOHANG);
        if (got == pid) return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (got < 0) return -1;
        lc_nap(5);
    }
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    return -1;
}

/* ---- #320: exit with writers running ---- */
#define LC_EXIT_LINE 39
#define LC_EXIT_ROUNDS 10
static const char lc_filler[] = "0123456789abcdefghijklmnopqrstuvwxyz!";
static FILE *lc_exit_stream;
static void *lc_writes_lines(void *arg) {
    char id = (char)(intptr_t)arg;
    for (int i = 0; i < 1500; i++) {
        flockfile(lc_exit_stream);
        putc_unlocked(id, lc_exit_stream);
        for (int j = 0; lc_filler[j] != 0; j++) putc_unlocked(lc_filler[j], lc_exit_stream);
        putc_unlocked('\n', lc_exit_stream);
        funlockfile(lc_exit_stream);
    }
    return NULL;
}
static int lc_exit_whole_lines(void) {
    char path[32];
    for (int round = 0; round < LC_EXIT_ROUNDS; round++) {
        snprintf(path, sizeof path, "/tmp/exit-%d", round);
        pid_t child = fork();
        if (child < 0) return 1;
        if (child == 0) {
            lc_exit_stream = fopen(path, "w");
            if (lc_exit_stream == NULL) _exit(2);
            pthread_t writer[2];
            for (int i = 0; i < 2; i++)
                if (pthread_create(&writer[i], NULL, lc_writes_lines, (void *)(intptr_t)('A' + i)) != 0) _exit(3);
            lc_nap(5 + round % 4);
            exit(0);
        }
        if (lc_wait(child, 10000) != 0) return 4;
        FILE *in = fopen(path, "r");
        if (in == NULL) return 5;
        char line[LC_EXIT_LINE + 2];
        long lines = 0;
        for (;;) {
            size_t got = fread(line, 1, LC_EXIT_LINE, in);
            if (got == 0) break;
            if (got != LC_EXIT_LINE || (line[0] != 'A' && line[0] != 'B') || line[LC_EXIT_LINE - 1] != '\n' ||
                memcmp(line + 1, lc_filler, LC_EXIT_LINE - 2) != 0) {
                printf("posix-procs: libc: round %d: line %ld is torn (%zu bytes)\n", round, lines, got);
                fclose(in);
                return 6;
            }
            lines++;
        }
        fclose(in);
        unlink(path);
        if (lines == 0) return 7;
    }
    return 0;
}

/* A thread is inside a line of which the first part went past the buffer, so the buffer is empty: exit
 * waits for the end of the line and sends it. */
#define LC_LONG_PART 20000
static volatile int lc_in_line;
static void *lc_writes_a_long_line(void *arg) {
    static char part[LC_LONG_PART];
    memset(part, 'p', sizeof part);
    flockfile(lc_exit_stream);
    fwrite(part, 1, sizeof part, lc_exit_stream);
    lc_in_line = 1;
    lc_nap(200);
    fputs("tail\n", lc_exit_stream);
    funlockfile(lc_exit_stream);
    lc_nap(2000);
    return arg;
}
static int lc_exit_inside_a_line(void) {
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        pthread_t writer;
        lc_exit_stream = fopen("/tmp/exit-line", "w");
        if (!lc_exit_stream || pthread_create(&writer, NULL, lc_writes_a_long_line, NULL) != 0) _exit(2);
        while (!lc_in_line) lc_nap(1);
        exit(0);
    }
    if (lc_wait(child, 10000) != 0) return 3;
    struct stat st;
    if (stat("/tmp/exit-line", &st) != 0) return 4;
    if (st.st_size != LC_LONG_PART + 5) {
        printf("posix-procs: libc: a line of %d bytes went out with %lld\n", LC_LONG_PART + 5, (long long)st.st_size);
        return 5;
    }
    return unlink("/tmp/exit-line") == 0 ? 0 : 6;
}

/* A thread is cancelled in a large write to a full pipe and leaves the lock of a stream with nothing in
 * its buffer; another waits for ever with such a lock. Neither holds exit. */
static void *lc_fills_a_pipe(void *arg) {
    static char block[65536];
    for (;;) fwrite(block, 1, sizeof block, arg);
}
static void *lc_keeps_a_lock(void *arg) {
    flockfile(arg);
    lc_in_line = 1;
    for (;;) pause();
}
/* A thread that calls exit and waits for the lock of an empty stream is asked to end: the process ends all
 * the same, and by that exit. */
static void *lc_exits(void *arg) {
    (void)arg;
    exit(0);
}
static int lc_exit_is_not_cancelled(void) {
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        pthread_t keeper, leaver;
        FILE *held = fopen("/tmp/exit-kept", "w");
        lc_in_line = 0;
        if (!held || pthread_create(&keeper, NULL, lc_keeps_a_lock, held)) _exit(2);
        while (!lc_in_line) lc_nap(1);
        if (pthread_create(&leaver, NULL, lc_exits, NULL)) _exit(3);
        lc_nap(300);
        pthread_cancel(leaver);
        pthread_join(leaver, NULL);
        exit(4);
    }
    if (lc_wait(child, 8000) != 0) {
        printf("posix-procs: libc: a thread in exit was cancelled\n");
        return 5;
    }
    return unlink("/tmp/exit-kept") == 0 ? 0 : 6;
}
static int lc_exit_past_a_dead_lock(void) {
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        int p[2];
        pthread_t writer, keeper;
        if (pipe(p)) _exit(2);
        FILE *out = fdopen(p[1], "w"), *held = fopen("/tmp/exit-held", "w");
        if (!out || !held || pthread_create(&writer, NULL, lc_fills_a_pipe, out)) _exit(3);
        lc_nap(100);
        if (pthread_cancel(writer) || pthread_join(writer, NULL)) _exit(4);
        lc_in_line = 0;
        if (pthread_create(&keeper, NULL, lc_keeps_a_lock, held)) _exit(5);
        while (!lc_in_line) lc_nap(1);
        exit(0);
    }
    if (lc_wait(child, 8000) != 0) {
        printf("posix-procs: libc: exit waits for the lock of a stream with nothing to write\n");
        return 6;
    }
    return unlink("/tmp/exit-held") == 0 ? 0 : 7;
}

/* ---- #327: fclose of a stream whose write failed, and fflush(NULL) ---- */
static volatile int lc_stop, lc_foreign;
static void *lc_flusher(void *arg) {
    char path[32];
    snprintf(path, sizeof path, "/tmp/fclose-b%d", (int)(intptr_t)arg);
    while (!lc_stop) {
        int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) continue;
        fflush(NULL);
        off_t size = lseek(fd, 0, SEEK_END);
        if (size != 0) lc_foreign = (int)size;
        close(fd);
        sched_yield();
    }
    return NULL;
}
static int lc_fclose_flush(void) {
    int made = open("/tmp/fclose-a", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (made < 0) return 1;
    close(made);
    pthread_t flusher[3];
    for (int i = 0; i < 3; i++)
        if (pthread_create(&flusher[i], NULL, lc_flusher, (void *)(intptr_t)i)) return 2;
    for (int round = 0; round < 600 && !lc_foreign; round++) {
        /* A descriptor open for reading only, with a stream for writing: the
         * flush of "FOREIGN" fails (EBADF) and the bytes stay in the buffer. */
        int fd = open("/tmp/fclose-a", O_RDONLY);
        if (fd < 0) return 3;
        FILE *stream = fdopen(fd, "w");
        if (stream == NULL) return 4;
        fputs("FOREIGN", stream);
        fclose(stream);
    }
    lc_stop = 1;
    for (int i = 0; i < 3; i++) pthread_join(flusher[i], NULL);
    if (lc_foreign) {
        printf("posix-procs: libc: a file got %d bytes of a stream that was closed\n", lc_foreign);
        return 5;
    }
    unlink("/tmp/fclose-a");
    return 0;
}

/* ---- #375: a file that is no program runs with the shell ---- */
static int lc_shell_present(void) {
    if (access("/bin/sh", X_OK) == 0) return 1;
    /* The image has BusyBox under other names: sh is ash by argv[0]. */
    return symlink("/bin/ls", "/bin/sh") == 0 && access("/bin/sh", X_OK) == 0;
}
static int lc_exec_script(int how) {
    if (!lc_shell_present()) return 1;
    mkdir("/tmp/sbin", 0755);
    int fd = open("/tmp/sbin/greet", O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0) return 2;
    static const char text[] = "echo ran-$0-$1\n";
    if (write(fd, text, sizeof text - 1) != (ssize_t)sizeof text - 1) return 3;
    close(fd);
    if (chmod("/tmp/sbin/greet", 0755)) return 4;
    setenv("PATH", "/tmp/sbin:/bin", 1);
    /* The output goes to a file, which the parent reads. */
    int out = open("/tmp/greet-out", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out < 0 || dup2(out, 1) != 1) return 5;
    if (how == 0) {
        execvp("greet", (char *[]){"greet", "arg", NULL});
    } else if (how == 1) {
        execlp("greet", "greet", "arg", (char *)NULL);
    } else if (how == 2) {
        pid_t pid;
        char *argv[] = {"greet", "arg", NULL};
        if (posix_spawnp(&pid, "greet", NULL, NULL, argv, environ) != 0) return 6;
        int status;
        if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return 7;
        return 0;
    } else {
        /* execv of the same file stays ENOEXEC. */
        execv("/tmp/sbin/greet", (char *[]){"greet", NULL});
        return errno == ENOEXEC ? 0 : 8;
    }
    return 9;
}
static int lc_exec_in_child(int how) {
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) _exit(lc_exec_script(how));
    int status = lc_wait(pid, 20000);
    if (status != 0) {
        printf("posix-procs: libc: the exec case %d ended with %d\n", how, status);
        return 2;
    }
    if (how == 3) return 0;
    char text[64];
    long got = lc_slurp("/tmp/greet-out", text, sizeof text - 1);
    if (got <= 0) return 3;
    text[got] = 0;
    /* $0 is the file, $1 the first argument after it. */
    if (strstr(text, "ran-/tmp/sbin/greet-arg") == NULL) {
        printf("posix-procs: libc: the script said \"%s\"\n", text);
        return 4;
    }
    return 0;
}
static int lc_execvp_script(void) { return lc_exec_in_child(0); }
static int lc_execlp_script(void) { return lc_exec_in_child(1); }
static int lc_spawnp_script(void) { return lc_exec_in_child(2); }
static int lc_execv_script(void) { return lc_exec_in_child(3); }

/* ---- #376: aio and the timers of SIGEV_THREAD after fork ---- */
static volatile int lc_aio_stop;
static int lc_aio_fd;
static timer_t lc_aio_timer;
/* A thread that submits a request over and over: a request on a descriptor
 * with no lane makes a thread under the lock of the lanes, so that lock is held
 * for a long time, and a fork in that time copies it locked. */
static void *lc_aio_spinner(void *arg) {
    (void)arg;
    static char byte = 'x';
    int mine = dup(lc_aio_fd);
    struct aiocb cb;
    while (!lc_aio_stop && mine >= 0) {
        memset(&cb, 0, sizeof cb);
        cb.aio_fildes = mine;
        cb.aio_buf = &byte;
        cb.aio_nbytes = 1;
        if (aio_write(&cb) != 0) continue;
        while (aio_error(&cb) == EINPROGRESS) sched_yield();
        aio_return(&cb);
        struct itimerspec left;
        timer_gettime(lc_aio_timer, &left);
    }
    return NULL;
}
static void lc_timer_fired(union sigval value) { (void)value; }
static int lc_fork_locks(void) {
    lc_aio_fd = open("/tmp/aio-fork", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (lc_aio_fd < 0) return 1;
    struct sigevent event;
    memset(&event, 0, sizeof event);
    event.sigev_notify = SIGEV_THREAD;
    event.sigev_notify_function = lc_timer_fired;
    /* A timer on processor time: its helper and timer_gettime read the clock of the
     * process through the layer while they hold the lock of the timer. */
    if (timer_create(CLOCK_PROCESS_CPUTIME_ID, &event, &lc_aio_timer)) return 2;
    struct itimerspec every = {.it_interval = {5, 0}, .it_value = {5, 0}};
    if (timer_settime(lc_aio_timer, 0, &every, NULL)) return 3;
    pthread_t spinner[2];
    for (int i = 0; i < 2; i++)
        if (pthread_create(&spinner[i], NULL, lc_aio_spinner, NULL)) return 4;
    for (int round = 0; round < 60; round++) {
        pid_t child = fork();
        if (child < 0) return 5;
        if (child == 0) {
            struct itimerspec left;
            aio_cancel(lc_aio_fd, NULL);
            timer_gettime(lc_aio_timer, &left);
            _exit(0);
        }
        if (lc_wait(child, 5000) != 0) {
            printf("posix-procs: libc: the child of fork %d did not end with 0\n", round);
            lc_aio_stop = 1;
            return 6;
        }
    }
    lc_aio_stop = 1;
    for (int i = 0; i < 2; i++) pthread_join(spinner[i], NULL);
    return 0;
}

/* ---- #203: stdatomic.h ---- */
static int lc_atomics(void) {
    atomic_int counter = ATOMIC_VAR_INIT(1);
    atomic_store(&counter, 2);
    if (atomic_load(&counter) != 2) return 1;
    if (atomic_exchange(&counter, 3) != 2 || atomic_load(&counter) != 3) return 2;
    int expected = 3;
    if (!atomic_compare_exchange_strong(&counter, &expected, 10) || atomic_load(&counter) != 10) return 3;
    expected = 3;
    if (atomic_compare_exchange_strong(&counter, &expected, 11) || expected != 10) return 4;
    if (atomic_fetch_add(&counter, 5) != 10 || atomic_load(&counter) != 15) return 5;
    if (atomic_fetch_sub(&counter, 4) != 15 || atomic_fetch_or(&counter, 0x100) != 11) return 6;
    if (atomic_fetch_and(&counter, 0xff) != 0x10b || atomic_fetch_xor(&counter, 1) != 11) return 7;
    if (atomic_load_explicit(&counter, memory_order_acquire) != 10) return 8;
    atomic_flag flag = ATOMIC_FLAG_INIT;
    if (atomic_flag_test_and_set(&flag) || !atomic_flag_test_and_set(&flag)) return 9;
    atomic_flag_clear(&flag);
    if (atomic_flag_test_and_set(&flag)) return 10;
    atomic_thread_fence(memory_order_seq_cst);
    atomic_long wide = 1;
    if (atomic_fetch_add_explicit(&wide, 1L << 40, memory_order_relaxed) != 1) return 11;
    return atomic_load(&wide) == (1L << 40) + 1 && atomic_is_lock_free(&wide) ? 0 : 12;
}

/* ---- #285: streams over memory have no descriptor ---- */
static int lc_memory_streams(void) {
    /* Every descriptor is used up: a stream over memory needs none. */
    int used[128], count = 0;
    for (;;) {
        int fd = open("/dev/null", O_RDONLY);
        if (fd < 0) break;
        used[count++] = fd;
        if (count == 128) break;
    }
    int result = 0;
    char buffer[16] = "hello memory";
    FILE *in = fmemopen(buffer, sizeof buffer, "r");
    if (in == NULL) {
        printf("posix-procs: libc: fmemopen with no descriptor left gave errno %d\n", errno);
        result = 1;
        goto end;
    }
    errno = 0;
    if (fileno(in) != -1 || errno != EBADF) result = 2;
    char got[8] = "";
    if (fread(got, 1, 5, in) != 5 || memcmp(got, "hello", 5) != 0) result = 3;
    if (fseek(in, 6, SEEK_SET) != 0 || ftell(in) != 6) result = 4;
    if (fread(got, 1, 6, in) != 6 || memcmp(got, "memory", 6) != 0) result = 5;
    if (fseek(in, -3, SEEK_END) != 0 || ftell(in) != 13) result = 6;
    fclose(in);
    char *text = NULL;
    size_t size = 0;
    FILE *out = open_memstream(&text, &size);
    if (out == NULL) {
        result = 7;
        goto end;
    }
    if (fputs("abc", out) < 0 || fflush(out) != 0 || size != 3 || strcmp(text, "abc") != 0) result = 8;
    /* The size is the position when that is before the end, and the data after the position
     * stay (as in musl; stafeto#1103): the size is 2 and the text "aXc". */
    if (fseek(out, 1, SEEK_SET) != 0 || fputc('X', out) == EOF || fflush(out) != 0) result = 9;
    if (size != 2 || strcmp(text, "aXc") != 0) result = 10;
    if (fseek(out, 0, SEEK_END) != 0 || fputs("def", out) < 0 || fclose(out) != 0) result = 11;
    if (size != 6 || strcmp(text, "aXcdef") != 0) result = 12;
    free(text);
end:
    for (int i = 0; i < count; i++) close(used[i]);
    return result;
}

/* ---- #376 again: the handlers of the program run before and after the locks
 * of the library: a prepare handler may call timer_gettime and aio_error. ---- */
static timer_t lc_hook_timer;
static void lc_prepare_calls(void) {
    struct itimerspec left;
    timer_gettime(lc_hook_timer, &left);
    aio_cancel(0, NULL);
}
static int lc_prepare_handler(void) {
    struct sigevent event;
    memset(&event, 0, sizeof event);
    event.sigev_notify = SIGEV_THREAD;
    event.sigev_notify_function = lc_timer_fired;
    if (timer_create(CLOCK_MONOTONIC, &event, &lc_hook_timer)) return 1;
    if (pthread_atfork(lc_prepare_calls, lc_prepare_calls, lc_prepare_calls)) return 2;
    for (int round = 0; round < 20; round++) {
        pid_t child = fork();
        if (child < 0) return 3;
        if (child == 0) _exit(0);
        if (lc_wait(child, 5000) != 0) {
            printf("posix-procs: libc: fork %d with timer_gettime in its prepare handler did not end\n", round);
            return 4;
        }
    }
    return 0;
}

/* ---- #320 again: a thread that waits in a read of a stream for reading and
 * writing does not hold the exit. ---- */
static FILE *lc_wait_stream;
static void *lc_waits_in_fgets(void *arg) {
    (void)arg;
    char line[16];
    fgets(line, sizeof line, lc_wait_stream);
    return NULL;
}
static int lc_exit_with_reader(void) {
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        FILE *out = fopen("/tmp/lc-reader-out", "w");
        int p[2];
        if (out == NULL || pipe(p)) _exit(2);
        lc_wait_stream = fdopen(p[0], "r+");
        pthread_t reader;
        if (lc_wait_stream == NULL || pthread_create(&reader, NULL, lc_waits_in_fgets, NULL)) _exit(3);
        lc_nap(30);
        fputs("whole line\n", out);
        exit(0);
    }
    if (lc_wait(child, 3000) != 0) {
        printf("posix-procs: libc: the exit of a process whose thread waits in fgets did not end\n");
        return 2;
    }
    char text[32];
    long got = lc_slurp("/tmp/lc-reader-out", text, sizeof text - 1);
    return got == 11 && memcmp(text, "whole line\n", 11) == 0 ? 0 : 3;
}

/* ---- the child of fork may exit when a thread of its parent held a lock of
 * a stream, of the list of streams or of the memory streams. ---- */
static FILE *lc_fork_file, *lc_fork_memory;
static char *lc_fork_text;
static size_t lc_fork_size;
static volatile int lc_fork_stop;
static void *lc_fork_writer(void *arg) {
    (void)arg;
    while (!lc_fork_stop) {
        flockfile(lc_fork_file);
        for (int i = 0; i < 20; i++) fputs("0123456789abcdefghij\n", lc_fork_file);
        funlockfile(lc_fork_file);
        fprintf(lc_fork_memory, "memory %d\n", 1);
        FILE *other = fopen("/tmp/lc-fork-other", "w");
        if (other) fclose(other);
        fflush(NULL);
    }
    return NULL;
}
static int lc_fork_exit(void) {
    lc_fork_file = fopen("/tmp/lc-fork-file", "w");
    lc_fork_memory = open_memstream(&lc_fork_text, &lc_fork_size);
    if (lc_fork_file == NULL || lc_fork_memory == NULL) return 1;
    pthread_t writer[2];
    for (int i = 0; i < 2; i++)
        if (pthread_create(&writer[i], NULL, lc_fork_writer, NULL)) return 2;
    for (int round = 0; round < 40; round++) {
        pid_t child = fork();
        if (child < 0) return 3;
        if (child == 0) {
            FILE *mine = open_memstream(&lc_fork_text, &lc_fork_size);
            if (mine) fputs("child", mine);
            exit(0);
        }
        if (lc_wait(child, 5000) != 0) {
            printf("posix-procs: libc: the child %d of a threaded parent did not exit\n", round);
            lc_fork_stop = 1;
            return 4;
        }
    }
    lc_fork_stop = 1;
    for (int i = 0; i < 2; i++) pthread_join(writer[i], NULL);
    return 0;
}

/* ---- #1166: execvpe searches the caller's PATH and leaves environ alone ---- */
static char **lc_environ_before;
static volatile int lc_environ_stop, lc_environ_changed;
static void *lc_environ_watcher(void *arg) {
    (void)arg;
    while (!lc_environ_stop) {
        if (*(char **volatile *)&environ != lc_environ_before) lc_environ_changed = 1;
    }
    return NULL;
}
static int lc_execvpe(void) {
    if (!lc_shell_present()) return 1;
    mkdir("/tmp/sbin", 0755);
    int fd = open("/tmp/sbin/greet", O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0) return 2;
    static const char text[] = "echo ran-$0-$1-$GREETING\n";
    if (write(fd, text, sizeof text - 1) != (ssize_t)sizeof text - 1) return 3;
    close(fd);
    if (chmod("/tmp/sbin/greet", 0755) || setenv("PATH", "/tmp/sbin:/bin", 1)) return 4;
    char *argv[] = {"greet", "arg", NULL};
    /* The new environment names another PATH: the search does not read it. */
    char *envp[] = {"PATH=/nonexistent", "GREETING=envp", NULL};
    lc_environ_before = environ;
    pid_t pid = fork();
    if (pid == 0) {
        int out = open("/tmp/greet-out", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (out < 0 || dup2(out, 1) != 1) _exit(10);
        execvpe("greet", argv, envp);
        _exit(11);
    }
    if (pid < 0 || lc_wait(pid, 20000) != 0) return 5;
    char said[96];
    long got = lc_slurp("/tmp/greet-out", said, sizeof said - 1);
    if (got <= 0) return 6;
    said[got] = 0;
    if (strstr(said, "ran-/tmp/sbin/greet-arg-envp") == NULL) return 7;
    /* Another thread reads environ while a search runs. */
    pthread_t watcher;
    if (pthread_create(&watcher, NULL, lc_environ_watcher, NULL)) return 8;
    lc_nap(20);
    for (int i = 0; i < 200; i++) {
        execvpe("lc-no-such-program", argv, envp);
        if (errno != ENOENT) return 9;
    }
    lc_environ_stop = 1;
    pthread_join(watcher, NULL);
    unlink("/tmp/sbin/greet");
    return lc_environ_changed ? 12 : 0;
}

/* ---- #1166: wait3 and wait4 fill the processor times of the child ---- */
static long lc_used_ms(const struct rusage *usage) {
    return (usage->ru_utime.tv_sec + usage->ru_stime.tv_sec) * 1000 +
           (usage->ru_utime.tv_usec + usage->ru_stime.tv_usec) / 1000;
}
static pid_t lc_burner(int code) {
    pid_t pid = fork();
    if (pid == 0) {
        struct timespec used;
        do {
            clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &used);
        } while (used.tv_sec == 0 && used.tv_nsec < 100000000L);
        _exit(code);
    }
    return pid;
}
static int lc_wait_usage(void) {
    struct rusage usage;
    int status = 0;
    pid_t pid = lc_burner(3);
    if (pid < 0) return 1;
    memset(&usage, 0xff, sizeof usage);
    if (wait4(pid, &status, 0, &usage) != pid) return 2;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 3) return 3;
    if (lc_used_ms(&usage) < 80 || lc_used_ms(&usage) > 5000 || usage.ru_maxrss != 0) return 4;
    pid = lc_burner(4);
    if (pid < 0) return 5;
    memset(&usage, 0xff, sizeof usage);
    if (wait3(&status, 0, &usage) != pid || WEXITSTATUS(status) != 4) return 6;
    if (lc_used_ms(&usage) < 80 || lc_used_ms(&usage) > 5000) return 7;
    errno = 0;
    if (wait4(-1, &status, 0, &usage) != -1 || errno != ECHILD) return 8;
    pid = fork();
    if (pid == 0) {
        lc_nap(200);
        _exit(0);
    }
    if (wait4(0, &status, WNOHANG, &usage) != 0) return 9;
    if (wait4(pid, &status, 0, &usage) != pid) return 10;
    return 0;
}

/* Six threads in wait4 for any child: five children end at once, the sixth
 * runs on. A thread that finds an ended child taken by another waits for the
 * next one, and each thread gets a child of its own. The race needs several
 * CPUs: the row catches the earlier fault in `posix-procs smp 4`. */
#define LC_REAPERS 6
static void *lc_reap_any(void *arg) {
    struct rusage usage;
    int status = 0;
    *(pid_t *)arg = wait4(-1, &status, 0, &usage);
    return NULL;
}
static pid_t lc_sleeper(int ms) {
    pid_t pid = fork();
    if (pid == 0) {
        lc_nap(ms);
        _exit(0);
    }
    return pid;
}
static int lc_wait_many_threads(void) {
    for (int round = 0; round < 5; round++) {
        pid_t made[LC_REAPERS], got[LC_REAPERS];
        pthread_t threads[LC_REAPERS];
        for (int i = 0; i < LC_REAPERS; i++)
            if ((made[i] = lc_sleeper(i + 1 < LC_REAPERS ? 100 : 600)) < 0) return 1;
        for (int i = 0; i < LC_REAPERS; i++)
            if (pthread_create(&threads[i], NULL, lc_reap_any, &got[i])) return 2;
        for (int i = 0; i < LC_REAPERS; i++) pthread_join(threads[i], NULL);
        for (int i = 0; i < LC_REAPERS; i++) {
            int times = 0;
            for (int k = 0; k < LC_REAPERS; k++) times += got[k] == made[i];
            if (times != 1) return 3;
        }
    }
    /* A bit waitpid does not know is refused with no wait. */
    pid_t pid = lc_sleeper(300);
    struct rusage usage;
    int status = 0;
    if (wait4(-1, &status, 0x100, &usage) != -1 || errno != EINVAL) return 4;
    if (waitpid(pid, &status, WNOHANG) != 0) return 5;
    return waitpid(pid, &status, 0) == pid ? 0 : 6;
}

static void lc_child(const char *what, int (*fn)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        int code = fn();
        fflush(stdout);
        _exit(code);
    }
    if (pid < 0) {
        printf("posix-procs: libc: fork for %s gave %d (%s)\n", what, errno, strerror(errno));
        failures++;
        return;
    }
    reap(what, pid, 0, 0);
}

static int libc_role(void) {
    lc_child("exit flushes streams written by two threads in whole lines", lc_exit_whole_lines);
    lc_child("fclose of a stream whose write failed leaves nothing for fflush(NULL)", lc_fclose_flush);
    lc_child("execvp runs a file that is no program with the shell", lc_execvp_script);
    lc_child("execlp runs a file that is no program with the shell", lc_execlp_script);
    lc_child("posix_spawnp runs a file that is no program with the shell", lc_spawnp_script);
    lc_child("execv of a file that is no program stays ENOEXEC", lc_execv_script);
    lc_child("a child of fork does not wait for the locks of aio and of timers", lc_fork_locks);
    lc_child("a prepare handler of the program calls timer_gettime and aio_error", lc_prepare_handler);
    lc_child("exit does not wait for a thread that reads a stream for reading and writing", lc_exit_with_reader);
    lc_child("exit sends the end of a line a thread is inside of", lc_exit_inside_a_line);
    lc_child("exit does not wait for the lock a cancelled thread left on an empty stream", lc_exit_past_a_dead_lock);
    lc_child("a thread in exit is not cancelled", lc_exit_is_not_cancelled);
    lc_child("the child of a threaded parent exits after locks of streams were held", lc_fork_exit);
    lc_child("stdatomic.h in Clang", lc_atomics);
    lc_child("streams over memory use no descriptor", lc_memory_streams);
    lc_child("execvpe searches the caller's PATH and leaves environ alone", lc_execvpe);
    lc_child("wait3 and wait4 fill the processor times of the child", lc_wait_usage);
    lc_child("wait4 with a record in several threads loses no wait", lc_wait_many_threads);
    /* The shell the exec cases made is not left for the stages after them. */
    if (access("/tmp/lc-shell-made", F_OK) == 0) {
        unlink("/bin/sh");
        unlink("/tmp/lc-shell-made");
    }
    if (!failures) printf("posix-procs: libc: exit, fclose, exec of scripts, fork locks, atomics, memory streams, execvpe, wait4 ok\n");
    return failures != 0;
}
#endif
