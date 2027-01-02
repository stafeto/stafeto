/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The probe of the reading paths of /data in the POSIX layer. Built with -fno-builtin; every result
 * is compared. The volume is made offline (xtask data_image::make_posix_volume) and this file knows
 * it by heart:
 *
 *   /pub            0644 0:0       5000 bytes, byte i is (i % 251) + 1
 *   /secret         0600 0:0       100 bytes, salt 2
 *   /mine           0640 1000:100  64 bytes, salt 3
 *   /dir            0755 0:0       a (10 bytes, salt 4), b (11, salt 5), c (12, salt 6), all 0644
 *   /hidden         0700 2000:200  inside (8 bytes, salt 9, 0644, 2000:200)
 *   /many           0755 0:0       f000 to f299, empty, 0644
 *   every time is 1700000000 s; the root of the volume is 0755 0:0
 *
 * Started by init as a POSIX process of the root (user 0) after the data service said READY: the
 * launcher role starts /bin/posix-data with posix_spawn (a loader-started process can fork), and that
 * program (role "run") makes the checks. The first call under /data takes a session from the
 * process service. The role "child-read" and the
 * role "child-closed" are the program started again by spawn and by exec.
 *
 * Every check prints "posix-data: <name> ok" or "posix-data: <name> FAILED" after the line of the
 * condition that failed, and the next check runs: one boot shows every defect. The end is
 * "posix-data: read checks passed" with no failure.
 */

#include <aio.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#ifndef DATA_POSIX_MODE
#define DATA_POSIX_MODE "run"
#endif

/* What the host writes into the boot image of a crash run: the value after each mark, so that the
 * boots of `data-posix crash` share one build. An unwritten value (dots) leaves the build's own. */
#define BOOT_VALUE 16
#define ROLE_MARK "STAFETO-DATA-ROLE="
#define MIN_MARK "STAFETO-DATA-MIN="
#define RENAMED_MARK "STAFETO-DATA-RENAMED="
static const volatile char boot_role[] = ROLE_MARK "................";
static const volatile char boot_min[] = MIN_MARK "................";
static const volatile char boot_renamed[] = RENAMED_MARK "................";

/* The value the host wrote after the mark of `cell`, in `value`; 0 where it wrote none. */
static int boot_value(const volatile char *cell, size_t mark, char value[BOOT_VALUE + 1]) {
    for (int i = 0; i < BOOT_VALUE; i++) value[i] = cell[mark + (size_t)i];
    value[BOOT_VALUE] = 0;
    return value[0] != '.';
}

static int boot_number(const volatile char *cell, size_t mark, int built) {
    char value[BOOT_VALUE + 1];
    return boot_value(cell, mark, value) ? atoi(value) : built;
}

#define DATA_TIME 1700000000L
#define DATA_MANY 300

#define DATA_CHECK(cond)                                                                     \
    do {                                                                                     \
        if (!(cond)) {                                                                       \
            printf("posix-data: check failed at line %d: %s (errno %d)\n", __LINE__, #cond,   \
                   errno);                                                                   \
            return 20;                                                                       \
        }                                                                                    \
    } while (0)

/* The one big buffer of the probe: the blocks of the throughput role and of the roles of the large calls. */
static unsigned char big_buf[1024UL * 1024UL];

static unsigned char pattern_at(unsigned salt, unsigned long i) {
    return (unsigned char)((i % 251u) + salt);
}

/* Whether buf[0..n) is the file bytes from `offset` for the salt. */
static int pattern_is(const unsigned char *buf, unsigned long offset, unsigned long n, unsigned salt) {
    for (unsigned long i = 0; i < n; i++)
        if (buf[i] != pattern_at(salt, offset + i)) return 0;
    return 1;
}

/* Reads exactly n bytes unless the file ends first; the count read, or -1. */
static long read_up_to(int fd, unsigned char *buf, unsigned long n) {
    unsigned long got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0) return -1;
        if (r == 0) break;
        got += (unsigned long)r;
    }
    return (long)got;
}

static int wait_ok(pid_t pid) {
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return -1;
    if (!WIFEXITED(status)) {
        /* Killed by a signal (SIGXFSZ from the limit on the size of a file, a fault): say which. */
        if (WIFSIGNALED(status)) printf("posix-data: a process ended with the signal %d\n", WTERMSIG(status));
        return -2;
    }
    if (WEXITSTATUS(status) != 0) printf("posix-data: a process ended with the status %d\n", WEXITSTATUS(status));
    return WEXITSTATUS(status);
}

/* ---- the checks of the first role ---- */

static int read_whole(void) {
    unsigned char buf[512];
    int fd = open("/data/pub", O_RDONLY);
    DATA_CHECK(fd >= 0);
    unsigned long total = 0;
    for (;;) {
        ssize_t r = read(fd, buf, sizeof buf);
        DATA_CHECK(r >= 0);
        if (r == 0) break;
        DATA_CHECK(pattern_is(buf, total, (unsigned long)r, 1));
        total += (unsigned long)r;
    }
    DATA_CHECK(total == 5000);
    DATA_CHECK(close(fd) == 0);
    return 0;
}

static int read_by_pread(void) {
    unsigned char buf[200];
    int fd = open("/data/pub", O_RDONLY);
    DATA_CHECK(fd >= 0);
    DATA_CHECK(pread(fd, buf, 100, 1234) == 100);
    DATA_CHECK(pattern_is(buf, 1234, 100, 1));
    DATA_CHECK(lseek(fd, 0, SEEK_CUR) == 0); /* pread leaves the position */
    DATA_CHECK(pread(fd, buf, 100, 4950) == 50);
    DATA_CHECK(pattern_is(buf, 4950, 50, 1));
    DATA_CHECK(pread(fd, buf, 100, 5000) == 0);
    DATA_CHECK(close(fd) == 0);
    return 0;
}

static int seeking(void) {
    unsigned char buf[16];
    int fd = open("/data/pub", O_RDONLY);
    DATA_CHECK(fd >= 0);
    DATA_CHECK(lseek(fd, 4000, SEEK_SET) == 4000);
    DATA_CHECK(read_up_to(fd, buf, 10) == 10 && pattern_is(buf, 4000, 10, 1));
    DATA_CHECK(lseek(fd, -10, SEEK_CUR) == 4000);
    DATA_CHECK(lseek(fd, 0, SEEK_END) == 5000);
    DATA_CHECK(read(fd, buf, sizeof buf) == 0);
    DATA_CHECK(lseek(fd, -100, SEEK_END) == 4900);
    DATA_CHECK(read_up_to(fd, buf, 16) == 16 && pattern_is(buf, 4900, 16, 1));
    errno = 0;
    DATA_CHECK(lseek(fd, -1, SEEK_SET) == -1 && errno == EINVAL);
    DATA_CHECK(close(fd) == 0);
    return 0;
}

static dev_t ram_device;
static dev_t data_device;

static int stat_known(void) {
    struct stat st, again, root;
    DATA_CHECK(stat("/data/pub", &st) == 0);
    DATA_CHECK(S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0644);
    DATA_CHECK(st.st_uid == 0 && st.st_gid == 0);
    DATA_CHECK(st.st_size == 5000);
    DATA_CHECK(st.st_mtime == DATA_TIME && st.st_ctime == DATA_TIME);
    DATA_CHECK(st.st_nlink == 1);
    DATA_CHECK(st.st_ino != 0);
    DATA_CHECK(stat("/data/pub", &again) == 0 && again.st_ino == st.st_ino && again.st_dev == st.st_dev);
    /* The device of the volume is not the RAM file service's. */
    DATA_CHECK(stat("/", &root) == 0);
    DATA_CHECK(st.st_dev != root.st_dev);
    ram_device = root.st_dev;
    data_device = st.st_dev;
    struct stat other;
    DATA_CHECK(stat("/data/dir", &other) == 0 && other.st_dev == st.st_dev);
    return 0;
}

static int fstat_matches(void) {
    struct stat a, b;
    int fd = open("/data/pub", O_RDONLY);
    DATA_CHECK(fd >= 0);
    DATA_CHECK(fstat(fd, &a) == 0 && stat("/data/pub", &b) == 0);
    DATA_CHECK(a.st_ino == b.st_ino && a.st_dev == b.st_dev && a.st_mode == b.st_mode);
    DATA_CHECK(a.st_size == 5000 && a.st_uid == 0 && a.st_mtime == DATA_TIME);
    DATA_CHECK(close(fd) == 0);
    return 0;
}

static int lstat_matches(void) {
    struct stat a, b;
    DATA_CHECK(lstat("/data/pub", &a) == 0 && stat("/data/pub", &b) == 0);
    DATA_CHECK(a.st_ino == b.st_ino && a.st_mode == b.st_mode && a.st_size == b.st_size);
    DATA_CHECK(lstat("/data/dir", &a) == 0 && S_ISDIR(a.st_mode));
    return 0;
}

static int stat_directories(void) {
    struct stat st;
    DATA_CHECK(stat("/data", &st) == 0);
    DATA_CHECK(S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0755 && st.st_ino == 1);
    DATA_CHECK(st.st_dev == data_device);
    DATA_CHECK(stat("/data/dir", &st) == 0);
    DATA_CHECK(S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0755 && st.st_uid == 0);
    DATA_CHECK(stat("/data/dir/", &st) == 0 && S_ISDIR(st.st_mode));
    DATA_CHECK(stat("/data/dir/../dir/./a", &st) == 0 && st.st_size == 10);
    return 0;
}

static int stat_owners(void) {
    struct stat st;
    DATA_CHECK(stat("/data/mine", &st) == 0);
    DATA_CHECK(st.st_uid == 1000 && st.st_gid == 100 && (st.st_mode & 07777) == 0640);
    DATA_CHECK(stat("/data/secret", &st) == 0);
    DATA_CHECK(st.st_uid == 0 && (st.st_mode & 07777) == 0600 && st.st_size == 100);
    DATA_CHECK(stat("/data/hidden", &st) == 0);
    DATA_CHECK(st.st_uid == 2000 && st.st_gid == 200 && (st.st_mode & 07777) == 0700);
    DATA_CHECK(stat("/data/hidden/inside", &st) == 0); /* as root: search passes */
    DATA_CHECK(st.st_uid == 2000 && st.st_size == 8);
    return 0;
}

static int readdir_numbers(void) {
    DIR *d = opendir("/data/dir");
    DATA_CHECK(d != NULL);
    int seen_a = 0, seen_b = 0, seen_c = 0, seen_dot = 0, seen_dotdot = 0, others = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        struct stat st;
        char path[64];
        if (strcmp(e->d_name, ".") == 0) {
            DATA_CHECK(stat("/data/dir", &st) == 0 && e->d_ino == st.st_ino);
            seen_dot++;
        } else if (strcmp(e->d_name, "..") == 0) {
            DATA_CHECK(stat("/data", &st) == 0 && e->d_ino == st.st_ino);
            seen_dotdot++;
        } else {
            snprintf(path, sizeof path, "/data/dir/%s", e->d_name);
            DATA_CHECK(stat(path, &st) == 0);
            DATA_CHECK(e->d_ino == st.st_ino && e->d_ino != 0);
            if (strcmp(e->d_name, "a") == 0) seen_a++;
            else if (strcmp(e->d_name, "b") == 0) seen_b++;
            else if (strcmp(e->d_name, "c") == 0) seen_c++;
            else others++;
        }
    }
    DATA_CHECK(seen_a == 1 && seen_b == 1 && seen_c == 1 && seen_dot == 1 && seen_dotdot == 1);
    DATA_CHECK(others == 0);
    DATA_CHECK(closedir(d) == 0);
    return 0;
}

/* Counts the entries of /data/many, each name once: the number, or -1. */
static int count_many(DIR *d, unsigned char *seen) {
    struct dirent *e;
    int total = 0;
    while ((e = readdir(d)) != NULL) {
        total++;
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        if (e->d_name[0] != 'f' || strlen(e->d_name) != 4) return -1;
        int n = (e->d_name[1] - '0') * 100 + (e->d_name[2] - '0') * 10 + (e->d_name[3] - '0');
        if (n < 0 || n >= DATA_MANY || seen[n]) return -1;
        seen[n] = 1;
    }
    return total;
}

static int readdir_many(void) {
    unsigned char seen[DATA_MANY];
    memset(seen, 0, sizeof seen);
    DIR *d = opendir("/data/many");
    DATA_CHECK(d != NULL);
    DATA_CHECK(count_many(d, seen) == DATA_MANY + 2);
    for (int i = 0; i < DATA_MANY; i++) DATA_CHECK(seen[i] == 1);
    DATA_CHECK(closedir(d) == 0);
    return 0;
}

static int rewind_tell_seek(void) {
    unsigned char seen[DATA_MANY];
    DIR *d = opendir("/data/many");
    DATA_CHECK(d != NULL);
    struct dirent *e;
    for (int i = 0; i < 10; i++) DATA_CHECK(readdir(d) != NULL);
    long mark = telldir(d);
    e = readdir(d);
    DATA_CHECK(e != NULL);
    char expected[NAME_MAX + 1];
    strncpy(expected, e->d_name, sizeof expected - 1);
    expected[sizeof expected - 1] = 0;
    for (int i = 0; i < 40; i++) DATA_CHECK(readdir(d) != NULL);
    seekdir(d, mark);
    e = readdir(d);
    DATA_CHECK(e != NULL && strcmp(e->d_name, expected) == 0);
    rewinddir(d);
    memset(seen, 0, sizeof seen);
    DATA_CHECK(count_many(d, seen) == DATA_MANY + 2);
    DATA_CHECK(closedir(d) == 0);
    return 0;
}

static int access_as_root(void) {
    DATA_CHECK(access("/data/pub", F_OK) == 0);
    DATA_CHECK(access("/data/pub", R_OK) == 0);
    DATA_CHECK(access("/data/secret", R_OK) == 0);
    errno = 0;
    DATA_CHECK(access("/data/pub", X_OK) == -1 && errno == EACCES); /* no execute bit at all */
    DATA_CHECK(access("/data/dir", X_OK) == 0);
    errno = 0;
    DATA_CHECK(access("/data/nothing", F_OK) == -1 && errno == ENOENT);
    return 0;
}

/* The scenarios of the child that changes its identity (the number is the argument). */
#define AS_USER_DESCRIPTION 1
#define AS_USER_MODES 2
#define AS_USER_HIDDEN 3

static int as_user_body(int scenario) {
    unsigned char buf[32];
    /* A description opened as root before the change. */
    int held = open("/data/secret", O_RDONLY);
    DATA_CHECK(held >= 0);
    DATA_CHECK(setgid(100) == 0);
    DATA_CHECK(setuid(1000) == 0);
    DATA_CHECK(getuid() == 1000 && geteuid() == 1000);
    if (scenario == AS_USER_DESCRIPTION) {
        /* It keeps its right to read, and a new open of the same file is refused. */
        DATA_CHECK(read_up_to(held, buf, 32) == 32 && pattern_is(buf, 0, 32, 2));
        errno = 0;
        DATA_CHECK(open("/data/secret", O_RDONLY) == -1 && errno == EACCES);
    } else if (scenario == AS_USER_MODES) {
        errno = 0;
        DATA_CHECK(access("/data/secret", R_OK) == -1 && errno == EACCES);
        DATA_CHECK(access("/data/pub", R_OK) == 0);
        DATA_CHECK(access("/data/pub", F_OK) == 0);
        int fd = open("/data/pub", O_RDONLY);
        DATA_CHECK(fd >= 0 && read_up_to(fd, buf, 32) == 32 && pattern_is(buf, 0, 32, 1));
        int mine = open("/data/mine", O_RDONLY); /* the owner of a 0640 file */
        DATA_CHECK(mine >= 0 && read_up_to(mine, buf, 32) == 32 && pattern_is(buf, 0, 32, 3));
        struct stat st;
        DATA_CHECK(stat("/data/secret", &st) == 0 && st.st_uid == 0); /* stat needs search only */
    } else {
        /* A directory of another owner at 0700: the 0644 file inside is not reached. */
        struct stat st;
        errno = 0;
        DATA_CHECK(stat("/data/hidden/inside", &st) == -1 && errno == EACCES);
        errno = 0;
        DATA_CHECK(open("/data/hidden/inside", O_RDONLY) == -1 && errno == EACCES);
        errno = 0;
        DATA_CHECK(access("/data/hidden/inside", R_OK) == -1 && errno == EACCES);
        errno = 0;
        DATA_CHECK(opendir("/data/hidden") == NULL && errno == EACCES);
        DATA_CHECK(stat("/data/hidden", &st) == 0 && st.st_uid == 2000);
    }
    return 0;
}

static int as_user(int scenario) {
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) _exit(as_user_body(scenario) == 0 ? 0 : 30 + scenario);
    int code = wait_ok(pid);
    if (code != 0) printf("posix-data: the child of scenario %d ended with %d\n", scenario, code);
    DATA_CHECK(code == 0);
    return 0;
}

static int description_survives_setuid(void) { return as_user(AS_USER_DESCRIPTION); }
static int modes_decide_for_user(void) { return as_user(AS_USER_MODES); }
static int closed_directory_hides_file(void) { return as_user(AS_USER_HIDDEN); }

static int chdir_and_relative(void) {
    char cwd[PATH_MAX];
    unsigned char buf[16];
    struct stat st;
    DATA_CHECK(chdir("/data/dir") == 0);
    DATA_CHECK(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/data/dir") == 0);
    int fd = open("a", O_RDONLY);
    DATA_CHECK(fd >= 0 && read_up_to(fd, buf, 16) == 10 && pattern_is(buf, 0, 10, 4));
    DATA_CHECK(close(fd) == 0);
    DATA_CHECK(stat("b", &st) == 0 && st.st_size == 11);
    DATA_CHECK(stat("../pub", &st) == 0 && st.st_size == 5000);
    DATA_CHECK(chdir("..") == 0);
    DATA_CHECK(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/data") == 0);
    fd = open("pub", O_RDONLY);
    DATA_CHECK(fd >= 0 && read_up_to(fd, buf, 16) == 16 && pattern_is(buf, 0, 16, 1));
    DATA_CHECK(close(fd) == 0);
    int dfd = open("/data/dir", O_RDONLY | O_DIRECTORY);
    DATA_CHECK(dfd >= 0);
    DATA_CHECK(chdir("/") == 0);
    DATA_CHECK(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/") == 0);
    DATA_CHECK(fchdir(dfd) == 0);
    DATA_CHECK(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/data/dir") == 0);
    DATA_CHECK(stat("c", &st) == 0 && st.st_size == 12);
    DATA_CHECK(close(dfd) == 0);
    DATA_CHECK(chdir("/") == 0);
    return 0;
}

static int at_calls(void) {
    unsigned char buf[16];
    struct stat st, plain;
    int dfd = open("/data/dir", O_RDONLY | O_DIRECTORY);
    DATA_CHECK(dfd >= 0);
    int fd = openat(dfd, "b", O_RDONLY);
    DATA_CHECK(fd >= 0 && read_up_to(fd, buf, 16) == 11 && pattern_is(buf, 0, 11, 5));
    DATA_CHECK(close(fd) == 0);
    DATA_CHECK(fstatat(dfd, "c", &st, 0) == 0 && st.st_size == 12);
    DATA_CHECK(stat("/data/dir/c", &plain) == 0 && st.st_ino == plain.st_ino && st.st_ino != 0);
    DATA_CHECK(fstatat(dfd, "../pub", &st, 0) == 0 && st.st_size == 5000);
    DATA_CHECK(faccessat(dfd, "a", R_OK, 0) == 0);
    errno = 0;
    DATA_CHECK(fstatat(dfd, "zzz", &st, 0) == -1 && errno == ENOENT);
    DATA_CHECK(fstatat(AT_FDCWD, "/data/pub", &st, 0) == 0 && st.st_size == 5000);
    DATA_CHECK(close(dfd) == 0);
    return 0;
}

static int fork_shares_position(void) {
    unsigned char buf[100];
    int fd = open("/data/pub", O_RDONLY);
    DATA_CHECK(fd >= 0 && read_up_to(fd, buf, 100) == 100);
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) {
        /* The child reads through the descriptor it inherited: the bytes after the parent's. */
        int ok = read_up_to(fd, buf, 100) == 100 && pattern_is(buf, 100, 100, 1) &&
                 lseek(fd, 0, SEEK_CUR) == 200;
        _exit(ok ? 0 : 1);
    }
    DATA_CHECK(wait_ok(pid) == 0);
    /* The description is shared: the child's read moved the parent's position too. */
    DATA_CHECK(lseek(fd, 0, SEEK_CUR) == 200);
    DATA_CHECK(read_up_to(fd, buf, 50) == 50 && pattern_is(buf, 200, 50, 1));
    DATA_CHECK(close(fd) == 0);
    return 0;
}

static int spawn_file(const char *file, const char *role, int fd, long offset, long count,
                      int *code) {
    char fdtext[16], offtext[24], counttext[24];
    snprintf(fdtext, sizeof fdtext, "%d", fd);
    snprintf(offtext, sizeof offtext, "%ld", offset);
    snprintf(counttext, sizeof counttext, "%ld", count);
    char *argv[] = {"posix-data", (char *)role, fdtext, offtext, counttext, NULL};
    pid_t pid = 0;
    if (posix_spawn(&pid, file, NULL, NULL, argv, environ) != 0) return -1;
    *code = wait_ok(pid);
    return 0;
}

static int spawn_child(const char *role, int fd, long offset, long count, int *code) {
    return spawn_file("/bin/posix-data", role, fd, offset, count, code);
}

static int spawn_keeps_descriptor(void) {
    unsigned char buf[100];
    int code = -9;
    int fd = open("/data/pub", O_RDONLY);
    DATA_CHECK(fd >= 0 && read_up_to(fd, buf, 100) == 100);
    DATA_CHECK(spawn_child("child-read", fd, 100, 50, &code) == 0);
    DATA_CHECK(code == 0);
    DATA_CHECK(lseek(fd, 0, SEEK_CUR) == 150); /* the new image read through the same description */
    DATA_CHECK(close(fd) == 0);
    return 0;
}

static int exec_keeps_descriptor(void) {
    unsigned char buf[10];
    int fd = open("/data/pub", O_RDONLY);
    DATA_CHECK(fd >= 0 && read_up_to(fd, buf, 10) == 10);
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) {
        char fdtext[16];
        snprintf(fdtext, sizeof fdtext, "%d", fd);
        char *argv[] = {"posix-data", "child-read", fdtext, "10", "20", NULL};
        execv("/bin/posix-data", argv);
        _exit(99);
    }
    DATA_CHECK(wait_ok(pid) == 0);
    DATA_CHECK(lseek(fd, 0, SEEK_CUR) == 30);
    DATA_CHECK(close(fd) == 0);
    return 0;
}

static int cloexec_is_closed(void) {
    unsigned char buf[8];
    int code = -9;
    int fd = open("/data/pub", O_RDONLY | O_CLOEXEC);
    DATA_CHECK(fd >= 0);
    DATA_CHECK(spawn_child("child-closed", fd, 0, 0, &code) == 0);
    DATA_CHECK(code == 0);
    DATA_CHECK(read_up_to(fd, buf, 8) == 8 && pattern_is(buf, 0, 8, 1)); /* ours is still open */
    DATA_CHECK(close(fd) == 0);
    return 0;
}

/* A descriptor marked FD_CLOFORK is not the child's. */
static int clofork_stays_with_the_parent(void) {
    unsigned char buf[8];
    int fd = open("/data/pub", O_RDONLY);
    DATA_CHECK(fd >= 0 && fcntl(fd, F_SETFD, FD_CLOFORK) == 0);
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) {
        errno = 0;
        _exit(read(fd, buf, sizeof buf) == -1 && errno == EBADF ? 0 : 1);
    }
    DATA_CHECK(wait_ok(pid) == 0);
    DATA_CHECK(read_up_to(fd, buf, 8) == 8 && pattern_is(buf, 0, 8, 1));
    DATA_CHECK(close(fd) == 0);
    return 0;
}

/* A set-ID program (the file is owned by user 1000, mode 4755) gets the descriptor and reads it:
 * the loader passes the session of the data service when it is the genuine one. */
static int setid_program_reads_descriptor(void) {
    unsigned char buf[100];
    int code = -9;
    int fd = open("/data/pub", O_RDONLY);
    DATA_CHECK(fd >= 0 && read_up_to(fd, buf, 100) == 100);
    DATA_CHECK(spawn_file("/bin/posix-data-suid", "child-read", fd, 100, 50, &code) == 0);
    DATA_CHECK(code == 0);
    DATA_CHECK(lseek(fd, 0, SEEK_CUR) == 150);
    DATA_CHECK(close(fd) == 0);
    return 0;
}

/* After seteuid the real identity still opens the way (access) and the effective one is refused
 * (faccessat with AT_EACCESS). */
static int real_and_effective_access(void) {
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) {
        if (seteuid(1000) != 0) _exit(1);
        if (access("/data/secret", R_OK) != 0) _exit(2);
        errno = 0;
        if (faccessat(AT_FDCWD, "/data/secret", R_OK, AT_EACCESS) != -1 || errno != EACCES) _exit(3);
        _exit(0);
    }
    DATA_CHECK(wait_ok(pid) == 0);
    return 0;
}

/* This program is built with the layer client (the feature `layer`, as every program is), and the
 * image has no layer service: the process service answers TakeRoot for its root with ABSENT, so the
 * first path of the root goes to the RAM service at once. It is the first path of this process: the
 * check runs first. With the answer UNREGISTERED the layer waits five seconds for a root that never
 * comes and then fails the call (the break `break-process-absent-wait`). */
static int no_layer_service_is_not_waited_for(void) {
    struct timespec begin, end;
    struct stat st;
    DATA_CHECK(clock_gettime(CLOCK_MONOTONIC, &begin) == 0);
    int found = stat("/bin/posix-data", &st);
    DATA_CHECK(clock_gettime(CLOCK_MONOTONIC, &end) == 0);
    long ms = (end.tv_sec - begin.tv_sec) * 1000 + (end.tv_nsec - begin.tv_nsec) / 1000000;
    DATA_CHECK(found == 0 && S_ISREG(st.st_mode));
    DATA_CHECK(ms < 1000);
    /* The second path takes the same way, and the device is the RAM service's own. */
    DATA_CHECK(stat("/bin", &st) == 0 && S_ISDIR(st.st_mode));
    return 0;
}

static int datax_is_the_ram_service(void) {
    struct stat st, here;
    if (mkdir("/datax", 0755) != 0) DATA_CHECK(errno == EEXIST);
    DATA_CHECK(stat("/datax", &here) == 0 && S_ISDIR(here.st_mode));
    DATA_CHECK(here.st_dev == ram_device);
    DATA_CHECK(here.st_dev != data_device);
    errno = 0;
    DATA_CHECK(stat("/datax/pub", &st) == -1 && errno == ENOENT);
    int fd = open("/datax/f", O_WRONLY | O_CREAT, 0644); /* the RAM service takes writes */
    DATA_CHECK(fd >= 0 && write(fd, "ram", 3) == 3 && close(fd) == 0);
    DATA_CHECK(stat("/datax/f", &st) == 0 && st.st_size == 3 && st.st_dev == ram_device);
    DATA_CHECK(unlink("/datax/f") == 0 && rmdir("/datax") == 0);
    return 0;
}

/* A symbolic link of the RAM service that leads onto /data: the service answers the walk with a
 * redirect and the layer continues at the data service, once. A loop of redirects is ELOOP. */
static int symlink_onto_data_redirects(void) {
    struct stat st;
    unsigned char buf[5000];
    DATA_CHECK(mkdir("/lnk", 0755) == 0);
    DATA_CHECK(symlink("/data", "/lnk/abs") == 0);
    DATA_CHECK(symlink("/data/dir", "/lnk/sub") == 0);
    DATA_CHECK(symlink("../data/pub", "/lnk/rel") == 0);
    DATA_CHECK(symlink("/data/../lnk/loop", "/lnk/loop") == 0);
    DATA_CHECK(symlink("/data/../lnk", "/lnk/back") == 0);
    /* The link itself is a name of the RAM service. */
    DATA_CHECK(lstat("/lnk/abs", &st) == 0 && S_ISLNK(st.st_mode) && st.st_dev == ram_device);
    /* open follows the redirect: through an absolute link, a link to a directory and a relative link. */
    int fd = open("/lnk/abs/pub", O_RDONLY);
    DATA_CHECK(fd >= 0 && read_up_to(fd, buf, sizeof buf) == 5000 && pattern_is(buf, 0, 5000, 1));
    DATA_CHECK(close(fd) == 0);
    fd = open("/lnk/sub/a", O_RDONLY);
    DATA_CHECK(fd >= 0 && read_up_to(fd, buf, 10) == 10 && pattern_is(buf, 0, 10, 4));
    DATA_CHECK(close(fd) == 0);
    fd = open("/lnk/rel", O_RDONLY);
    DATA_CHECK(fd >= 0 && read_up_to(fd, buf, 100) == 100 && pattern_is(buf, 0, 100, 1));
    DATA_CHECK(close(fd) == 0);
    /* openat from a directory of the RAM service. */
    int dir = open("/lnk", O_RDONLY | O_DIRECTORY);
    DATA_CHECK(dir >= 0);
    fd = openat(dir, "rel", O_RDONLY);
    DATA_CHECK(fd >= 0 && read_up_to(fd, buf, 100) == 100 && pattern_is(buf, 0, 100, 1));
    DATA_CHECK(close(fd) == 0);
    DATA_CHECK(close(dir) == 0);
    /* stat, fstatat and access name the file of the volume. */
    DATA_CHECK(stat("/lnk/abs/pub", &st) == 0 && st.st_size == 5000 && st.st_dev == data_device);
    DATA_CHECK(stat("/lnk/abs", &st) == 0 && S_ISDIR(st.st_mode) && st.st_dev == data_device);
    DATA_CHECK(stat("/lnk/rel", &st) == 0 && st.st_size == 5000 && st.st_dev == data_device);
    DATA_CHECK(fstatat(AT_FDCWD, "/lnk/sub/b", &st, 0) == 0 && st.st_size == 11);
    DATA_CHECK(access("/lnk/abs/pub", R_OK) == 0);
    errno = 0;
    DATA_CHECK(access("/lnk/abs/nothing", F_OK) == -1 && errno == ENOENT);
    errno = 0;
    DATA_CHECK(stat("/lnk/abs/nothing", &st) == -1 && errno == ENOENT);
    errno = 0;
    DATA_CHECK(open("/lnk/abs/nothing", O_RDONLY) == -1 && errno == ENOENT);
    /* A dot-dot that leaves the volume lands in the RAM service again: one level of redirect. */
    DATA_CHECK(stat("/lnk/back", &st) == 0 && S_ISDIR(st.st_mode) && st.st_dev == ram_device);
    /* A redirect that leads to a redirect again is a loop. */
    errno = 0;
    DATA_CHECK(open("/lnk/loop", O_RDONLY) == -1 && errno == ELOOP);
    errno = 0;
    DATA_CHECK(stat("/lnk/loop", &st) == -1 && errno == ELOOP);
    /* A program is never run from the volume. */
    char *argv[] = {"pub", NULL};
    errno = 0;
    DATA_CHECK(execv("/lnk/abs/pub", argv) == -1 && errno == EACCES);
    DATA_CHECK(unlink("/lnk/abs") == 0 && unlink("/lnk/sub") == 0 && unlink("/lnk/rel") == 0);
    DATA_CHECK(unlink("/lnk/loop") == 0 && unlink("/lnk/back") == 0 && rmdir("/lnk") == 0);
    return 0;
}

static int errno_for_bad_paths(void) {
    struct stat st;
    errno = 0;
    DATA_CHECK(stat("/data/nothing", &st) == -1 && errno == ENOENT);
    errno = 0;
    DATA_CHECK(stat("/data/nothing/x", &st) == -1 && errno == ENOENT);
    errno = 0;
    DATA_CHECK(stat("/data/pub/x", &st) == -1 && errno == ENOTDIR); /* a file used as a directory */
    errno = 0;
    DATA_CHECK(stat("/data/pub/", &st) == -1 && errno == ENOTDIR); /* a slash after a file */
    errno = 0;
    DATA_CHECK(open("/data/pub/", O_RDONLY) == -1 && errno == ENOTDIR);
    errno = 0;
    DATA_CHECK(open("/data/dir/zzz", O_RDONLY) == -1 && errno == ENOENT);
    errno = 0;
    DATA_CHECK(open("/data/pub", O_RDONLY | O_DIRECTORY) == -1 && errno == ENOTDIR);
    errno = 0;
    DATA_CHECK(opendir("/data/pub") == NULL && errno == ENOTDIR);
    errno = 0;
    DATA_CHECK(opendir("/data/nothing") == NULL && errno == ENOENT);
    int dfd = open("/data/dir", O_RDONLY | O_DIRECTORY);
    DATA_CHECK(dfd >= 0);
    unsigned char buf[4];
    errno = 0;
    DATA_CHECK(read(dfd, buf, sizeof buf) == -1 && errno == EISDIR);
    DATA_CHECK(close(dfd) == 0);
    return 0;
}

static int statvfs_of_the_volume(void) {
    struct statvfs v;
    DATA_CHECK(statvfs("/data", &v) == 0);
    DATA_CHECK(v.f_bsize == 4096 && v.f_frsize == 4096);
    DATA_CHECK(v.f_blocks > 0 && v.f_bfree <= v.f_blocks && v.f_bavail <= v.f_bfree);
    DATA_CHECK(v.f_namemax == 255);
    int fd = open("/data/pub", O_RDONLY);
    DATA_CHECK(fd >= 0);
    struct statvfs w;
    DATA_CHECK(fstatvfs(fd, &w) == 0 && w.f_blocks == v.f_blocks);
    DATA_CHECK(close(fd) == 0);
    return 0;
}

static int realpath_of_the_volume(void) {
    char out[PATH_MAX];
    DATA_CHECK(realpath("/data/dir/../pub", out) == out && strcmp(out, "/data/pub") == 0);
    DATA_CHECK(realpath("/data/dir/./a", out) == out && strcmp(out, "/data/dir/a") == 0);
    errno = 0;
    DATA_CHECK(realpath("/data/dir/zzz", out) == NULL && errno == ENOENT);
    return 0;
}

static int failures;

static void run_check(const char *name, int (*check)(void)) {
    if (check() == 0) {
        printf("posix-data: %s ok\n", name);
    } else {
        printf("posix-data: %s FAILED\n", name);
        failures++;
    }
}

/* ---- the checks of the write role (a volume made writable by the layer's write paths) ---- */

#include <pthread.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>

typedef int (*body_fn)(void);

/* Runs `body` in a child that has changed its ids first (group first, then user): 0 when the body
 * returned 0, the code it ended with otherwise. The child prints its own failures. */
static int as_ids(unsigned uid, unsigned gid, body_fn body) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (setgid(gid) != 0 || setuid(uid) != 0) _exit(90);
        _exit(body() == 0 ? 0 : 31);
    }
    return wait_ok(pid);
}

static void pause_ms(unsigned ms) {
    struct timespec t = {(time_t)(ms / 1000), (long)(ms % 1000) * 1000000L};
    nanosleep(&t, NULL);
}

/* Fills buf with `n` bytes of the write pattern of `salt` from `offset`. */
static void make_pattern(unsigned char *buf, unsigned long offset, unsigned long n, unsigned salt) {
    for (unsigned long i = 0; i < n; i++) buf[i] = pattern_at(salt, offset + i);
}

/* Writes the whole of `n` pattern bytes through `fd` (in as many calls as the layer needs). */
static int write_pattern(int fd, unsigned long n, unsigned salt) {
    unsigned char buf[3000];
    unsigned long done = 0;
    while (done < n) {
        unsigned long k = n - done < sizeof buf ? n - done : sizeof buf;
        make_pattern(buf, done, k, salt);
        ssize_t w = write(fd, buf, k);
        if (w <= 0) return -1;
        done += (unsigned long)w;
    }
    return 0;
}

/* Whether the file at `path` is exactly `n` bytes of the pattern of `salt`. */
static int file_is_pattern(const char *path, unsigned long n, unsigned salt) {
    unsigned char buf[2048];
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    unsigned long at = 0;
    for (;;) {
        ssize_t r = read(fd, buf, sizeof buf);
        if (r < 0) {
            close(fd);
            return 0;
        }
        if (r == 0) break;
        if (!pattern_is(buf, at, (unsigned long)r, salt)) {
            close(fd);
            return 0;
        }
        at += (unsigned long)r;
    }
    close(fd);
    return at == n;
}

static int umask_and_owner(void) {
    struct stat st;
    mode_t old = umask(027);
    int fd = open("/data/w-umask", O_WRONLY | O_CREAT | O_EXCL, 0666);
    umask(old);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    DATA_CHECK(stat("/data/w-umask", &st) == 0);
    DATA_CHECK((st.st_mode & 07777) == 0640 && st.st_uid == 0 && st.st_gid == 0);
    DATA_CHECK(S_ISREG(st.st_mode) && st.st_size == 0 && st.st_nlink == 1);
    DATA_CHECK(unlink("/data/w-umask") == 0);
    return 0;
}

static int create_as_user_body(void) {
    struct stat st;
    int fd = open("/data/w-shared/u", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    DATA_CHECK(stat("/data/w-shared/u", &st) == 0);
    DATA_CHECK(st.st_uid == 1000 && st.st_gid == 100);
    DATA_CHECK(mkdir("/data/w-shared/ud", 0755) == 0);
    DATA_CHECK(stat("/data/w-shared/ud", &st) == 0 && st.st_uid == 1000 && S_ISDIR(st.st_mode));
    return 0;
}

static int owner_from_the_effective_uid(void) {
    DATA_CHECK(mkdir("/data/w-shared", 0777) == 0);
    DATA_CHECK(chmod("/data/w-shared", 0777) == 0);
    DATA_CHECK(as_ids(1000, 100, create_as_user_body) == 0);
    DATA_CHECK(rmdir("/data/w-shared/ud") == 0 && unlink("/data/w-shared/u") == 0);
    DATA_CHECK(rmdir("/data/w-shared") == 0);
    return 0;
}

/* Compares two byte strings; on a difference prints the first differing offset and the bytes around it. */
static int same_bytes(const char *what, const unsigned char *want, const unsigned char *got, unsigned long n) {
    for (unsigned long i = 0; i < n; i++) {
        if (want[i] == got[i]) continue;
        printf("posix-data: %s differs at offset %lu of %lu: wanted %02x %02x %02x, got %02x %02x %02x\n", what, i, n,
               want[i], i + 1 < n ? want[i + 1] : 0, i + 2 < n ? want[i + 2] : 0, got[i],
               i + 1 < n ? got[i + 1] : 0, i + 2 < n ? got[i + 2] : 0);
        return 1;
    }
    return 0;
}

static int write_pwrite_and_read_back(void) {
    unsigned char buf[100];
    int fd = open("/data/w-rw", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    /* 5000 bytes in one call: several messages of the layer (1,012 bytes at most). */
    unsigned char big[5000];
    make_pattern(big, 0, sizeof big, 3);
    DATA_CHECK(write(fd, big, sizeof big) == (ssize_t)sizeof big);
    DATA_CHECK(lseek(fd, 0, SEEK_CUR) == 5000);
    make_pattern(buf, 0, sizeof buf, 9);
    DATA_CHECK(pwrite(fd, buf, sizeof buf, 1000) == (ssize_t)sizeof buf);
    DATA_CHECK(lseek(fd, 0, SEEK_CUR) == 5000); /* pwrite leaves the position */
    /* A pwrite of more than one message (a message of PWRITE holds 1,004 bytes) at an offset that is
     * not a message boundary: 3,000 bytes of salt 10 at 2000, which overwrite the bytes 2000 to 4999
     * of the write above (the 100 bytes of salt 9 at 1000 stay), and a pread of as much. */
    unsigned char wide[3000], wide_back[3000];
    make_pattern(wide, 0, sizeof wide, 10);
    DATA_CHECK(pwrite(fd, wide, sizeof wide, 2000) == (ssize_t)sizeof wide);
    DATA_CHECK(pread(fd, wide_back, sizeof wide_back, 2000) == (ssize_t)sizeof wide_back);
    DATA_CHECK(same_bytes("pread of the pwrite at 2000", wide, wide_back, sizeof wide) == 0);
    DATA_CHECK(lseek(fd, 0, SEEK_CUR) == 5000);
    DATA_CHECK(close(fd) == 0);
    /* The whole file read back: [0,1000) salt 3, [1000,1100) salt 9, [1100,2000) salt 3 from offset
     * 1100, [2000,5000) salt 10 from offset 0. */
    unsigned char back[5000];
    fd = open("/data/w-rw", O_RDONLY);
    DATA_CHECK(fd >= 0 && read_up_to(fd, back, sizeof back) == 5000);
    DATA_CHECK(pattern_is(back, 0, 1000, 3));
    DATA_CHECK(pattern_is(back + 1000, 0, 100, 9));
    DATA_CHECK(pattern_is(back + 1100, 1100, 900, 3));
    DATA_CHECK(same_bytes("the pwrite at 2000 read whole", wide, back + 2000, sizeof wide) == 0);
    DATA_CHECK(close(fd) == 0);
    DATA_CHECK(unlink("/data/w-rw") == 0);
    return 0;
}

#define APPEND_LINES 1000
/* "%c%04d-%.44s\n": a letter, four digits, a dash, 44 characters and the newline. */
#define APPEND_LINE_BYTES 51

/* One process appends APPEND_LINES lines of a letter, each of 51 bytes (one message). */
static int append_lines(const char *path, char letter) {
    int fd = open(path, O_WRONLY | O_APPEND);
    if (fd < 0) return 1;
    for (int i = 0; i < APPEND_LINES; i++) {
        char line[96];
        int n = snprintf(line, sizeof line, "%c%04d-%.44s\n", letter, i,
                         "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJ");
        if (write(fd, line, (size_t)n) != n) return 2;
    }
    return close(fd) == 0 ? 0 : 3;
}

static int append_from_two_processes(void) {
    int fd = open("/data/w-append", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    char *argv[] = {"posix-data", "append-child", "B", NULL};
    pid_t pid = 0;
    DATA_CHECK(posix_spawn(&pid, "/bin/posix-data", NULL, NULL, argv, environ) == 0);
    DATA_CHECK(append_lines("/data/w-append", 'A') == 0);
    DATA_CHECK(wait_ok(pid) == 0);
    /* 2,000 lines of 51 bytes, whole: none cut by the other writer, each number once per letter. */
    static unsigned char seen[2][APPEND_LINES];
    memset(seen, 0, sizeof seen);
    FILE *f = fopen("/data/w-append", "r");
    DATA_CHECK(f != NULL);
    char line[128];
    int lines = 0;
    while (fgets(line, sizeof line, f) != NULL) {
        int number = 0;
        if (strlen(line) != APPEND_LINE_BYTES || (line[0] != 'A' && line[0] != 'B') || line[5] != '-') {
            printf("posix-data: a line is cut or mixed: %.60s\n", line);
            fclose(f);
            return 20;
        }
        for (int k = 1; k <= 4; k++) number = number * 10 + (line[k] - '0');
        DATA_CHECK(number >= 0 && number < APPEND_LINES);
        DATA_CHECK(!seen[line[0] == 'B'][number]);
        seen[line[0] == 'B'][number] = 1;
        lines++;
    }
    fclose(f);
    DATA_CHECK(lines == 2 * APPEND_LINES);
    DATA_CHECK(unlink("/data/w-append") == 0);
    return 0;
}

static int fork_shares_the_write_position(void) {
    int fd = open("/data/w-fork", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    unsigned char buf[100];
    make_pattern(buf, 0, 100, 4);
    DATA_CHECK(write(fd, buf, 100) == 100);
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) {
        make_pattern(buf, 100, 100, 4);
        _exit(write(fd, buf, 100) == 100 && lseek(fd, 0, SEEK_CUR) == 200 ? 0 : 1);
    }
    DATA_CHECK(wait_ok(pid) == 0);
    DATA_CHECK(lseek(fd, 0, SEEK_CUR) == 200); /* the child's write moved ours */
    make_pattern(buf, 200, 100, 4);
    DATA_CHECK(write(fd, buf, 100) == 100);
    DATA_CHECK(close(fd) == 0);
    DATA_CHECK(file_is_pattern("/data/w-fork", 300, 4));
    DATA_CHECK(unlink("/data/w-fork") == 0);
    return 0;
}

static int ftruncate_grows_with_zeros(void) {
    unsigned char buf[400];
    int fd = open("/data/w-trunc", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && write_pattern(fd, 300, 5) == 0);
    DATA_CHECK(ftruncate(fd, 10000) == 0);
    struct stat st;
    DATA_CHECK(fstat(fd, &st) == 0 && st.st_size == 10000);
    DATA_CHECK(pread(fd, buf, 400, 200) == 400);
    DATA_CHECK(pattern_is(buf, 200, 100, 5));
    for (int i = 100; i < 400; i++) DATA_CHECK(buf[i] == 0);
    DATA_CHECK(ftruncate(fd, 150) == 0 && fstat(fd, &st) == 0 && st.st_size == 150);
    DATA_CHECK(close(fd) == 0);
    DATA_CHECK(truncate("/data/w-trunc", 20) == 0 && stat("/data/w-trunc", &st) == 0 && st.st_size == 20);
    DATA_CHECK(file_is_pattern("/data/w-trunc", 20, 5));
    /* O_TRUNC empties it; O_APPEND writes at the end whatever the position. */
    fd = open("/data/w-trunc", O_WRONLY | O_TRUNC);
    DATA_CHECK(fd >= 0 && fstat(fd, &st) == 0 && st.st_size == 0 && close(fd) == 0);
    fd = open("/data/w-trunc", O_WRONLY | O_APPEND);
    DATA_CHECK(fd >= 0 && write(fd, "abc", 3) == 3 && lseek(fd, 0, SEEK_SET) == 0 && write(fd, "def", 3) == 3);
    DATA_CHECK(close(fd) == 0 && stat("/data/w-trunc", &st) == 0 && st.st_size == 6);
    DATA_CHECK(unlink("/data/w-trunc") == 0);
    return 0;
}

static int fsync_returns(void) {
    int fd = open("/data/w-sync", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && write_pattern(fd, 2000, 6) == 0);
    DATA_CHECK(fsync(fd) == 0 && fdatasync(fd) == 0);
    DATA_CHECK(close(fd) == 0 && file_is_pattern("/data/w-sync", 2000, 6));
    int sync_fd = open("/data/w-sync", O_WRONLY | O_SYNC);
    DATA_CHECK(sync_fd >= 0 && write(sync_fd, "x", 1) == 1 && close(sync_fd) == 0);
    DATA_CHECK(unlink("/data/w-sync") == 0);
    return 0;
}

static volatile sig_atomic_t cut_signals;
static volatile int cut_stop;
static void on_cut_signal(int sig) {
    (void)sig;
    cut_signals++;
}
static void *cut_kicker(void *arg) {
    pthread_t target = *(pthread_t *)arg;
    while (!cut_stop) {
        pause_ms(5);
        if (!cut_stop) pthread_kill(target, SIGUSR1);
    }
    return NULL;
}

/* Large writes with O_SYNC and O_APPEND under a caught signal without SA_RESTART: each call
 * answers the bytes it added to the file, or EINTR with none added. The layer sends an
 * interrupted part again, so the row proves the bytes; the path of a call that a signal cuts is
 * covered by the host tests of the layer (posix-fs). */
static int sync_writes_under_signals(void) {
    enum { SIZE = 128 * 1024, CALLS = 12 };
    static unsigned char out[SIZE], back[SIZE];
    make_pattern(out, 0, SIZE, 9);
    int fd = open("/data/w-cut", O_RDWR | O_CREAT | O_EXCL | O_SYNC | O_APPEND, 0644);
    DATA_CHECK(fd >= 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_cut_signal;
    sigemptyset(&sa.sa_mask);
    DATA_CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
    pthread_t me = pthread_self(), kicker_thread;
    cut_stop = 0;
    cut_signals = 0;
    DATA_CHECK(pthread_create(&kicker_thread, NULL, cut_kicker, &me) == 0);
    int wrong = 0, cut = 0;
    for (int i = 0; i < CALLS; i++) {
        struct stat before, after;
        if (ftruncate(fd, 0) != 0 && errno != EINTR) wrong++;
        if (fstat(fd, &before) != 0) wrong++;
        errno = 0;
        ssize_t n = write(fd, out, SIZE);
        int failed = errno;
        if (fstat(fd, &after) != 0) wrong++;
        if (n < SIZE) cut++;
        if (n < 0) {
            if (failed != EINTR || after.st_size != before.st_size) wrong++;
        } else if (after.st_size - before.st_size != n ||
                   pread(fd, back, n, before.st_size) != n || memcmp(back, out, n) != 0) {
            wrong++;
        }
    }
    cut_stop = 1;
    DATA_CHECK(pthread_join(kicker_thread, NULL) == 0);
    sa.sa_handler = SIG_DFL;
    DATA_CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
    printf("posix-data: %d signals during %d synced writes, %d of them cut\n", (int)cut_signals,
           CALLS, cut);
    DATA_CHECK(wrong == 0 && cut_signals > 0);
    DATA_CHECK(close(fd) == 0 && unlink("/data/w-cut") == 0);
    return 0;
}

static int unlink_while_open(void) {
    unsigned char buf[200];
    struct stat st;
    int fd = open("/data/w-gone", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && write_pattern(fd, 200, 7) == 0);
    DATA_CHECK(unlink("/data/w-gone") == 0);
    DATA_CHECK(fstat(fd, &st) == 0 && st.st_nlink == 0 && st.st_size == 200);
    errno = 0;
    DATA_CHECK(stat("/data/w-gone", &st) == -1 && errno == ENOENT);
    DATA_CHECK(pread(fd, buf, 200, 0) == 200 && pattern_is(buf, 0, 200, 7));
    DATA_CHECK(pwrite(fd, "tail", 4, 200) == 4);
    DATA_CHECK(fstat(fd, &st) == 0 && st.st_size == 204);
    DATA_CHECK(close(fd) == 0);
    /* The name can be made anew, a new file. */
    fd = open("/data/w-gone", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && fstat(fd, &st) == 0 && st.st_size == 0 && close(fd) == 0);
    DATA_CHECK(unlink("/data/w-gone") == 0);
    return 0;
}

static int rename_over_an_open_file(void) {
    unsigned char buf[8];
    int fd = open("/data/w-ra", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && write(fd, "oldbytes", 8) == 8);
    int other = open("/data/w-rb", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(other >= 0 && write(other, "newbytes", 8) == 8 && close(other) == 0);
    DATA_CHECK(rename("/data/w-rb", "/data/w-ra") == 0);
    DATA_CHECK(pread(fd, buf, 8, 0) == 8 && memcmp(buf, "oldbytes", 8) == 0);
    DATA_CHECK(close(fd) == 0);
    fd = open("/data/w-ra", O_RDONLY);
    DATA_CHECK(fd >= 0 && read(fd, buf, 8) == 8 && memcmp(buf, "newbytes", 8) == 0);
    DATA_CHECK(close(fd) == 0);
    struct stat st;
    errno = 0;
    DATA_CHECK(stat("/data/w-rb", &st) == -1 && errno == ENOENT);
    DATA_CHECK(unlink("/data/w-ra") == 0);
    return 0;
}

static int rename_directories_and_across(void) {
    struct stat st;
    DATA_CHECK(mkdir("/data/w-d1", 0755) == 0 && mkdir("/data/w-d2", 0755) == 0);
    int fd = open("/data/w-d1/f", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && write(fd, "x", 1) == 1 && close(fd) == 0);
    DATA_CHECK(rename("/data/w-d1/f", "/data/w-d2/g") == 0);
    errno = 0;
    DATA_CHECK(stat("/data/w-d1/f", &st) == -1 && errno == ENOENT);
    DATA_CHECK(stat("/data/w-d2/g", &st) == 0 && st.st_size == 1);
    DATA_CHECK(rename("/data/w-d2", "/data/w-d3") == 0);
    DATA_CHECK(stat("/data/w-d3/g", &st) == 0);
    errno = 0;
    DATA_CHECK(stat("/data/w-d2", &st) == -1 && errno == ENOENT);
    /* A directory into its own subtree is EINVAL. */
    errno = 0;
    DATA_CHECK(rename("/data/w-d3", "/data/w-d3/inner") == -1 && errno == EINVAL);
    /* Across the mount: the RAM file service is another file system. */
    errno = 0;
    DATA_CHECK(rename("/data/w-d3/g", "/tmp/w-moved") == -1 && errno == EXDEV);
    errno = 0;
    DATA_CHECK(rename("/tmp", "/data/w-tmp") == -1 && errno == EXDEV);
    DATA_CHECK(unlink("/data/w-d3/g") == 0 && rmdir("/data/w-d3") == 0 && rmdir("/data/w-d1") == 0);
    return 0;
}

static int rmdir_non_empty_and_cwd(void) {
    char cwd[PATH_MAX];
    DATA_CHECK(mkdir("/data/w-rm", 0755) == 0);
    int fd = open("/data/w-rm/f", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    errno = 0;
    DATA_CHECK(rmdir("/data/w-rm") == -1 && (errno == ENOTEMPTY || errno == EEXIST));
    DATA_CHECK(unlink("/data/w-rm/f") == 0);
    errno = 0;
    DATA_CHECK(unlink("/data/w-rm") == -1 && errno == EPERM);
    DATA_CHECK(chdir("/data/w-rm") == 0);
    errno = 0;
    DATA_CHECK(rmdir("/data/w-rm") == -1 && errno == EBUSY); /* the current directory */
    DATA_CHECK(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/data/w-rm") == 0);
    DATA_CHECK(chdir("/") == 0 && rmdir("/data/w-rm") == 0);
    return 0;
}

static int times_and_chmod_of_an_open_file(void) {
    struct stat before, after;
    int fd = open("/data/w-times", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && write(fd, "abc", 3) == 3 && fsync(fd) == 0);
    DATA_CHECK(fstat(fd, &before) == 0);
    pause_ms(1100);
    DATA_CHECK(write(fd, "def", 3) == 3 && fsync(fd) == 0 && fstat(fd, &after) == 0);
    DATA_CHECK(after.st_mtime > before.st_mtime && after.st_ctime >= after.st_mtime);
    before = after;
    pause_ms(1100);
    /* chmod 000: the description opened before keeps its right to write, ctime moves. */
    DATA_CHECK(chmod("/data/w-times", 0000) == 0);
    DATA_CHECK(write(fd, "ghi", 3) == 3);
    DATA_CHECK(fstat(fd, &after) == 0 && (after.st_mode & 07777) == 0000);
    DATA_CHECK(after.st_ctime > before.st_ctime);
    errno = 0;
    DATA_CHECK(open("/data/w-times", O_RDONLY) == 0 || errno == 0); /* root passes whatever the mode */
    DATA_CHECK(close(fd) == 0 && unlink("/data/w-times") == 0);
    return 0;
}

static int chown_by_user_body(void) {
    int fd = open("/data/w-owned", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    errno = 0;
    DATA_CHECK(chown("/data/w-owned", 2000, (gid_t)-1) == -1 && errno == EPERM);
    DATA_CHECK(chown("/data/w-owned", (uid_t)-1, 100) == 0); /* its own group */
    DATA_CHECK(chmod("/data/w-owned", 0600) == 0);
    return 0;
}


/* NGROUPS_MAX 32: the 32nd supplementary group grants access on /data, the 31st does not reach it. */
static int groups32_list(gid_t *list, int count) {
    for (int i = 0; i < 32; i++) list[i] = (gid_t)(5000 + i);
    return setgroups((size_t)count, list);
}
static int groups32_open_body(void) {
    gid_t list[32];
    DATA_CHECK(groups32_list(list, 32) == 0);
    DATA_CHECK(setgid(2000) == 0 && setuid(1000) == 0);
    int fd = open("/data/w-g32", O_RDWR);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    return 0;
}
static int groups32_refused_body(void) {
    gid_t list[32];
    DATA_CHECK(groups32_list(list, 31) == 0);
    DATA_CHECK(setgid(2000) == 0 && setuid(1000) == 0);
    errno = 0;
    DATA_CHECK(open("/data/w-g32", O_RDWR) == -1 && errno == EACCES);
    return 0;
}
static int group_32_grants_access(void) {
    int fd = open("/data/w-g32", O_WRONLY | O_CREAT | O_EXCL, 0600);
    DATA_CHECK(fd >= 0 && fchown(fd, 0, 5031) == 0 && fchmod(fd, 0070) == 0 && close(fd) == 0);
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) _exit(groups32_open_body() == 0 ? 0 : 31);
    DATA_CHECK(wait_ok(pid) == 0);
    pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) _exit(groups32_refused_body() == 0 ? 0 : 32);
    DATA_CHECK(wait_ok(pid) == 0);
    DATA_CHECK(unlink("/data/w-g32") == 0);
    return 0;
}

/* Pathnames of up to 4095 bytes below /data: the library resolves the directory part in pieces. */
static char *dl_name(const char *dir, const char *name, size_t total) {
    size_t d = strlen(dir), n = strlen(name);
    char *text = malloc(total + 1);
    if (!text) return NULL;
    memcpy(text, dir, d);
    size_t at = d;
    if (d == 0 || dir[d - 1] != '/') text[at++] = '/';
    while (at + n + 2 <= total) { text[at++] = '.'; text[at++] = '/'; }
    while (at + n < total) text[at++] = '/';
    memcpy(text + at, name, n);
    text[at + n] = 0;
    return text;
}
static int dl_exists(const char *path) {
    struct stat info;
    return stat(path, &info) == 0;
}
static int long_paths_on_data(void) {
    char *file = dl_name("/data", "w-lp-file", 4000);
    char *other = dl_name("/data", "w-lp-other", 3000);
    char *folder = dl_name("/data", "w-lp-dir", 3500);
    DATA_CHECK(file && other && folder);
    int fd = open(file, O_CREAT | O_EXCL | O_RDWR, 0644);
    DATA_CHECK(fd >= 0 && write(fd, "x", 1) == 1 && close(fd) == 0);
    errno = 0;
    DATA_CHECK(open(file, O_CREAT | O_EXCL | O_RDWR, 0644) == -1 && errno == EEXIST);
    struct stat info;
    DATA_CHECK(dl_exists("/data/w-lp-file") && stat(file, &info) == 0 && info.st_size == 1);
    DATA_CHECK(lstat(file, &info) == 0 && access(file, R_OK) == 0);
    DATA_CHECK(chmod(file, 0600) == 0 && stat("/data/w-lp-file", &info) == 0 && (info.st_mode & 0777) == 0600);
    fd = open(file, O_RDONLY);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    DATA_CHECK(mkdir(folder, 0755) == 0 && dl_exists("/data/w-lp-dir") && rmdir(folder) == 0);
    DATA_CHECK(rename(file, "/data/w-lp-file2") == 0 && dl_exists("/data/w-lp-file2") && !dl_exists("/data/w-lp-file"));
    DATA_CHECK(rename("/data/w-lp-file2", file) == 0 && dl_exists("/data/w-lp-file"));
    DATA_CHECK(rename(file, other) == 0 && dl_exists("/data/w-lp-other"));
    char *real = realpath(other, NULL);
    DATA_CHECK(real && strcmp(real, "/data/w-lp-other") == 0);
    free(real);
    char *home = dl_name("/data", "", 3800);
    char here[512];
    DATA_CHECK(home && chdir(home) == 0 && getcwd(here, sizeof here) && strcmp(here, "/data") == 0);
    DATA_CHECK(chdir("/") == 0);
    DIR *directory = opendir(home);
    DATA_CHECK(directory != NULL && closedir(directory) == 0);
    free(home);
    DATA_CHECK(unlink(other) == 0 && !dl_exists("/data/w-lp-other"));
    /* A name past 511 bytes is ENAMETOOLONG and leaves nothing behind. */
    char a[256], b[256], deep[600];
    memset(a, 'a', 240); a[240] = 0;
    memset(b, 'b', 240); b[240] = 0;
    snprintf(deep, sizeof deep, "/data/%s", a);
    DATA_CHECK(mkdir(deep, 0755) == 0);
    snprintf(deep, sizeof deep, "/data/%s/%s", a, b);
    DATA_CHECK(mkdir(deep, 0755) == 0);
    char *over = dl_name(deep, "name-past-the-limit-of-the-path-xxxxxx", 1200);
    errno = 0;
    DATA_CHECK(over && open(over, O_CREAT | O_EXCL | O_RDWR, 0644) == -1 && errno == ENAMETOOLONG);
    DIR *listing = opendir(deep);
    int entries = 0;
    DATA_CHECK(listing != NULL);
    for (struct dirent *entry; (entry = readdir(listing)) != NULL;) if (entry->d_name[0] != '.') entries++;
    closedir(listing);
    DATA_CHECK(entries == 0);
    free(over);
    snprintf(deep, sizeof deep, "/data/%s/%s", a, b);
    DATA_CHECK(rmdir(deep) == 0);
    snprintf(deep, sizeof deep, "/data/%s", a);
    DATA_CHECK(rmdir(deep) == 0);
    free(file); free(other); free(folder);
    return 0;
}

static int chown_by_a_user_is_refused(void) {
    DATA_CHECK(mkdir("/data/w-shared", 0777) == 0 && chmod("/data/w-shared", 0777) == 0);
    DATA_CHECK(chmod("/data", 0777) == 0);
    DATA_CHECK(as_ids(1000, 100, chown_by_user_body) == 0);
    struct stat st;
    DATA_CHECK(stat("/data/w-owned", &st) == 0 && st.st_uid == 1000 && (st.st_mode & 07777) == 0600);
    DATA_CHECK(unlink("/data/w-owned") == 0 && rmdir("/data/w-shared") == 0);
    DATA_CHECK(chmod("/data", 0755) == 0);
    return 0;
}

static int sticky_a_body(void) {
    int fd = open("/data/w-sticky/a", O_WRONLY | O_CREAT | O_EXCL, 0644);
    return fd >= 0 && close(fd) == 0 ? 0 : 1;
}

static int sticky_b_body(void) {
    errno = 0;
    DATA_CHECK(unlink("/data/w-sticky/a") == -1 && errno == EPERM);
    errno = 0;
    DATA_CHECK(rename("/data/w-sticky/a", "/data/w-sticky/b") == -1 && errno == EPERM);
    int fd = open("/data/w-sticky/b2", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    DATA_CHECK(unlink("/data/w-sticky/b2") == 0);
    return 0;
}

static int sticky_directory(void) {
    DATA_CHECK(mkdir("/data/w-sticky", 0777) == 0 && chmod("/data/w-sticky", 01777) == 0);
    DATA_CHECK(as_ids(1000, 100, sticky_a_body) == 0);
    DATA_CHECK(as_ids(2000, 200, sticky_b_body) == 0);
    struct stat st;
    DATA_CHECK(stat("/data/w-sticky/a", &st) == 0); /* still there */
    DATA_CHECK(unlink("/data/w-sticky/a") == 0 && rmdir("/data/w-sticky") == 0);
    return 0;
}

static int other_user_cannot_write_body(void) {
    errno = 0;
    DATA_CHECK(open("/data/w-ro", O_WRONLY) == -1 && errno == EACCES);
    errno = 0;
    DATA_CHECK(open("/data/w-ro", O_RDWR | O_TRUNC) == -1 && errno == EACCES);
    errno = 0;
    DATA_CHECK(truncate("/data/w-ro", 0) == -1 && errno == EACCES);
    int fd = open("/data/w-ro", O_RDONLY);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    errno = 0;
    DATA_CHECK(open("/data/w-ro-dir/x", O_WRONLY | O_CREAT, 0644) == -1 && errno == EACCES);
    errno = 0;
    DATA_CHECK(unlink("/data/w-ro") == -1 && errno == EACCES);
    return 0;
}

static int a_non_owner_cannot_write(void) {
    int fd = open("/data/w-ro", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && write(fd, "keep", 4) == 4 && close(fd) == 0);
    DATA_CHECK(mkdir("/data/w-ro-dir", 0755) == 0);
    DATA_CHECK(as_ids(1000, 100, other_user_cannot_write_body) == 0);
    struct stat st;
    DATA_CHECK(stat("/data/w-ro", &st) == 0 && st.st_size == 4);
    DATA_CHECK(unlink("/data/w-ro") == 0 && rmdir("/data/w-ro-dir") == 0);
    return 0;
}

static int setuid_then_write_body(void) {
    int fd = open("/data/w-sw", O_WRONLY);
    DATA_CHECK(fd >= 0);
    DATA_CHECK(setuid(1000) == 0);
    /* The description keeps the right it was opened with; a new open is checked by the new identity. */
    DATA_CHECK(write(fd, "after", 5) == 5);
    errno = 0;
    DATA_CHECK(open("/data/w-sw", O_WRONLY) == -1 && errno == EACCES);
    return 0;
}

static int setuid_then_write(void) {
    int fd = open("/data/w-sw", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) _exit(setuid_then_write_body() == 0 ? 0 : 31);
    DATA_CHECK(wait_ok(pid) == 0);
    struct stat st;
    DATA_CHECK(stat("/data/w-sw", &st) == 0 && st.st_size == 5);
    DATA_CHECK(unlink("/data/w-sw") == 0);
    return 0;
}

static int child_write(char **argv) {
    int fd = atoi(argv[2]);
    return write(fd, "from the child", 14) == 14 ? 0 : 6;
}

static int setid_program_writes_through_a_descriptor(void) {
    int fd = open("/data/w-suid", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    char fdtext[16];
    snprintf(fdtext, sizeof fdtext, "%d", fd);
    char *argv[] = {"posix-data", "child-write", fdtext, NULL};
    pid_t pid = 0;
    DATA_CHECK(posix_spawn(&pid, "/bin/posix-data-suid", NULL, NULL, argv, environ) == 0);
    DATA_CHECK(wait_ok(pid) == 0);
    DATA_CHECK(close(fd) == 0);
    struct stat st;
    DATA_CHECK(stat("/data/w-suid", &st) == 0 && st.st_size == 14);
    DATA_CHECK(unlink("/data/w-suid") == 0);
    return 0;
}

static volatile sig_atomic_t fsize_signals;

static void on_fsize(int sig) {
    (void)sig;
    fsize_signals++;
}

static int fsize_body(void) {
    struct rlimit limit = {1000, 1000};
    unsigned char buf[600];
    DATA_CHECK(signal(SIGXFSZ, on_fsize) != SIG_ERR);
    DATA_CHECK(setrlimit(RLIMIT_FSIZE, &limit) == 0);
    int fd = open("/data/w-fsize", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    make_pattern(buf, 0, sizeof buf, 8);
    DATA_CHECK(write(fd, buf, 600) == 600);
    DATA_CHECK(write(fd, buf, 600) == 400); /* the part that fits */
    errno = 0;
    DATA_CHECK(write(fd, buf, 100) == -1 && errno == EFBIG);
    DATA_CHECK(fsize_signals >= 1);
    struct stat st;
    DATA_CHECK(fstat(fd, &st) == 0 && st.st_size == 1000);
    DATA_CHECK(close(fd) == 0);
    return 0;
}

static int fsize_efbig_and_sigxfsz(void) {
    DATA_CHECK(as_ids(0, 0, fsize_body) == 0);
    DATA_CHECK(unlink("/data/w-fsize") == 0);
    return 0;
}

/* A process starts with no limit on the size of a file: the room of the volume is the bound. */
static int file_past_8_mib(void) {
    const size_t piece = 65536; /* of `big_buf`: one more static buffer is past the quota of the lend rows */
    struct rlimit limit;
    DATA_CHECK(getrlimit(RLIMIT_FSIZE, &limit) == 0);
    DATA_CHECK(limit.rlim_cur == RLIM_INFINITY && limit.rlim_max == RLIM_INFINITY);
    int fd = open("/data/w-large", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    for (int i = 0; i < 9 * 16; i++) DATA_CHECK(write(fd, big_buf, piece) == (ssize_t)piece);
    struct stat st;
    DATA_CHECK(fstat(fd, &st) == 0 && st.st_size == 9 * 1024 * 1024);
    DATA_CHECK(close(fd) == 0);
    DATA_CHECK(unlink("/data/w-large") == 0);
    return 0;
}

static int refused_forms(void) {
    int fd = open("/data/w-links", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    errno = 0;
    DATA_CHECK(link("/data/w-links", "/data/w-links2") == -1 && errno == EMLINK);
    /* LINK_MAX is no constant: pathconf says 1 here, and the header leaves it undefined. */
#ifdef LINK_MAX
    DATA_CHECK(0);
#endif
    DATA_CHECK(pathconf("/data/w-links", _PC_LINK_MAX) == 1);
    DATA_CHECK(fpathconf(fd, _PC_LINK_MAX) == 1);
    DATA_CHECK(pathconf("/data", _PC_LINK_MAX) == 1);
    errno = 0;
    DATA_CHECK(pathconf("/data/w-absent", _PC_LINK_MAX) == -1 && errno == ENOENT);
    errno = 0;
    DATA_CHECK(symlink("/data/w-links", "/data/w-sym") == -1 && errno == EPERM);
    errno = 0;
    DATA_CHECK(mkfifo("/data/w-fifo", 0644) == -1 && errno == EPERM);
    struct flock lock;
    memset(&lock, 0, sizeof lock);
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    errno = 0;
    DATA_CHECK(fcntl(fd, F_SETLK, &lock) == -1 && errno == ENOLCK);
    errno = 0;
    DATA_CHECK(flock(fd, LOCK_EX | LOCK_NB) == -1 && errno == ENOLCK);
    DATA_CHECK(close(fd) == 0);
    errno = 0;
    char *argv[] = {"w-links", NULL};
    DATA_CHECK(execv("/data/w-links", argv) == -1 && errno == EACCES);
    errno = 0;
    DATA_CHECK(access("/data/w-links", X_OK) == -1 && errno == EACCES);
    DATA_CHECK(unlink("/data/w-links") == 0);
    return 0;
}

static int child_scm(int sock) {
    char data;
    char control[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {&data, 1};
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof control;
    if (recvmsg(sock, &msg, 0) != 1) return 1;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (c == NULL || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) return 2;
    int fd;
    memcpy(&fd, CMSG_DATA(c), sizeof fd);
    char head[4];
    if (pread(fd, head, 4, 0) != 4 || memcmp(head, "AAAA", 4) != 0) return 3;
    return write(fd, "BBBB", 4) == 4 ? 0 : 4; /* the position is shared: after the parent's bytes */
}

static int scm_rights_of_a_data_descriptor(void) {
    int pair[2];
    DATA_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    int fd = open("/data/w-scm", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && write(fd, "AAAA", 4) == 4);
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) {
        close(pair[0]);
        _exit(child_scm(pair[1]));
    }
    close(pair[1]);
    char data = 'x';
    char control[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {&data, 1};
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    memset(control, 0, sizeof control);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof control;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof fd);
    DATA_CHECK(sendmsg(pair[0], &msg, 0) == 1);
    DATA_CHECK(wait_ok(pid) == 0);
    DATA_CHECK(close(pair[0]) == 0);
    unsigned char back[8];
    DATA_CHECK(pread(fd, back, 8, 0) == 8 && memcmp(back, "AAAABBBB", 8) == 0);
    DATA_CHECK(lseek(fd, 0, SEEK_CUR) == 8);
    DATA_CHECK(close(fd) == 0 && unlink("/data/w-scm") == 0);
    return 0;
}

/* MKDIR is ENOSPC at the 1,024 directories of a volume (the root and the hidden directory among
 * them), and passes again after a removal. */
/* The volume has at most 1,024 directories (the root and the hidden directory of the service among
 * them) and a directory at most 1,024 entries (a flat loop of directories in one parent ends at the
 * 1,024th entry with ENOSPC before the cap of directories), so the directories are made under 8
 * parents. Before the loop the volume holds the root, the hidden directory, /dir, /hidden, /many,
 * /data/w-cap and its 8 parents, 14 in all, and the loop gets 1,010 successes. */
#define CAP_PARENTS 8

static int directory_cap(void) {
    int made = 0;
    char name[64];
    DATA_CHECK(mkdir("/data/w-cap", 0755) == 0);
    for (int p = 0; p < CAP_PARENTS; p++) {
        snprintf(name, sizeof name, "/data/w-cap/p%d", p);
        DATA_CHECK(mkdir(name, 0755) == 0);
    }
    for (;; made++) {
        snprintf(name, sizeof name, "/data/w-cap/p%d/d%d", made % CAP_PARENTS, made / CAP_PARENTS);
        if (mkdir(name, 0755) != 0) break;
    }
    int refused = errno;
    printf("posix-data: the directory cap came after %d more directories (errno %d)\n", made, refused);
    DATA_CHECK(refused == ENOSPC);
    /* 1,024 less the 14 the volume held; the range of four leaves room for a directory of the
     * fixture that this file does not know about, and the line above tells the number. */
    DATA_CHECK(made >= 1007 && made <= 1010);
    /* Files and removals pass at the cap of directories; a removal makes room for one MKDIR. */
    int fd = open("/data/w-cap/file", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && close(fd) == 0 && unlink("/data/w-cap/file") == 0);
    int last = made - 1;
    snprintf(name, sizeof name, "/data/w-cap/p%d/d%d", last % CAP_PARENTS, last / CAP_PARENTS);
    DATA_CHECK(rmdir(name) == 0);
    DATA_CHECK(mkdir(name, 0755) == 0);
    errno = 0;
    DATA_CHECK(mkdir("/data/w-cap/over", 0755) == -1 && errno == ENOSPC);
    for (int i = 0; i < made; i++) {
        snprintf(name, sizeof name, "/data/w-cap/p%d/d%d", i % CAP_PARENTS, i / CAP_PARENTS);
        DATA_CHECK(rmdir(name) == 0);
    }
    for (int p = 0; p < CAP_PARENTS; p++) {
        snprintf(name, sizeof name, "/data/w-cap/p%d", p);
        DATA_CHECK(rmdir(name) == 0);
    }
    DATA_CHECK(rmdir("/data/w-cap") == 0);
    return 0;
}

/* A directory holds at most 1,024 entries (DIR_ENTRIES_MAX of the data protocol): the 1,025th
 * creation, of a file or of a directory, is ENOSPC, and a removal makes room for one. */
#define DIR_ENTRIES 1024

static int directory_entries(void) {
    char name[64];
    DATA_CHECK(mkdir("/data/w-ent", 0755) == 0);
    int made = 0;
    for (; made < DIR_ENTRIES + 1; made++) {
        snprintf(name, sizeof name, "/data/w-ent/n%d", made);
        int fd = open(name, O_WRONLY | O_CREAT | O_EXCL, 0644);
        if (fd < 0) break;
        DATA_CHECK(close(fd) == 0);
    }
    DATA_CHECK(errno == ENOSPC);
    DATA_CHECK(made == DIR_ENTRIES);
    errno = 0;
    DATA_CHECK(mkdir("/data/w-ent/extra", 0755) == -1 && errno == ENOSPC);
    DATA_CHECK(unlink("/data/w-ent/n0") == 0);
    DATA_CHECK(mkdir("/data/w-ent/extra", 0755) == 0);
    errno = 0;
    int fd = open("/data/w-ent/again", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd == -1 && errno == ENOSPC);
    DATA_CHECK(rmdir("/data/w-ent/extra") == 0);
    for (int i = 1; i < made; i++) {
        snprintf(name, sizeof name, "/data/w-ent/n%d", i);
        DATA_CHECK(unlink(name) == 0);
    }
    DATA_CHECK(rmdir("/data/w-ent") == 0);
    return 0;
}

static int fill_user_body(void) {
    errno = 0;
    int fd = open("/data/w-user", O_WRONLY | O_CREAT, 0644);
    if (fd >= 0) {
        close(fd);
        unlink("/data/w-user");
        return 1;
    }
    return errno == ENOSPC ? 0 : 2;
}

static int fill_user_creates_body(void) {
    int fd = open("/data/w-user", O_WRONLY | O_CREAT, 0644);
    if (fd < 0) return 1;
    int ok = write(fd, "hi", 2) == 2;
    close(fd);
    unlink("/data/w-user");
    return ok ? 0 : 2;
}

/* The reserve: with fewer than 64 free blocks a user other than root gets ENOSPC for a creation
 * and root goes on; a removal gives room back (the count of free blocks catches up with the
 * refresh walk of the service, which comes after a quiet of 2 s). */
/* The default limit on the size of a file is 8 MiB (a write past it is FILE_SIZE_LIMIT and SIGXFSZ
 * ends the process), so the volume is filled with files of 4 MiB. */
#define FILL_FILE_WRITES 4096

static void fill_name(int index, char *name, size_t size) {
    snprintf(name, size, "/data/w-big%d", index);
}

static int enospc_at_the_reserve_then_unlink(void) {
    struct statvfs v;
    unsigned char buf[1012];
    char name[40];
    DATA_CHECK(chmod("/data", 0777) == 0);
    int files = 0;
    fill_name(files, name, sizeof name);
    int fd = open(name, O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    make_pattern(buf, 0, sizeof buf, 1);
    unsigned long calls = 0, in_file = 0;
    for (;;) {
        if (calls % 4 == 0) {
            /* One block is four writes: the reserve (64 blocks) is not run through between two looks. */
            DATA_CHECK(statvfs("/data", &v) == 0);
            /* f_bavail leaves the reserve out: it is 0 with 64 free blocks, and a user is refused with
             * fewer than 64. */
            if (v.f_bavail == 0) break;
        }
        if (in_file == FILL_FILE_WRITES) {
            DATA_CHECK(close(fd) == 0);
            files++;
            fill_name(files, name, sizeof name);
            fd = open(name, O_WRONLY | O_CREAT | O_EXCL, 0644);
            DATA_CHECK(fd >= 0);
            in_file = 0;
        }
        ssize_t w = write(fd, buf, sizeof buf);
        DATA_CHECK(w > 0);
        calls++;
        in_file++;
    }
    /* Root goes on into the reserve: 16 writes are 4 blocks, so that fewer than 64 blocks are free. */
    for (int i = 0; i < 16; i++) {
        DATA_CHECK(write(fd, buf, sizeof buf) == (ssize_t)sizeof buf);
        calls++;
        in_file++;
    }
    DATA_CHECK(statvfs("/data", &v) == 0);
    printf("posix-data: the volume reached its reserve after %lu writes in %d files, %lu blocks free\n", calls,
           files + 1, (unsigned long)v.f_bfree);
    DATA_CHECK(v.f_bfree < 64 && v.f_bavail == 0);
    DATA_CHECK(as_ids(1000, 100, fill_user_body) == 0); /* ENOSPC for a creation by a user */
    errno = 0;
    DATA_CHECK(write(fd, buf, sizeof buf) > 0); /* root goes into the reserve */
    DATA_CHECK(fsync(fd) == 0 && close(fd) == 0);
    for (int i = 0; i <= files; i++) {
        fill_name(i, name, sizeof name);
        DATA_CHECK(unlink(name) == 0);
    }
    /* The room comes back when the service has walked the volume (2 s of quiet, then the walk). */
    int back = 0;
    int tries = 0;
    for (; tries < 40 && !back; tries++) {
        pause_ms(3000);
        back = as_ids(1000, 100, fill_user_creates_body) == 0;
    }
    DATA_CHECK(statvfs("/data", &v) == 0);
    printf("posix-data: the room came back after %d tries of 3 s: %lu blocks free\n", tries, (unsigned long)v.f_bfree);
    DATA_CHECK(back);
    DATA_CHECK(chmod("/data", 0755) == 0);
    return 0;
}

static int access_w_user_body(void) {
    errno = 0;
    DATA_CHECK(access("/data/w-acc", W_OK) == -1 && errno == EACCES); /* another owner's 0644 file */
    DATA_CHECK(access("/data/w-acc", R_OK) == 0);
    DATA_CHECK(access("/data/w-acc-own", W_OK) == 0); /* its own */
    struct timespec times[2] = {{5, 0}, {6, 0}};
    errno = 0;
    DATA_CHECK(utimensat(AT_FDCWD, "/data/w-acc", times, 0) == -1 && errno == EPERM);
    DATA_CHECK(utimensat(AT_FDCWD, "/data/w-acc-own", times, 0) == 0);
    struct stat st;
    DATA_CHECK(stat("/data/w-acc-own", &st) == 0 && st.st_atime == 5 && st.st_mtime == 6);
    return 0;
}

static int access_w_utimensat_and_o_excl(void) {
    int fd = open("/data/w-acc", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    errno = 0;
    DATA_CHECK(open("/data/w-acc", O_WRONLY | O_CREAT | O_EXCL, 0644) == -1 && errno == EEXIST);
    DATA_CHECK(access("/data/w-acc", W_OK) == 0); /* root writes whatever the mode says */
    DATA_CHECK(chmod("/data", 0777) == 0);
    fd = open("/data/w-acc-own", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && fchown(fd, 1000, 100) == 0 && close(fd) == 0);
    DATA_CHECK(as_ids(1000, 100, access_w_user_body) == 0);
    struct timespec times[2] = {{7, 0}, {8, 0}};
    fd = open("/data/w-acc", O_RDWR);
    DATA_CHECK(fd >= 0 && futimens(fd, times) == 0);
    struct stat st;
    DATA_CHECK(fstat(fd, &st) == 0 && st.st_mtime == 8 && st.st_atime == 7);
    DATA_CHECK(close(fd) == 0);
    errno = 0;
    DATA_CHECK(mknod("/data/w-node", S_IFCHR | 0600, 0) == -1 && errno == EPERM);
    DATA_CHECK(unlink("/data/w-acc") == 0 && unlink("/data/w-acc-own") == 0);
    DATA_CHECK(chmod("/data", 0755) == 0);
    return 0;
}

/* Renames between paths that the service walks in steps (more than 32 names) and short ones
 * (#1892). The first rename walks two deep paths below /dw/w, the second ends at a short path
 * whose parent is the root, and the third one ends at a path below /dw/w again whose walk
 * begins below /dw/w: its third name is a directory, whatever a table of the service held at
 * that depth before. */
static int rename_deep_and_short(void) {
    char deep[160] = "/data/dw/w/t", one[170], two[170];
    DATA_CHECK(mkdir("/data/dw", 0755) == 0 && mkdir("/data/dw/w", 0755) == 0);
    DATA_CHECK(mkdir("/data/dw/w/v", 0755) == 0);
    DATA_CHECK(mkdir("/data/dw/w/v/u", 0755) == 0 && mkdir("/data/dw/w/v/u/s", 0755) == 0);
    DATA_CHECK(mkdir(deep, 0755) == 0);
    for (int i = 0; i < 40; i++) {
        strcat(deep, "/a");
        DATA_CHECK(mkdir(deep, 0755) == 0);
    }
    snprintf(one, sizeof one, "%s/f", deep);
    snprintf(two, sizeof two, "%s/g", deep);
    int fd = open("/data/dr-file", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    fd = open(one, O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    DATA_CHECK(rename(one, two) == 0);
    DATA_CHECK(rename(two, "/data/dr-file") == 0);
    fd = open(one, O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    DATA_CHECK(rename(one, "/data/dw/w/v/u/s/f") == 0);
    DATA_CHECK(rename("/data/dw/w/v/u/s/f", one) == 0 && unlink(one) == 0);
    for (int i = 0; i < 40; i++) {
        DATA_CHECK(rmdir(deep) == 0);
        deep[strlen(deep) - 2] = 0;
    }
    DATA_CHECK(rmdir(deep) == 0 && unlink("/data/dr-file") == 0);
    DATA_CHECK(rmdir("/data/dw/w/v/u/s") == 0 && rmdir("/data/dw/w/v/u") == 0);
    DATA_CHECK(rmdir("/data/dw/w/v") == 0 && rmdir("/data/dw/w") == 0 && rmdir("/data/dw") == 0);
    return 0;
}

#define SLASH_PROBE "posix-data"
#include "slash.h"

static int slash_on_data(void) { return slash_refusals("/data/w-slash"); }
static int slash_on_the_ram_service(void) { return slash_refusals("/w-slash"); }

static int write_run(void) {
    if (getuid() != 0) {
        printf("posix-data: the probe is not user 0\n");
        return 20;
    }
    run_check("rename between a deep path and a short one", rename_deep_and_short);
    run_check("create with umask 027", umask_and_owner);
    run_check("create owner is the effective uid", owner_from_the_effective_uid);
    run_check("write pwrite and read back", write_pwrite_and_read_back);
    run_check("O_APPEND from two processes 2000 lines", append_from_two_processes);
    run_check("fork shares the write position", fork_shares_the_write_position);
    run_check("ftruncate grows with zeros", ftruncate_grows_with_zeros);
    run_check("fsync returns", fsync_returns);
    run_check("synced writes under signals", sync_writes_under_signals);
    run_check("unlink while open reads on", unlink_while_open);
    run_check("rename over an open file", rename_over_an_open_file);
    run_check("rename of directories and across", rename_directories_and_across);
    run_check("rmdir non-empty and cwd", rmdir_non_empty_and_cwd);
    run_check("times and chmod of an open file", times_and_chmod_of_an_open_file);
    run_check("chown by 1000", chown_by_a_user_is_refused);
    run_check("group 32 grants access", group_32_grants_access);
    run_check("pathnames of 4000 bytes", long_paths_on_data);
    run_check("sticky directory", sticky_directory);
    run_check("a non-owner cannot write", a_non_owner_cannot_write);
    run_check("setuid then write", setuid_then_write);
    run_check("set-ID program writes through the descriptor", setid_program_writes_through_a_descriptor);
    run_check("fsize EFBIG and SIGXFSZ", fsize_efbig_and_sigxfsz);
    run_check("a file of 9 MiB under the default limit", file_past_8_mib);
    run_check("link symlink lock and exec refused", refused_forms);
    run_check("scm_rights passes a data descriptor", scm_rights_of_a_data_descriptor);
    run_check("access W_OK utimensat and O_EXCL", access_w_utimensat_and_o_excl);
    run_check("1,024 entries in a directory", directory_entries);
    run_check("a refused slash changes nothing on /data", slash_on_data);
    run_check("a refused slash changes nothing on the RAM service", slash_on_the_ram_service);
    if (failures != 0) {
        printf("posix-data: %d checks failed\n", failures);
        return 20;
    }
    printf("posix-data: write checks passed\n");
    return 0;
}


/* ---- the clone-share role: one user takes all the sessions it may, the others still fork (#1837) ---- */

extern int stafeto_probe_clones_fill(unsigned service, int identified, int *refusal);

#define DATA_BY_CLONE 4
#define DATA_BY_SESSION 5
/* The sessions of one user (`admit::USER_MOST`), its own among them. */
#define SHARE_MOST 64
#define SHARED "/data/clone-share"

static int reads_shared(int fd) {
    unsigned char buf[8];
    return pread(fd, buf, sizeof buf, 0) == (ssize_t)sizeof buf && memcmp(buf, "for all\n", 8) == 0;
}

/* A fork of a process with a file of /data open (a CLONE of its session); the child reads it. */
static int fork_reads(int fd) {
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) _exit(reads_shared(fd) ? 0 : 1);
    DATA_CHECK(wait_ok(pid) == 0);
    return 0;
}

static int second_user_forks(void) {
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) {
        DATA_CHECK(setgid(101) == 0 && setuid(1001) == 0);
        int fd = open(SHARED, O_RDONLY);
        DATA_CHECK(fd >= 0 && reads_shared(fd));
        _exit(fork_reads(fd));
    }
    DATA_CHECK(wait_ok(pid) == 0);
    return 0;
}

struct took {
    int made, refusal;
};

/* While user 1000 holds what it took by `way`, root and another user fork. */
static int one_user_fills(unsigned way) {
    int told[2], go[2];
    DATA_CHECK(pipe(told) == 0 && pipe(go) == 0);
    pid_t holder = fork();
    DATA_CHECK(holder >= 0);
    if (holder == 0) {
        struct took took = {0, 0};
        char byte;
        DATA_CHECK(setgid(100) == 0 && setuid(1000) == 0);
        int fd = open(SHARED, O_RDONLY);
        DATA_CHECK(fd >= 0);
        took.made = stafeto_probe_clones_fill(way, 1, &took.refusal);
        DATA_CHECK(write(told[1], &took, sizeof took) == (ssize_t)sizeof took);
        DATA_CHECK(close(go[1]) == 0 && read(go[0], &byte, 1) == 0);
        _exit(0);
    }
    DATA_CHECK(close(go[0]) == 0 && close(told[1]) == 0);
    struct took took = {0, 0};
    DATA_CHECK(read(told[0], &took, sizeof took) == (ssize_t)sizeof took);
    printf("posix-data: user 1000 took %d sessions by %s, then errno %d\n", took.made,
           way == DATA_BY_CLONE ? "CLONE" : "SESSION", took.refusal);
    int fd = open(SHARED, O_RDONLY);
    DATA_CHECK(fd >= 0);
    errno = 0;
    int root = fork_reads(fd);
    int other = second_user_forks();
    /* The break of the check reads this line. */
    printf("posix-data: clone-share: beside %s a fork of root: %d, of user 1001: %d\n",
           way == DATA_BY_CLONE ? "CLONE" : "SESSION", root, other);
    DATA_CHECK(close(fd) == 0);
    DATA_CHECK(close(go[1]) == 0 && close(told[0]) == 0);
    DATA_CHECK(wait_ok(holder) == 0);
    /* The sessions of the holder go after the service hears of each. */
    struct timespec pause = {0, 300 * 1000 * 1000};
    nanosleep(&pause, NULL);
    DATA_CHECK(root == 0 && other == 0);
    DATA_CHECK(took.made == SHARE_MOST - 1 && took.refusal != 0);
    return 0;
}

static int flood_by_clone(void) { return one_user_fills(DATA_BY_CLONE); }
static int flood_by_session(void) { return one_user_fills(DATA_BY_SESSION); }

/* ---- the shares of the open descriptions (#1847): user 1000 opens all it may, the others open ---- */

/* `admit::USER_FILES`, `admit::USER_DESCRIPTIONS` and `proto_data::HELD_MAX`. */
enum { OPEN_FILES = 80, OPEN_DESCRIPTIONS = 128, OPEN_HELD = 64, OPEN_HOLDERS = 3 };
/* The files of the check: each holder looks for files of its own, root and user 1001 for more. */
enum { OPEN_MADE = OPEN_HOLDERS * OPEN_HELD + 2 };

struct holds {
    int files, again, refusal;
};

static const char *open_name(int i) {
    static char name[32];
    snprintf(name, sizeof name, "/data/open-%d", i);
    return name;
}

/* The holder `h` of user 1000: files of its own until one is refused, then the first file again
 * until that is refused. It keeps them until `go` closes. */
static void holds_all(int h, int told, int go) {
    struct holds got = {0, 0, 0};
    char byte;
    if (setgid(100) != 0 || setuid(1000) != 0) _exit(2);
    while (got.files < OPEN_HELD && open(open_name(h * OPEN_HELD + got.files), O_RDONLY) >= 0)
        got.files++;
    if (got.files < OPEN_HELD) {
        while (got.files + got.again < OPEN_HELD && open(open_name(0), O_RDONLY) >= 0) got.again++;
    }
    if (got.files + got.again < OPEN_HELD) got.refusal = errno;
    if (write(told, &got, sizeof got) != (ssize_t)sizeof got) _exit(3);
    _exit(read(go, &byte, 1) == 0 ? 0 : 4);
}

/* 0, or the errno of the open of the file `i` or of the directory of the volume that failed. */
static int opens(int i) {
    int fd = open(open_name(i), O_RDONLY);
    if (fd < 0) return errno;
    int dir = open("/data", O_RDONLY | O_DIRECTORY);
    int error = dir < 0 ? errno : 0;
    if (dir >= 0) close(dir);
    close(fd);
    return error;
}

static int one_user_opens(void) {
    for (int i = 0; i < OPEN_MADE; i++) {
        int fd = open(open_name(i), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        DATA_CHECK(fd >= 0 && close(fd) == 0 && chmod(open_name(i), 0644) == 0);
    }
    int told[2], go[2];
    DATA_CHECK(pipe(told) == 0 && pipe(go) == 0);
    pid_t holder[OPEN_HOLDERS];
    int files = 0, all = 0, last = 0;
    for (int h = 0; h < OPEN_HOLDERS; h++) {
        holder[h] = fork();
        DATA_CHECK(holder[h] >= 0);
        if (holder[h] == 0) {
            close(told[0]);
            close(go[1]);
            holds_all(h, told[1], go[0]);
        }
        struct holds got = {0, 0, 0};
        DATA_CHECK(read(told[0], &got, sizeof got) == (ssize_t)sizeof got);
        printf("posix-data: clone-share: holder %d of user 1000 opened %d files and %d again, then errno %d\n",
               h, got.files, got.again, got.refusal);
        files += got.files;
        all += got.files + got.again;
        last = got.refusal;
    }
    errno = 0;
    int root = opens(OPEN_MADE - 2);
    int told_other[2];
    DATA_CHECK(pipe(told_other) == 0);
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) {
        int other = setgid(101) == 0 && setuid(1001) == 0 ? opens(OPEN_MADE - 1) : 1;
        if (other == 0) other = opens(0);
        _exit(write(told_other[1], &other, sizeof other) != (ssize_t)sizeof other);
    }
    int other = -1;
    DATA_CHECK(wait_ok(pid) == 0 && read(told_other[0], &other, sizeof other) == (ssize_t)sizeof other);
    /* The break of the check reads this line. */
    printf("posix-data: clone-share: beside the opens an open of root: %d, of user 1001: %d\n", root,
           other);
    DATA_CHECK(close(go[1]) == 0 && close(go[0]) == 0);
    for (int h = 0; h < OPEN_HOLDERS; h++) DATA_CHECK(wait_ok(holder[h]) == 0);
    DATA_CHECK(close(told[0]) == 0 && close(told[1]) == 0);
    DATA_CHECK(close(told_other[0]) == 0 && close(told_other[1]) == 0);
    DATA_CHECK(root == 0 && other == 0);
    DATA_CHECK(files == OPEN_FILES && all == OPEN_DESCRIPTIONS && last == ENFILE);
    return 0;
}

static int clone_share_run(void) {
    if (getuid() != 0) {
        printf("posix-data: the probe is not user 0\n");
        return 20;
    }
    int fd = open(SHARED, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "for all\n", 8) != 8 || close(fd) != 0 || chmod(SHARED, 0644) != 0) {
        printf("posix-data: the shared file was not made (errno %d)\n", errno);
        return 20;
    }
    run_check("root and another user fork while one user floods by CLONE", flood_by_clone);
    run_check("root and another user fork while one user floods by SESSION", flood_by_session);
    run_check("root and another user open while one user holds all it can", one_user_opens);
    if (failures != 0) return 20;
    printf("posix-data: clone-share checks passed\n");
    return 0;
}

/* ---- the crash role and its verifier: files written and synced, a file renamed over another ---- */

#define CRASH_FILES 4
#define CRASH_BYTES (256UL * 1024UL)
#define CRASH_CONFIG 10000UL
#define CRASH_GENERATIONS 3

#ifndef DATA_POSIX_MIN
#define DATA_POSIX_MIN 0
#endif
#ifndef DATA_POSIX_RENAMED
#define DATA_POSIX_RENAMED 0
#endif

/* The machine may be cut at any sector of this role: each file is written, synced and closed, and
 * its line goes out after the sync; then a file is written to a temporary name, synced and renamed
 * over the old one, and its line goes out after the rename. */
static int crash_run(void) {
    char path[48];
    for (int i = 1; i <= CRASH_FILES; i++) {
        snprintf(path, sizeof path, "/data/c%d", i);
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0 || write_pattern(fd, CRASH_BYTES, (unsigned)i) != 0 || fsync(fd) != 0 || close(fd) != 0) {
            printf("posix-data: crash run failed at file %d (errno %d)\n", i, errno);
            return 20;
        }
        printf("posix-data: synced %d\n", i);
    }
    for (int g = 1; g <= CRASH_GENERATIONS; g++) {
        int fd = open("/data/cfg.tmp", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0 || write_pattern(fd, CRASH_CONFIG, 10u + (unsigned)g) != 0 || fsync(fd) != 0 ||
            close(fd) != 0 || rename("/data/cfg.tmp", "/data/cfg") != 0) {
            printf("posix-data: crash run failed at generation %d (errno %d)\n", g, errno);
            return 20;
        }
        printf("posix-data: renamed %d\n", g);
    }
    /* The count of the sectors of this run (the service built for the crash tests prints it for a
     * STATFS). */
    struct statvfs v;
    if (statvfs("/data", &v) != 0) return 20;
    printf("posix-data: crash run finished\n");
    return 0;
}

static int verify_synced_files(void) {
    char path[48];
    struct stat st;
    int min = boot_number(boot_min, sizeof MIN_MARK - 1, DATA_POSIX_MIN);
    for (int i = 1; i <= CRASH_FILES; i++) {
        snprintf(path, sizeof path, "/data/c%d", i);
        if (i <= min) {
            DATA_CHECK(file_is_pattern(path, CRASH_BYTES, (unsigned)i));
        } else if (stat(path, &st) == 0) {
            /* Not synced when the machine was cut: absent, or the bytes it has are the pattern's. */
            unsigned char buf[2048];
            int fd = open(path, O_RDONLY);
            DATA_CHECK(fd >= 0);
            unsigned long at = 0;
            for (;;) {
                ssize_t r = read(fd, buf, sizeof buf);
                DATA_CHECK(r >= 0);
                if (r == 0) break;
                DATA_CHECK(pattern_is(buf, at, (unsigned long)r, (unsigned)i));
                at += (unsigned long)r;
            }
            DATA_CHECK(close(fd) == 0 && at <= CRASH_BYTES);
        }
    }
    printf("posix-data: after cut synced files whole 1..%d ok\n", min);
    return 0;
}

static int verify_renamed_file(void) {
    struct stat st;
    int whole = 0;
    int renamed = boot_number(boot_renamed, sizeof RENAMED_MARK - 1, DATA_POSIX_RENAMED);
    if (stat("/data/cfg", &st) == 0) {
        /* One whole generation, never a mix of two, and not older than the last rename seen. */
        for (int g = CRASH_GENERATIONS; g >= 1 && !whole; g--) {
            if (file_is_pattern("/data/cfg", CRASH_CONFIG, 10u + (unsigned)g)) {
                DATA_CHECK(g >= renamed);
                whole = g;
            }
        }
        DATA_CHECK(whole != 0);
    } else {
        DATA_CHECK(renamed == 0 && errno == ENOENT);
    }
    printf("posix-data: after cut the renamed file is one whole generation ok\n");
    return 0;
}

static int verify_takes_a_write(void) {
    int fd = open("/data/after-cut", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    DATA_CHECK(fd >= 0 && write_pattern(fd, 5000, 20) == 0 && fsync(fd) == 0 && close(fd) == 0);
    DATA_CHECK(file_is_pattern("/data/after-cut", 5000, 20));
    printf("posix-data: after cut the volume takes a write ok\n");
    return 0;
}

static int verify_run(void) {
    if (verify_synced_files() != 0 || verify_renamed_file() != 0 || verify_takes_a_write() != 0) {
        printf("posix-data: verify failed\n");
        return 20;
    }
    printf("posix-data: verify checks passed\n");
    return 0;
}

/* ---- the roles of the walk beside the requests (`data-posix walk`) ----
 *
 * On a volume that is mostly full a walk of the allocator starts again and again beside the writes
 * of this program. A file that was written and not synced, and whose mode then changed, has to keep
 * its blocks through such a walk: each round writes a file, changes its mode and its times, and
 * churns the free blocks before it closes it. The next boot reads every file. */
#define WALK_BALLAST 22
#define WALK_ROUNDS 24
#define WALK_KEPT 4
#define WALK_BYTES (512UL * 1024UL)
#define WALK_CHURN (2UL * 1024UL * 1024UL)

static int walk_file_is(const char *path, unsigned long bytes, unsigned salt) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    unsigned long at = 0;
    while (at < bytes) {
        unsigned long n = bytes - at < sizeof big_buf ? bytes - at : sizeof big_buf;
        if (read_up_to(fd, big_buf, n) != (long)n || !pattern_is(big_buf, at, n, salt)) break;
        at += n;
    }
    close(fd);
    return at == bytes;
}

static int walk_files_are_whole(void) {
    char path[48];
    for (int i = 0; i < WALK_BALLAST; i++) {
        snprintf(path, sizeof path, "/data/b%d", i);
        DATA_CHECK(walk_file_is(path, 1024UL * 1024UL, 1u + (unsigned)i));
    }
    for (int i = WALK_ROUNDS - WALK_KEPT; i < WALK_ROUNDS; i++) {
        snprintf(path, sizeof path, "/data/w%d", i % WALK_KEPT);
        DATA_CHECK(walk_file_is(path, WALK_BYTES, 100u + (unsigned)i));
    }
    return 0;
}

static int walk_run(void) {
    char path[48];
    for (int i = 0; i < WALK_BALLAST; i++) {
        snprintf(path, sizeof path, "/data/b%d", i);
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        DATA_CHECK(fd >= 0 && write_pattern(fd, 1024UL * 1024UL, 1u + (unsigned)i) == 0);
        DATA_CHECK(fsync(fd) == 0 && close(fd) == 0);
    }
    for (int i = 0; i < WALK_ROUNDS; i++) {
        snprintf(path, sizeof path, "/data/w%d", i % WALK_KEPT);
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        DATA_CHECK(fd >= 0 && write_pattern(fd, WALK_BYTES, 100u + (unsigned)i) == 0);
        DATA_CHECK(fchmod(fd, i % 2 == 0 ? 0600 : 0640) == 0 && futimens(fd, NULL) == 0);
        for (int k = 0; k < 2; k++) {
            int churn = open("/data/churn", O_WRONLY | O_CREAT | O_TRUNC, 0644);
            DATA_CHECK(churn >= 0 && write_pattern(churn, WALK_CHURN, 7) == 0);
            DATA_CHECK(close(churn) == 0 && unlink("/data/churn") == 0);
        }
        DATA_CHECK(close(fd) == 0);
    }
    DATA_CHECK(walk_files_are_whole() == 0);
    printf("posix-data: walk run finished\n");
    return 0;
}

static int walk_verify(void) {
    DATA_CHECK(walk_files_are_whole() == 0);
    printf("posix-data: walk verify passed\n");
    return 0;
}

/* ---- the restart role: the service ends in the middle and init starts it again ---- */

static int restart_checks_done, stale_clean;
extern void stafeto_probe_file_cache(unsigned long long *out);

static int cache_child(int fd, unsigned char saved) {
    unsigned long long state[6];
    unsigned char buf[100];
    stafeto_probe_file_cache(state);
    DATA_CHECK(state[4] == 0 && state[5] == 0);
    pid_t writer = fork();
    DATA_CHECK(writer >= 0);
    if (writer == 0) {
        unsigned char changed = saved ^ 255;
        _exit(pwrite(fd, &changed, 1, 0) == 1 ? 0 : 21);
    }
    DATA_CHECK(wait_ok(writer) == 0);
    DATA_CHECK(pread(fd, buf, sizeof buf, 0) == sizeof buf && buf[0] == (saved ^ 255));
    stafeto_probe_file_cache(state);
    DATA_CHECK(state[5] > 0);
    char text[16];
    snprintf(text, sizeof text, "%d", fd);
    char *argv[] = {"posix-data", "cache-exec", text, NULL};
    execv("/bin/posix-data", argv);
    return 22;
}

static int cache_exec(int fd) {
    unsigned long long state[6];
    unsigned char buf[100];
    stafeto_probe_file_cache(state);
    DATA_CHECK(state[4] == 0 && state[5] == 0);
    DATA_CHECK(pread(fd, buf, sizeof buf, 0) == sizeof buf && buf[0] == (pattern_at(13, 0) ^ 255));
    return 0;
}

static int restart_stale_descriptor(void) {
    unsigned char buf[100];
    DATA_CHECK(mkdir("/data/rd", 0755) == 0);
    int x = open("/data/rd/x", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(x >= 0 && write_pattern(x, 50, 12) == 0 && fsync(x) == 0 && close(x) == 0);
    int fd = open("/data/rst", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && write_pattern(fd, 100, 13) == 0 && fsync(fd) == 0);
    DATA_CHECK(lseek(fd, 0, SEEK_SET) == 0);
    DATA_CHECK(chdir("/data/rd") == 0);
    unsigned long long before[6], after[6];
    DATA_CHECK(pread(fd, buf, sizeof buf, 0) == sizeof buf);
    stafeto_probe_file_cache(before);
    DATA_CHECK(pread(fd, buf, sizeof buf, 0) == sizeof buf);
    stafeto_probe_file_cache(after);
    DATA_CHECK(after[0] == before[0] + 1);
    unsigned char saved = buf[0];
    pid_t reader = fork();
    DATA_CHECK(reader >= 0);
    if (reader == 0) _exit(cache_child(fd, saved));
    DATA_CHECK(wait_ok(reader) == 0);
    DATA_CHECK(pread(fd, buf, sizeof buf, 0) == sizeof buf && buf[0] != saved);
    DATA_CHECK(pwrite(fd, &saved, 1, 0) == 1 && fsync(fd) == 0);
    DATA_CHECK(pread(fd, buf, sizeof buf, 0) == sizeof buf && buf[0] == saved);
    stafeto_probe_file_cache(before);
    DATA_CHECK(pread(fd, buf, sizeof buf, 0) == sizeof buf);
    stafeto_probe_file_cache(after);
    DATA_CHECK(after[0] == before[0] + 1);
    stale_clean = open("/data/rst", O_RDONLY);
    DATA_CHECK(stale_clean >= 0);
    /* Keep the parent's session parked on the dead instance until its next pread. */
    pid_t child = fork();
    DATA_CHECK(child >= 0);
    if (child == 0) _exit(open("/data/.die", O_WRONLY | O_TRUNC) < 0 ? 0 : 20);
    DATA_CHECK(wait_ok(child) == 0);
    errno = 0;
    DATA_CHECK(pread(fd, buf, sizeof buf, 0) == -1 && errno == EIO);
    /* The new instance takes a few seconds: ask again until a call under /data answers. */
    struct stat st;
    int up = 0;
    for (int i = 0; i < 120 && !up; i++) {
        pause_ms(500);
        up = stat("/data/rst", &st) == 0;
    }
    DATA_CHECK(up);
    errno = 0;
    DATA_CHECK(read(fd, buf, sizeof buf) == -1 && errno == EIO);
    errno = 0;
    DATA_CHECK(pwrite(fd, "x", 1, 0) == -1 && errno == EIO);
    restart_checks_done = fd;
    return 0;
}

/* Of two descriptors from before the restart, the one that only read closes with success; the one
 * whose write was refused closes with EIO, since the client cannot tell that write from one the
 * service lost. */
static int restart_close_of_a_stale_descriptor(void) {
    DATA_CHECK(restart_checks_done > 0);
    DATA_CHECK(close(stale_clean) == 0);
    errno = 0;
    DATA_CHECK(close(restart_checks_done) == -1 && errno == EIO);
    return 0;
}

static int restart_open_after(void) {
    int fd = open("/data/rst", O_RDWR);
    DATA_CHECK(fd >= 0 && file_is_pattern("/data/rst", 100, 13));
    DATA_CHECK(write(fd, "more", 4) == 4 && fsync(fd) == 0 && close(fd) == 0);
    int made = open("/data/after-restart", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(made >= 0 && write(made, "a", 1) == 1 && close(made) == 0);
    return 0;
}

static int restart_current_directory(void) {
    char cwd[PATH_MAX];
    DATA_CHECK(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/data/rd") == 0);
    int fd = open("x", O_RDONLY); /* relative to the directory the layer opened again */
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    errno = 0;
    DATA_CHECK(rmdir("/data/rd") == -1 && errno == EBUSY);
    DATA_CHECK(chdir("/") == 0);
    return 0;
}

/* The first write after the service ended: the time from the end to the first mkdir that answers
 * (a new instance of the service takes its few seconds; the walk of the volume adds to it only
 * after a stop that was not clean). `name` is the request that ends the service. */
static unsigned long long now_ms(void);

static int restart_first_write(const char *name, const char *dir) {
    int dead = open(name, O_WRONLY | O_TRUNC);
    if (dead >= 0) {
        printf("posix-data: the service did not end\n");
        return 20;
    }
    unsigned long long began = now_ms();
    int made = -1;
    for (int i = 0; i < 4000 && made != 0; i++) {
        made = mkdir(dir, 0755);
        if (made != 0) pause_ms(50);
    }
    DATA_CHECK(made == 0);
    printf("posix-data: restart first write after %s in %llu ms\n", name, now_ms() - began);
    return 0;
}

static int restart_first_write_clean(void) {
    return restart_first_write("/data/.die-clean", "/data/after-clean");
}

static int restart_first_write_unclean(void) {
    return restart_first_write("/data/.die", "/data/after-unclean");
}

/* The disk refuses a commit: the call says so, the service ends to mount the volume again, and what was
 * synced is whole. A descriptor from before is stale. */
static int restart_after_a_refused_commit(void) {
    int fd = open("/data/kept", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && write_pattern(fd, 9000, 15) == 0 && fsync(fd) == 0);
    DATA_CHECK(open("/data/.refuse", O_RDONLY) == -1 && errno == ENOENT);
    DATA_CHECK(mkdir("/data/refused", 0755) == -1 && errno == EIO);
    struct stat st;
    int up = 0;
    for (int i = 0; i < 120 && !up; i++) {
        up = stat("/data/kept", &st) == 0;
        if (!up) pause_ms(100);
    }
    DATA_CHECK(up && file_is_pattern("/data/kept", 9000, 15));
    errno = 0;
    DATA_CHECK(pwrite(fd, "x", 1, 0) == -1 && errno == EIO);
    close(fd);
    int made = -1;
    for (int i = 0; i < 400 && made != 0; i++) {
        made = mkdir("/data/after-refused", 0755);
        if (made != 0) pause_ms(50);
    }
    DATA_CHECK(made == 0);
    return 0;
}

/* Wait for a new instance of the service to answer for `path`. */
static int up_again(const char *path) {
    struct stat st;
    for (int i = 0; i < 120; i++) {
        if (stat(path, &st) == 0) return 1;
        pause_ms(100);
    }
    return 0;
}

/* The last close of a file whose sync the disk refuses says so (stafeto#1861): the close of a
 * duplicate before it says nothing, and the number is closed in every case. */
static int restart_close_of_a_refused_write(void) {
    int fd = open("/data/lost", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && write_pattern(fd, 9000, 16) == 0);
    int copy = dup(fd);
    DATA_CHECK(copy >= 0);
    DATA_CHECK(open("/data/.refuse", O_RDONLY) == -1 && errno == ENOENT);
    DATA_CHECK(close(copy) == 0);
    errno = 0;
    DATA_CHECK(close(fd) == -1 && errno == EIO);
    errno = 0;
    DATA_CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
    DATA_CHECK(up_again("/data/kept"));
    return 0;
}

/* The image after an exec reads the file of the descriptor it was left. */
static int read_handed(int fd) {
    char byte = 0;
    DATA_CHECK(pread(fd, &byte, 1, 0) == 1 && byte == 'h');
    return 0;
}

/* A close the service carried out and answered with ENOSPC leaves nothing in the session: the next
 * exec of that process passes the session on, and the new image reads the descriptor it
 * inherited. (A fork forgets a failed close, so the child itself closes and execs.) */
static int restart_exec_after_a_failed_close(void) {
    int handed = open("/data/handed", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(handed >= 0 && write(handed, "h", 1) == 1 && fsync(handed) == 0);
    pid_t child = fork();
    DATA_CHECK(child >= 0);
    if (child == 0) {
        int full = open("/data/full", O_WRONLY | O_CREAT | O_EXCL, 0644);
        if (full < 0 || write(full, "x", 1) != 1) _exit(22);
        if (open("/data/.full-close", O_RDONLY) != -1 || errno != ENOENT) _exit(23);
        errno = 0;
        if (close(full) != -1 || errno != ENOSPC) _exit(24);
        char number[12];
        snprintf(number, sizeof number, "%d", handed);
        char *argv[] = {"posix-data", "read-handed", number, NULL};
        execv("/bin/posix-data", argv);
        _exit(21);
    }
    DATA_CHECK(wait_ok(child) == 0);
    DATA_CHECK(close(handed) == 0);
    return 0;
}

/* The descriptors the rows of the lost service close. One end of the service serves the four rows:
 * init gives up a service that fails five times in a minute. */
static int was_sync = -1, cut = -1, emptied = -1, parts = -1;

/* A descriptor from before a restart answers EIO at its close when it wrote since its last sync;
 * one that wrote nothing, or wrote with O_SYNC, closes with success. `dup2` over a descriptor
 * with a lost write succeeds. */
static int restart_close_after_the_service_went(void) {
    int dirty = open("/data/dirty", O_RDWR | O_CREAT | O_EXCL, 0644);
    int replaced = open("/data/replaced", O_RDWR | O_CREAT | O_EXCL, 0644);
    int synced = open("/data/synced", O_WRONLY | O_CREAT | O_EXCL | O_SYNC, 0644);
    int reading = open("/data/kept", O_RDONLY);
    DATA_CHECK(dirty >= 0 && replaced >= 0 && synced >= 0 && reading >= 0);
    DATA_CHECK(write(dirty, "x", 1) == 1 && write(replaced, "x", 1) == 1);
    DATA_CHECK(write(synced, "x", 1) == 1);
    /* fcntl takes O_SYNC away: the writes after it are as any other's. */
    was_sync = open("/data/was-sync", O_WRONLY | O_CREAT | O_EXCL | O_SYNC, 0644);
    DATA_CHECK(was_sync >= 0 && write(was_sync, "x", 1) == 1);
    DATA_CHECK(fcntl(was_sync, F_SETFL, 0) == 0 && write(was_sync, "y", 1) == 1);
    /* A truncation is not made durable by O_SYNC: by ftruncate, and by open with O_TRUNC. */
    cut = open("/data/cut", O_WRONLY | O_CREAT | O_EXCL | O_SYNC, 0644);
    DATA_CHECK(cut >= 0 && write(cut, "x", 1) == 1 && ftruncate(cut, 0) == 0);
    int made = open("/data/reopened", O_WRONLY | O_CREAT | O_EXCL | O_SYNC, 0644);
    DATA_CHECK(made >= 0 && write(made, "x", 1) == 1 && close(made) == 0);
    emptied = open("/data/reopened", O_WRONLY | O_TRUNC | O_SYNC);
    DATA_CHECK(emptied >= 0);
    /* A large write with O_SYNC is synced by its last part: a service that ends between its
     * parts loses what the parts before wrote, so the write counts none of it and is EIO
     * (POSIX.1-2024 XSH write with O_SYNC). The end of the four rows. */
    parts = open("/data/parts", O_WRONLY | O_CREAT | O_EXCL | O_SYNC, 0644);
    DATA_CHECK(parts >= 0);
    DATA_CHECK(open("/data/.die-at-part", O_RDONLY) == -1 && errno == ENOENT);
    errno = 0;
    DATA_CHECK(write(parts, big_buf, sizeof big_buf) == -1 && errno == EIO);
    DATA_CHECK(up_again("/data/kept"));
    errno = 0;
    DATA_CHECK(close(dirty) == -1 && errno == EIO);
    DATA_CHECK(dup2(reading, replaced) == replaced);
    DATA_CHECK(close(replaced) == 0);
    DATA_CHECK(close(synced) == 0);
    DATA_CHECK(close(reading) == 0);
    return 0;
}

static int close_says_lost(int fd) {
    errno = 0;
    return fd >= 0 && close(fd) == -1 && errno == EIO;
}

static int restart_close_after_setfl(void) {
    DATA_CHECK(close_says_lost(was_sync));
    return 0;
}

static int restart_close_after_a_truncation(void) {
    DATA_CHECK(close_says_lost(cut));
    DATA_CHECK(close_says_lost(emptied));
    return 0;
}

static int restart_close_after_a_cut_write(void) {
    DATA_CHECK(close_says_lost(parts));
    return 0;
}

/* A full table of descriptors is found out before the service is asked: nothing is cut and
 * nothing is made (#1873). An open for reading with O_TRUNC is one open: its descriptor reads. */
static int restart_full_table_leaves_the_file_whole(void) {
    struct stat st;
    struct rlimit whole, few;
    unlink("/data/full");
    unlink("/data/none");
    int fd = open("/data/full", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && write(fd, "whole", 5) == 5 && close(fd) == 0);
    DATA_CHECK(getrlimit(RLIMIT_NOFILE, &whole) == 0);
    few = whole;
    few.rlim_cur = 12;
    DATA_CHECK(setrlimit(RLIMIT_NOFILE, &few) == 0);
    int last = -1, held[12], n = 0;
    while (n < 12 && (last = dup(0)) >= 0) held[n++] = last;
    DATA_CHECK(last == -1 && errno == EMFILE);
    DATA_CHECK(open("/data/full", O_WRONLY | O_TRUNC) == -1 && errno == EMFILE);
    DATA_CHECK(open("/data/full", O_RDONLY | O_TRUNC) == -1 && errno == EMFILE);
    DATA_CHECK(open("/data/none", O_WRONLY | O_CREAT | O_EXCL, 0644) == -1 && errno == EMFILE);
    while (n > 0) close(held[--n]);
    DATA_CHECK(setrlimit(RLIMIT_NOFILE, &whole) == 0);
    DATA_CHECK(stat("/data/full", &st) == 0 && st.st_size == 5);
    DATA_CHECK(stat("/data/none", &st) == -1 && errno == ENOENT);
    fd = open("/data/full", O_RDONLY | O_TRUNC);
    DATA_CHECK(fd >= 0 && fstat(fd, &st) == 0 && st.st_size == 0);
    DATA_CHECK(write(fd, "x", 1) == -1 && errno == EBADF);
    DATA_CHECK(close(fd) == 0);
    return 0;
}

static int restart_run(void) {
    run_check("stale descriptor EIO", restart_stale_descriptor);
    run_check("close of a stale descriptor", restart_close_of_a_stale_descriptor);
    run_check("open after restart", restart_open_after);
    run_check("current directory reopened", restart_current_directory);
    run_check("first write after a clean stop", restart_first_write_clean);
    run_check("first write after a stop that was not clean", restart_first_write_unclean);
    run_check("a commit the disk refuses", restart_after_a_refused_commit);
    run_check("close of a write the disk refuses", restart_close_of_a_refused_write);
    run_check("exec after a close that failed", restart_exec_after_a_failed_close);
    run_check("close after the service went", restart_close_after_the_service_went);
    run_check("close after fcntl takes O_SYNC away", restart_close_after_setfl);
    run_check("close after a truncation with O_SYNC", restart_close_after_a_truncation);
    run_check("close after a write cut between its parts", restart_close_after_a_cut_write);
    run_check("open with a full table leaves the file whole",
              restart_full_table_leaves_the_file_whole);
    if (failures != 0) {
        printf("posix-data: %d checks failed\n", failures);
        return 20;
    }
    printf("posix-data: restart checks passed\n");
    return 0;
}


/* ---- the throughput role: 64 MiB onto /data and back, as `dd bs=1M` would do it ---- */

#define DD_BYTES (64UL * 1024UL * 1024UL)
#define DD_BLOCK (1024UL * 1024UL)

static unsigned long long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (unsigned long long)t.tv_sec * 1000ULL + (unsigned long long)t.tv_nsec / 1000000ULL;
}

/* 64 MiB as sixteen files of 4 MiB (the limit on the size of a file is 8 MiB by default), written
 * in blocks of 1 MiB. */
#define DD_FILES 16
#define DD_FILE_BYTES (DD_BYTES / DD_FILES)

static void dd_name(int index, char *name, size_t size) {
    snprintf(name, size, "/data/dd-%d", index);
}

static int dd_there_and_back(void) {
    unsigned char *block = big_buf;
    char name[40];
    unsigned long long began = now_ms();
    for (int i = 0; i < DD_FILES; i++) {
        dd_name(i, name, sizeof name);
        int fd = open(name, O_WRONLY | O_CREAT | O_EXCL, 0644);
        DATA_CHECK(fd >= 0);
        for (unsigned long at = 0; at < DD_FILE_BYTES; at += DD_BLOCK) {
            make_pattern(block, (unsigned long)i * DD_FILE_BYTES + at, DD_BLOCK, 14);
            unsigned long done = 0;
            while (done < DD_BLOCK) {
                ssize_t w = write(fd, block + done, DD_BLOCK - done);
                DATA_CHECK(w > 0);
                done += (unsigned long)w;
            }
        }
        DATA_CHECK(fsync(fd) == 0 && close(fd) == 0);
    }
    unsigned long long wrote_ms = now_ms() - began;
    printf("posix-data: dd wrote 64 MiB in %llu ms: %llu KiB/s\n", wrote_ms,
           wrote_ms ? 65536ULL * 1000ULL / wrote_ms : 0ULL);
    began = now_ms();
    for (int i = 0; i < DD_FILES; i++) {
        dd_name(i, name, sizeof name);
        int fd = open(name, O_RDONLY);
        DATA_CHECK(fd >= 0);
        for (unsigned long at = 0; at < DD_FILE_BYTES; at += DD_BLOCK) {
            DATA_CHECK(read_up_to(fd, block, DD_BLOCK) == (long)DD_BLOCK);
            DATA_CHECK(pattern_is(block, (unsigned long)i * DD_FILE_BYTES + at, DD_BLOCK, 14));
        }
        DATA_CHECK(close(fd) == 0);
    }
    unsigned long long read_ms = now_ms() - began;
    printf("posix-data: dd read 64 MiB in %llu ms: %llu KiB/s\n", read_ms,
           read_ms ? 65536ULL * 1000ULL / read_ms : 0ULL);
    for (int i = 0; i < DD_FILES; i++) {
        dd_name(i, name, sizeof name);
        DATA_CHECK(unlink(name) == 0);
    }
    return 0;
}

static int throughput_run(void) {
    run_check("dd 64 MiB there and back", dd_there_and_back);
    if (failures != 0) {
        printf("posix-data: %d checks failed\n", failures);
        return 20;
    }
    printf("posix-data: throughput checks passed\n");
    return 0;
}

/* ---- the probes of the large calls: data-fast, data-atomic and the run of the steps ---- */

#include <pthread.h>
#include <sched.h>
#include <setjmp.h>

#define MIB (1024UL * 1024UL)
#define CELL_BYTES_C (64UL * 1024UL)

/* The probe is a process of 800 pages (3.2 MiB) with the image (about 500 pages), the window of 32
 * pages and the stacks, and a program started by posix_spawn needs the same again, so the probe
 * has one buffer of 1 MiB (`big_buf`, near the top of this file, shared by the roles) and a call
 * of the probe is at most 1 MiB (16 parts of 64 KiB); what it wrote is checked from the pattern in
 * pieces of 64 KiB. */
static unsigned char back_buf[CELL_BYTES_C];

/* The counters of the layer for the probes (posix-platform): the parts through a cell and by
 * messages, the calls cut short by a lapsed lease, the parts without a lease, the parts sent again
 * after NO_WINDOW, the RELEASEs that failed, the free cells, the records of calls of the calling
 * thread, whether the window is mapped, and the mappings of its object. */
extern void stafeto_probe_data(unsigned long long *out);
extern void stafeto_probe_data_ban_window(void);

struct dcount {
    unsigned long long cell, inl, lapsed, unleased, retries, dropped, free_cells, live, ready, mappings, unrecorded;
    /* The status of the last WINDOW that did not end accepted, and the calls that went by messages by reason: handler,
     * no window, claim waited out, claim without window, WINDOW failed, cells busy, wait broken, no record, NO_WINDOW
     * given up, fork, ask waited out, all calls. */
    unsigned long long last_send, why[12];
};

static struct dcount dcounts(void) {
    struct dcount c;
    stafeto_probe_data((unsigned long long *)&c);
    return c;
}

static unsigned long long now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (unsigned long long)t.tv_sec * 1000000ULL + (unsigned long long)t.tv_nsec / 1000ULL;
}

/* The CPU time of the process so far. */
static unsigned long long cpu_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
    return (unsigned long long)t.tv_sec * 1000000ULL + (unsigned long long)t.tv_nsec / 1000ULL;
}

/* No limit on the size of a file, whatever the parent of the program set. */
static int raise_fsize(void) {
    struct rlimit infinite = {RLIM_INFINITY, RLIM_INFINITY};
    return setrlimit(RLIMIT_FSIZE, &infinite) == 0;
}

/* Fills buf[0..n) with the bytes of the pattern of `salt` as they are in a file at `offset` (byte i
 * is (i % 251) + salt), and checks a buffer against it, with no division in the loop. */
static void fill_salt_at(unsigned char *buf, unsigned long n, unsigned salt, unsigned long offset) {
    unsigned v = (unsigned)(offset % 251u);
    for (unsigned long i = 0; i < n; i++) {
        buf[i] = (unsigned char)(v + salt);
        if (++v == 251u) v = 0;
    }
}

static int is_salt_at(const unsigned char *buf, unsigned long n, unsigned salt, unsigned long offset) {
    unsigned v = (unsigned)(offset % 251u);
    for (unsigned long i = 0; i < n; i++) {
        if (buf[i] != (unsigned char)(v + salt)) return 0;
        if (++v == 251u) v = 0;
    }
    return 1;
}

static void fill_salt(unsigned char *buf, unsigned long n, unsigned salt) { fill_salt_at(buf, n, salt, 0); }
static int is_salt(const unsigned char *buf, unsigned long n, unsigned salt) { return is_salt_at(buf, n, salt, 0); }

/* The first `n` bytes of the file `fd` are the pattern of `salt`: read in pieces of 64 KiB. */
static int file_has_salt(int fd, unsigned long n, unsigned salt) {
    for (unsigned long at = 0; at < n; at += CELL_BYTES_C) {
        unsigned long k = n - at < CELL_BYTES_C ? n - at : CELL_BYTES_C;
        if (pread(fd, back_buf, k, (off_t)at) != (ssize_t)k) return 0;
        if (!is_salt_at(back_buf, k, salt, at)) return 0;
    }
    return 1;
}

/* ---- data-fast: 64 MiB written and read back through the large path, and the controls ---- */

#define FAST_MIB 64UL
#define FAST_CONTROL_MIB 4UL

/* Byte `i` of block `block` of 1 MiB of the stream: a fixed mix of the position, with the number of
 * the block and of the 4 KiB at the start of each 4 KiB, so that a block in the wrong place is caught. */
static unsigned char fast_byte(unsigned long i, unsigned long block) {
    unsigned long j = i & 4095UL;
    if (j < 8) {
        uint64_t stamp = block * 256 + (i >> 12);
        return (unsigned char)(stamp >> (8 * j));
    }
    return (unsigned char)(i * 31u + (i >> 8) * 17u + 7u);
}

static void fast_fill(unsigned char *buf, unsigned long block) {
    for (unsigned long i = 0; i < MIB; i++) buf[i] = fast_byte(i, block);
}

static int fast_differs(const unsigned char *buf, unsigned long block) {
    for (unsigned long i = 0; i < MIB; i++)
        if (buf[i] != fast_byte(i, block)) return 1;
    return 0;
}

struct fast_result {
    unsigned long long write_us, read_us, write_cell, write_inline, read_cell, read_inline, calls;
    unsigned long mismatches;
};

/* `mib` MiB written in calls of `bs` bytes to the file `path`, synced, read back in calls of `bs`
 * bytes and compared. Only the time of the calls of write, fsync, close and read counts. The file
 * is unlinked at the end unless `keep` is set. */
static int fast_dd(const char *path, unsigned long mib, unsigned long bs, int marks, int keep, struct fast_result *out) {
    memset(out, 0, sizeof *out);
    if (marks) printf("posix-data: fast mark begin write\n");
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    struct dcount c0 = dcounts();
    for (unsigned long block = 0; block < mib; block++) {
        fast_fill(big_buf, block);
        for (unsigned long at = 0; at < MIB; at += bs) {
            unsigned long n = MIB - at < bs ? MIB - at : bs;
            unsigned long long t = now_us();
            ssize_t w = write(fd, big_buf + at, n);
            out->write_us += now_us() - t;
            out->calls++;
            DATA_CHECK(w == (ssize_t)n);
        }
    }
    unsigned long long t = now_us();
    DATA_CHECK(fsync(fd) == 0 && close(fd) == 0);
    out->write_us += now_us() - t;
    struct dcount c1 = dcounts();
    out->write_cell = c1.cell - c0.cell;
    out->write_inline = c1.inl - c0.inl;
    struct stat st;
    DATA_CHECK(stat(path, &st) == 0 && (unsigned long)st.st_size == mib * MIB);
    if (marks) {
        pause_ms(300);
        printf("posix-data: fast mark begin read\n");
    }
    fd = open(path, O_RDONLY);
    DATA_CHECK(fd >= 0);
    c0 = dcounts();
    for (unsigned long block = 0; block < mib; block++) {
        for (unsigned long at = 0; at < MIB; at += bs) {
            unsigned long n = MIB - at < bs ? MIB - at : bs;
            t = now_us();
            ssize_t r = read(fd, big_buf + at, n);
            out->read_us += now_us() - t;
            DATA_CHECK(r == (ssize_t)n);
        }
        if (fast_differs(big_buf, block)) out->mismatches++;
    }
    t = now_us();
    DATA_CHECK(close(fd) == 0);
    out->read_us += now_us() - t;
    c1 = dcounts();
    out->read_cell = c1.cell - c0.cell;
    out->read_inline = c1.inl - c0.inl;
    if (marks) {
        printf("posix-data: fast mark end read\n");
        pause_ms(300);
    }
    if (!keep) DATA_CHECK(unlink(path) == 0);
    return 0;
}

static void fast_say(const char *tag, unsigned long mib, unsigned long bs, const struct fast_result *r) {
    unsigned long long kib = mib * 1024ULL;
    printf("posix-data: fast %s write %lu MiB bs %lu in %llu ms: %llu KiB/s, %llu cell parts, %llu inline parts, %llu calls\n",
           tag, mib, bs, r->write_us / 1000, r->write_us ? kib * 1000000ULL / r->write_us : 0ULL, r->write_cell,
           r->write_inline, r->calls);
    printf("posix-data: fast %s read %lu MiB bs %lu in %llu ms: %llu KiB/s, %llu cell parts, %llu inline parts, %lu mismatches\n",
           tag, mib, bs, r->read_us / 1000, r->read_us ? kib * 1000000ULL / r->read_us : 0ULL, r->read_cell,
           r->read_inline, r->mismatches);
}

static int fast_large(void) {
    DATA_CHECK(raise_fsize());
    struct fast_result r;
    pause_ms(300);
    int bad = fast_dd("/data/fast-big", FAST_MIB, MIB, 1, 1, &r);
    if (bad != 0) return bad;
    fast_say("big", FAST_MIB, MIB, &r);
    DATA_CHECK(r.mismatches == 0);
    return 0;
}

static int fast_control(unsigned long bs) {
    struct fast_result r;
    char tag[16];
    snprintf(tag, sizeof tag, "bs%lu", bs);
    int bad = fast_dd("/data/fast-control", FAST_CONTROL_MIB, bs, 0, bs == 1000, &r);
    if (bad != 0) return bad;
    fast_say(tag, FAST_CONTROL_MIB, bs, &r);
    DATA_CHECK(r.mismatches == 0);
    return 0;
}

static int fast_control_4096(void) { return fast_control(4096); }
static int fast_control_1000(void) { return fast_control(1000); }

/* Eight rounds that each time a write, a read of the big file and a read of the control file
 * within a short span, so that the three see the same load of the host. */
#define FAST_PAIRS 8
#define FAST_PAIR_BIG_BYTES (4UL * MIB)
#define FAST_PAIR_CONTROL_BYTES (512UL * 1024)

static int fast_pread_all(int fd, unsigned long long *us, unsigned long bs, unsigned long total, unsigned long off) {
    unsigned long done = 0;
    while (done < total) {
        unsigned long at = done % MIB;
        unsigned long n = total - done < bs ? total - done : bs;
        if (n > MIB - at) n = MIB - at;
        unsigned long long t = now_us();
        ssize_t r = pread(fd, big_buf + at, n, (off_t)(off + done));
        *us += now_us() - t;
        DATA_CHECK(r == (ssize_t)n);
        done += n;
    }
    return 0;
}

static int fast_pairs(void) {
    DATA_CHECK(raise_fsize());
    int wfd = open("/data/fast-pairw", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(wfd >= 0);
    int bfd = open("/data/fast-big", O_RDONLY);
    DATA_CHECK(bfd >= 0);
    int cfd = open("/data/fast-control", O_RDONLY);
    DATA_CHECK(cfd >= 0);
    for (unsigned long i = 0; i < FAST_PAIRS; i++) {
        unsigned long long write_us = 0, big_us = 0, control_us = 0;
        for (unsigned long b = 0; b < 4; b++) {
            fast_fill(big_buf, i * 4 + b);
            unsigned long long t = now_us();
            ssize_t w = write(wfd, big_buf, MIB);
            write_us += now_us() - t;
            DATA_CHECK(w == (ssize_t)MIB);
        }
        unsigned long long t = now_us();
        DATA_CHECK(fsync(wfd) == 0);
        write_us += now_us() - t;
        if (fast_pread_all(bfd, &big_us, MIB, FAST_PAIR_BIG_BYTES, i * 8 * MIB) != 0) return 1;
        if (fast_pread_all(cfd, &control_us, 1000, FAST_PAIR_CONTROL_BYTES, (i * FAST_PAIR_CONTROL_BYTES) % (4 * MIB)) != 0)
            return 1;
        printf("posix-data: fast pair %lu write %llu us big %llu us control %llu us\n", i, write_us, big_us, control_us);
    }
    DATA_CHECK(close(wfd) == 0 && close(bfd) == 0 && close(cfd) == 0);
    DATA_CHECK(unlink("/data/fast-pairw") == 0);
    DATA_CHECK(unlink("/data/fast-big") == 0);
    DATA_CHECK(unlink("/data/fast-control") == 0);
    printf("posix-data: fast pairs done\n");
    return 0;
}

static int fast_run(void) {
    if (getuid() != 0) {
        printf("posix-data: the probe is not user 0\n");
        return 20;
    }
    run_check("dd 64 MiB through the window", fast_large);
    run_check("dd bs 4096 control", fast_control_4096);
    run_check("dd bs 1000 control", fast_control_1000);
    run_check("dd paired against the control", fast_pairs);
    if (failures != 0) {
        printf("posix-data: %d checks failed\n", failures);
        return 20;
    }
    printf("posix-data: fast checks passed\n");
    return 0;
}

/* ---- data-atomic ---- */

/* 1 for the full probe; the run of the steps does each loop 10 times less often. */
static unsigned atomic_less = 1;
/* The processes of the probe go by messages: set in the process that runs a check for the path
 * without the window, and inherited by its children. */
static int atomic_ban;

static void atomic_start(void) {
    if (atomic_ban) stafeto_probe_data_ban_window();
}

/* The calls of one file are atomic to each other while their leases hold (docs/data.md, "Write and
 * read sizes" and "When a lease lapses"). A lease lapses when the gap after the answer to a part
 * reaches 1 s, or, while another caller waits for the file, when the gaps of the call add up to more
 * than 1 s and 20 ms for each full part (30 s at most). The calls here never stall, so no lease lapses and every check is
 * strict: a call cut short by a lapse, a read that is not one pattern, fails. Only the check that
 * stops its writer on purpose (`check_mix_lapse`) meets a lapse. */

/* A writer's exit status: 0, an error (1 to 3), or MIX_LAPSES + n for n calls cut short by a lapse
 * and no error (the writer of the deliberate stop). */
#define MIX_LAPSES 100

/* One call of a writer: 1 MiB of `buf` at offset 0. 0 when it went whole, 1 when it came back short
 * because its lease lapsed, -1 on anything else. */
static int mix_write_once(int fd, const unsigned char *buf) {
    struct dcount c0 = dcounts();
    unsigned long long wall = now_us(), cpu = cpu_us();
    ssize_t r = pwrite(fd, buf, MIB, 0);
    int e = errno;
    cpu = cpu_us() - cpu;
    wall = now_us() - wall;
    struct dcount c = dcounts();
    unsigned long long lapsed = c.lapsed - c0.lapsed;
    /* Where the time of a call by messages went (the service says its gaps, `datafs: call write`). */
    if (c.inl - c0.inl >= 500 || r != (ssize_t)MIB)
        printf("posix-data: mix: a write of 1 MiB took %llu us, %llu us of CPU of the client, %llu message parts, %llu "
               "cell parts, calls with no window %llu\n",
               wall, cpu, c.inl - c0.inl, c.cell - c0.cell, c.why[1] - c0.why[1]);
    if (r == (ssize_t)MIB) return 0;
    /* What cut the call short, for the line of a mix (issue 1049: a short call with no word of it
     * read as a mix with no lapse). */
    printf("posix-data: a writer of the mix: a call of 1 MiB returned %ld (errno %d), lapsed calls %llu\n", (long)r, e,
           lapsed);
    return r >= 0 && lapsed > 0 ? 1 : -1;
}

static int mix_writer_end(int fd, unsigned lapses) {
    if (close(fd) != 0) return 3;
    return lapses == 0 ? 0 : MIX_LAPSES + (int)(lapses < 99 ? lapses : 99);
}

/* A writer of the first check: 1 MiB of its pattern at offset 0, `count` times. */
static int mix_writer(unsigned salt, unsigned count) {
    atomic_start();
    int fd = open("/data/mix", O_WRONLY);
    if (fd < 0) return 1;
    fill_salt(big_buf, MIB, salt);
    unsigned lapses = 0;
    for (unsigned i = 0; i < count; i++) {
        if (mix_write_once(fd, big_buf) != 0) return 2;
    }
    return mix_writer_end(fd, lapses);
}

/* The writer of the single-writer form: 1 MiB of the pattern of A, then of B, at offset 0, `count`
 * times, by messages: the ban gives the window up as a refusal does, on purpose, since a program with
 * a window sends 16 parts where this one sends 1,062. The path stays in use (a signal handler, a
 * refused window), and the forms with two writers go through the window. Its parts are small, so the reader's parts of 128 KiB meet it at
 * every position of the file. With `until_lapse` it writes until a call is cut short by a lapse and
 * ends there (`count` is then the most calls it makes). */
static int mix_alternating(unsigned count, int until_lapse) {
    stafeto_probe_data_ban_window();
    int fd = open("/data/mix", O_WRONLY);
    if (fd < 0) return 1;
    unsigned lapses = 0;
    for (unsigned i = 0; i < count; i++) {
        fill_salt(big_buf, MIB, 21u + (i & 1u));
        int r = mix_write_once(fd, big_buf);
        if (r < 0 || (r > 0 && !until_lapse)) return 2;
        lapses += (unsigned)r;
        if (until_lapse && lapses != 0) break;
    }
    if (until_lapse && lapses == 0) return 4;
    return mix_writer_end(fd, lapses);
}

/* The salt of the byte `i` of a buffer read at offset 0 (byte i of the pattern of `salt` is
 * (i % 251) + salt). */
static unsigned mix_salt_at(const unsigned char *buf, unsigned long i) {
    return (unsigned char)(buf[i] - (unsigned char)(i % 251u));
}

/* What a read of 1 MiB that is not one pattern holds: the first byte off the pattern of the first
 * byte, the salt there, and whether the rest is that second pattern whole. Two runs are what a write
 * cut short by a lapse leaves in the file: its prefix over the pattern of the write before it. */
struct mix_shape {
    unsigned first, second;
    unsigned long split;
    int two_runs;
};

static struct mix_shape mix_shape_of(const unsigned char *buf) {
    struct mix_shape s = {mix_salt_at(buf, 0), 0, MIB, 0};
    unsigned long at = 0;
    while (at < MIB && mix_salt_at(buf, at) == s.first) at++;
    s.split = at;
    if (at < MIB) {
        s.second = mix_salt_at(buf, at);
        s.two_runs = is_salt_at(buf + at, MIB - at, s.second, at);
    }
    return s;
}

/* Waits for a writer of the mix: its lapses, or -1 when it failed. */
static int mix_wait_writer(pid_t pid, unsigned long long *lapses) {
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return -1;
    int code = WEXITSTATUS(status);
    if (code >= MIX_LAPSES) {
        *lapses += (unsigned long long)(code - MIX_LAPSES);
        return 0;
    }
    if (code != 0) printf("posix-data: a writer of the mix ended with the status %d\n", code);
    return code == 0 ? 0 : -1;
}

/* `writers` processes write 1 MiB of their pattern at offset 0 of one file and one reads it: every
 * read is the first pattern, the pattern of the one writer or of the other, whole. Writers and
 * reader that take their turns at the service one part each stay in step, and the reader then finds
 * one writer's pattern in every part of the file whatever the calls do to each other (a break of the
 * leases did not show). The form with one writer that sends small parts and changes its pattern at
 * each call meets the parts of the reader at every position and sees a mix of two patterns at once
 * when the calls are not atomic to each other. A mix is a failure, and so is a lapse of any lease
 * of the run: none is meant to happen. */
static int mix_body(unsigned writers, unsigned writes, unsigned reads) {
    atomic_start();
    /* A file the run before left behind (a failed run ends early). */
    unlink("/data/mix");
    int fd = open("/data/mix", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    fill_salt(big_buf, MIB, 20);
    DATA_CHECK(pwrite(fd, big_buf, MIB, 0) == (ssize_t)MIB);
    pid_t pids[2];
    for (unsigned k = 0; k < writers; k++) {
        pids[k] = fork();
        DATA_CHECK(pids[k] >= 0);
        if (pids[k] == 0) _exit(writers == 1 ? mix_alternating(writes, 0) : mix_writer(21u + k, writes));
    }
    unsigned long seen[3] = {0, 0, 0};
    unsigned long long reader_lapses = 0;
    int mixed = 0;
    unsigned mixed_read = 0;
    unsigned long long mixed_lapses = 0;
    struct mix_shape shape = {0, 0, 0, 0};
    for (unsigned i = 0; i < reads; i++) {
        unsigned long long lapsed0 = dcounts().lapsed;
        DATA_CHECK(pread(fd, big_buf, MIB, 0) == (ssize_t)MIB);
        unsigned long long lapsed = dcounts().lapsed - lapsed0;
        reader_lapses += lapsed;
        int salt = big_buf[0];
        int which = salt == 20 ? 0 : salt == 21 ? 1 : salt == 22 ? 2 : -1;
        if (which < 0 || !is_salt(big_buf, MIB, (unsigned)salt)) {
            mixed = 1;
            mixed_read = i;
            mixed_lapses = lapsed;
            shape = mix_shape_of(big_buf);
            break;
        }
        seen[which]++;
    }
    /* The writers end in any case: what they say of their lapses judges a mix. */
    unsigned long long writer_lapses = 0;
    int writers_ok = 1;
    for (unsigned k = 0; k < writers; k++)
        if (mix_wait_writer(pids[k], &writer_lapses) != 0) writers_ok = 0;
    if (mixed) {
        printf("posix-data: a read of 1 MiB is mixed: first byte %u, read %u; the pattern of %u up to byte %lu, then %u%s; "
               "lapsed calls: this read %llu, the writers %llu\n",
               shape.first, mixed_read, shape.first, shape.split, shape.second,
               shape.two_runs ? " to the end" : " and more", mixed_lapses, writer_lapses);
        return 20;
    }
    DATA_CHECK(writers_ok);
    if (reader_lapses != 0) {
        printf("posix-data: mix: the lease of a read lapsed with no writer stopped\n");
        return 21;
    }
    printf("posix-data: mix: %lu reads saw the first pattern, %lu the pattern of A, %lu the pattern of B; lapsed calls: "
           "the reads %llu, the writers %llu\n",
           seen[0], seen[1], seen[2], reader_lapses, writer_lapses);
    /* The single-writer form judges nothing unless the reads overlapped the writes. */
    if (writers == 1 && seen[1] + seen[2] == 0) {
        printf("posix-data: mix: no read overlapped the writes\n");
        return 22;
    }
    DATA_CHECK(close(fd) == 0 && unlink("/data/mix") == 0);
    return 0;
}

/* A form of the mix: one run judges the atomicity. */
static int mix_form(unsigned writers, unsigned writes, unsigned reads) {
    return mix_body(writers, writes, reads);
}

/* What the mix check meets when the lease of the single writer lapses (issue 1049), made to happen:
 * the writer is stopped in the middle of a call for longer than the gap, and a read of 1 MiB that
 * waits for the file then runs. It finds the prefix the writer's parts put in the file and the
 * pattern of the write before it, the writer's call comes back short, and `mix_shape_of` tells the
 * two runs. A stop between two calls leaves no lease: the read is quick, and the stop is tried
 * again. */
static int check_mix_lapse(void) {
    unlink("/data/mix");
    int fd = open("/data/mix", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    fill_salt(big_buf, MIB, 20);
    DATA_CHECK(pwrite(fd, big_buf, MIB, 0) == (ssize_t)MIB);
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) _exit(mix_alternating(6000, 1));
    unsigned long long waited = 0;
    int attempts = 0;
    while (attempts < 40 && waited < 800) {
        pause_ms(30 + (unsigned)(attempts * 13 % 47));
        DATA_CHECK(kill(pid, SIGSTOP) == 0);
        unsigned long long t0 = now_ms();
        DATA_CHECK(pread(fd, big_buf, MIB, 0) == (ssize_t)MIB);
        waited = now_ms() - t0;
        DATA_CHECK(kill(pid, SIGCONT) == 0);
        attempts++;
    }
    if (waited < 800) kill(pid, SIGKILL);
    unsigned long long writer_lapses = 0;
    int writer = mix_wait_writer(pid, &writer_lapses);
    struct mix_shape s = mix_shape_of(big_buf);
    printf("posix-data: the read beside a stopped writer answered after %llu ms (attempt %d): the pattern of %u up to "
           "byte %lu, then %u%s; the writer's lapsed calls %llu\n",
           waited, attempts, s.first, s.split, s.second, s.split == MIB ? " (one pattern)" : s.two_runs ? " to the end" : " and more",
           writer_lapses);
    DATA_CHECK(waited >= 800 && writer == 0 && writer_lapses == 1);
    /* The prefix of the cut call over the whole pattern of the call before it. */
    DATA_CHECK(s.split > 0 && s.split < MIB && s.two_runs && (s.first == 21 || s.first == 22) && s.second != s.first);
    DATA_CHECK(close(fd) == 0 && unlink("/data/mix") == 0);
    return 0;
}

#define APPEND_REC (200UL * 1024UL)

/* The record `n` of the writer `letter`: the letter, the number in four digits and a dash, then
 * bytes that depend on both. */
static void make_record_n(unsigned char *rec, unsigned long size, char letter, unsigned n) {
    unsigned v = 6;
    for (unsigned long i = 6; i < size; i++) {
        rec[i] = (unsigned char)(letter + n * 7u + v);
        if (++v == 251u) v = 0;
    }
    rec[0] = (unsigned char)letter;
    for (int k = 4; k >= 1; k--) {
        rec[k] = (unsigned char)('0' + (n % 10u));
        n /= 10u;
    }
    rec[5] = '-';
}

static int is_record_n(const unsigned char *rec, unsigned long size, char letter, unsigned n) {
    unsigned v = 6;
    for (unsigned long i = 6; i < size; i++) {
        if (rec[i] != (unsigned char)(letter + n * 7u + v)) return 0;
        if (++v == 251u) v = 0;
    }
    return 1;
}

static void make_record(unsigned char *rec, char letter, unsigned n) { make_record_n(rec, APPEND_REC, letter, n); }

static int is_record(const unsigned char *rec, char letter, unsigned n) { return is_record_n(rec, APPEND_REC, letter, n); }

static int append_writer(char letter, unsigned count) {
    atomic_start();
    int fd = open("/data/app", O_WRONLY | O_APPEND);
    if (fd < 0) return 1;
    for (unsigned n = 0; n < count; n++) {
        make_record(big_buf, letter, n);
        if (write(fd, big_buf, APPEND_REC) != (ssize_t)APPEND_REC) return 2;
    }
    return close(fd) == 0 ? 0 : 3;
}

/* Two processes append records of 200 KiB: the file is whole records, each once. */
static int append_body(unsigned records) {
    atomic_start();
    int fd = open("/data/app", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    pid_t pids[2];
    for (int k = 0; k < 2; k++) {
        pids[k] = fork();
        DATA_CHECK(pids[k] >= 0);
        if (pids[k] == 0) _exit(append_writer((char)('A' + k), records));
    }
    DATA_CHECK(wait_ok(pids[0]) == 0 && wait_ok(pids[1]) == 0);
    struct stat st;
    DATA_CHECK(stat("/data/app", &st) == 0 && (unsigned long)st.st_size == 2UL * records * APPEND_REC);
    fd = open("/data/app", O_RDONLY);
    DATA_CHECK(fd >= 0);
    static unsigned char seen[2 * 128];
    DATA_CHECK(2 * records <= sizeof seen);
    memset(seen, 0, sizeof seen);
    for (unsigned k = 0; k < 2 * records; k++) {
        DATA_CHECK(read_up_to(fd, big_buf, APPEND_REC) == (long)APPEND_REC);
        unsigned n = 0;
        for (int d = 1; d <= 4; d++) n = n * 10u + (unsigned)(big_buf[d] - '0');
        if ((big_buf[0] != 'A' && big_buf[0] != 'B') || big_buf[5] != '-' || n >= records ||
            !is_record(big_buf, (char)big_buf[0], n)) {
            printf("posix-data: record %u is cut or mixed: %c %u\n", k, big_buf[0], n);
            return 20;
        }
        unsigned slot = (unsigned)(big_buf[0] == 'B') * records + n;
        DATA_CHECK(!seen[slot]);
        seen[slot] = 1;
    }
    DATA_CHECK(close(fd) == 0 && unlink("/data/app") == 0);
    return 0;
}

/* ---- readv and writev of a program: one call of the layer for the whole vector (issue #581) ---- */

#define VEC_HALF CELL_BYTES_C
#define VEC_REC (2UL * VEC_HALF)

/* An O_APPEND writer of the vector form: a record of 128 KiB in two buffers of 64 KiB, `count`
 * times, each by one writev. */
static int vec_append_writer(char letter, unsigned count) {
    atomic_start();
    int fd = open("/data/vapp", O_WRONLY | O_APPEND);
    if (fd < 0) return 1;
    for (unsigned n = 0; n < count; n++) {
        make_record_n(big_buf, VEC_REC, letter, n);
        struct iovec v[2] = {{big_buf, VEC_HALF}, {big_buf + VEC_HALF, VEC_HALF}};
        if (writev(fd, v, 2) != (ssize_t)VEC_REC) return 2;
    }
    return close(fd) == 0 ? 0 : 3;
}

/* Two processes append records of two buffers each with writev: the file is whole records, each
 * once, so no buffer of one writer came between the buffers of the other. */
static int vec_append_body(unsigned records) {
    atomic_start();
    int fd = open("/data/vapp", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && close(fd) == 0);
    pid_t pids[2];
    for (int k = 0; k < 2; k++) {
        pids[k] = fork();
        DATA_CHECK(pids[k] >= 0);
        if (pids[k] == 0) _exit(vec_append_writer((char)('A' + k), records));
    }
    DATA_CHECK(wait_ok(pids[0]) == 0 && wait_ok(pids[1]) == 0);
    struct stat st;
    DATA_CHECK(stat("/data/vapp", &st) == 0 && (unsigned long)st.st_size == 2UL * records * VEC_REC);
    fd = open("/data/vapp", O_RDONLY);
    DATA_CHECK(fd >= 0);
    static unsigned char seen[2 * 128];
    DATA_CHECK(2 * records <= sizeof seen);
    memset(seen, 0, sizeof seen);
    for (unsigned k = 0; k < 2 * records; k++) {
        DATA_CHECK(read_up_to(fd, big_buf, VEC_REC) == (long)VEC_REC);
        unsigned n = 0;
        for (int d = 1; d <= 4; d++) n = n * 10u + (unsigned)(big_buf[d] - '0');
        if ((big_buf[0] != 'A' && big_buf[0] != 'B') || big_buf[5] != '-' || n >= records ||
            !is_record_n(big_buf, VEC_REC, (char)big_buf[0], n)) {
            printf("posix-data: vector record %u is cut or mixed: %c %u\n", k, big_buf[0], n);
            return 20;
        }
        unsigned slot = (unsigned)(big_buf[0] == 'B') * records + n;
        DATA_CHECK(!seen[slot]);
        seen[slot] = 1;
    }
    DATA_CHECK(close(fd) == 0 && unlink("/data/vapp") == 0);
    return 0;
}

static int append_vector_body(void) { return vec_append_body(3); }
static int check_writev_append(void) { return vec_append_body(60 / atomic_less); }

/* The writer of the readv check: 128 KiB of the pattern of A, then of B, at offset 0, `count`
 * times, by messages (small parts: the parts of a reader meet it at every position). */
static int vec_alternating(unsigned count) {
    stafeto_probe_data_ban_window();
    int fd = open("/data/vmix", O_WRONLY);
    if (fd < 0) return 1;
    for (unsigned i = 0; i < count; i++) {
        fill_salt(big_buf, VEC_REC, 21u + (i & 1u));
        if (pwrite(fd, big_buf, VEC_REC, 0) != (ssize_t)VEC_REC) return 2;
        /* A gap of 0 to 3 ms, never the same twice in a row, so the reads meet each pattern. */
        unsigned gap = (i * 7u + 3u) % 4u;
        if (gap) pause_ms(gap);
    }
    return close(fd) == 0 ? 0 : 3;
}

/* One process rewrites a file of 128 KiB with two patterns in turn while another reads it with
 * readv into two buffers of 64 KiB: every readv returns all 128 KiB of one pattern, and the reads
 * meet both patterns of the writer. The reader goes on after `reads` calls until the writer has
 * ended, so the calls overlap its writes. */
static int vec_read_body(unsigned writes, unsigned reads) {
    atomic_start();
    int fd = open("/data/vmix", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    fill_salt(big_buf, VEC_REC, 20);
    DATA_CHECK(pwrite(fd, big_buf, VEC_REC, 0) == (ssize_t)VEC_REC);
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) _exit(vec_alternating(writes));
    unsigned long seen[3] = {0, 0, 0};
    int ended = 0, status = 0;
    for (unsigned i = 0; !ended || i < reads; i++) {
        struct iovec v[2] = {{big_buf, VEC_HALF}, {big_buf + VEC_HALF, VEC_HALF}};
        /* A description of its own at offset 0 for each call: readv moves the position. */
        int rfd = open("/data/vmix", O_RDONLY);
        DATA_CHECK(rfd >= 0);
        ssize_t got = readv(rfd, v, 2);
        DATA_CHECK(close(rfd) == 0);
        if (got != (ssize_t)VEC_REC) {
            printf("posix-data: a readv of 128 KiB returned %ld (read %u)\n", (long)got, i);
            return 20;
        }
        int salt = big_buf[0];
        int which = salt == 20 ? 0 : salt == 21 ? 1 : salt == 22 ? 2 : -1;
        if (which < 0 || !is_salt(big_buf, VEC_REC, (unsigned)salt)) {
            printf("posix-data: a readv of 2 x 64 KiB is mixed: first byte %d, read %u\n", salt, i);
            return 20;
        }
        seen[which]++;
        if (!ended && i + 1 >= reads) {
            pid_t done = waitpid(pid, &status, WNOHANG);
            DATA_CHECK(done == 0 || done == pid);
            ended = done == pid;
        }
        DATA_CHECK(i < 100000);
    }
    DATA_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    printf("posix-data: vector reads: %lu saw the first pattern, %lu the pattern of A, %lu the pattern of B\n", seen[0],
           seen[1], seen[2]);
    if (seen[1] == 0 || seen[2] == 0) {
        printf("posix-data: vector reads: the reads did not meet both patterns of the writer\n");
        return 22;
    }
    DATA_CHECK(close(fd) == 0 && unlink("/data/vmix") == 0);
    return 0;
}

static int check_readv_whole(void) { return vec_read_body(40 / atomic_less, 80 / atomic_less); }
static int readv_inline_body(void) { return vec_read_body(8, 8); }

/* The vector calls of any size in the small: parts of 100, 0 and 5000 bytes, the position that
 * moves, the end of the file, the empty vector, a directory. */
static int check_vector_small(void) {
    int fd = open("/data/vsmall", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    unsigned char a[100], b[5000], c[5100];
    fill_salt(a, sizeof a, 30);
    fill_salt_at(b, sizeof b, 30, 100);
    struct iovec w[3] = {{a, sizeof a}, {NULL, 0}, {b, sizeof b}};
    DATA_CHECK(writev(fd, w, 3) == 5100);
    DATA_CHECK(lseek(fd, 0, SEEK_CUR) == 5100);
    DATA_CHECK(lseek(fd, 0, SEEK_SET) == 0);
    unsigned char first[1], rest[5099], more[1];
    struct iovec r[3] = {{first, 1}, {rest, sizeof rest}, {more, 1}};
    DATA_CHECK(readv(fd, r, 3) == 5100);
    memcpy(c, first, 1);
    memcpy(c + 1, rest, sizeof rest);
    DATA_CHECK(is_salt(c, 5100, 30));
    DATA_CHECK(lseek(fd, 0, SEEK_CUR) == 5100);
    DATA_CHECK(readv(fd, r, 3) == 0);
    errno = 0;
    DATA_CHECK(readv(fd, r, 0) == -1 && errno == EINVAL);
    errno = 0;
    DATA_CHECK(writev(fd, w, 0) == -1 && errno == EINVAL);
    /* A sum of lengths above SSIZE_MAX is EINVAL before any byte moves. */
    struct stat before, after;
    DATA_CHECK(fstat(fd, &before) == 0);
    struct iovec huge[2] = {{b, (size_t)SSIZE_MAX / 2 + 1}, {b, (size_t)SSIZE_MAX / 2 + 1}};
    errno = 0;
    DATA_CHECK(writev(fd, huge, 2) == -1 && errno == EINVAL);
    errno = 0;
    DATA_CHECK(readv(fd, huge, 2) == -1 && errno == EINVAL);
    DATA_CHECK(fstat(fd, &after) == 0 && after.st_size == before.st_size);
    /* IOV_MAX buffers go as one call. */
    static unsigned char many[1024];
    static struct iovec m[1024];
    for (int k = 0; k < 1024; k++) {
        many[k] = (unsigned char)(k + 1);
        m[k].iov_base = &many[k];
        m[k].iov_len = 1;
    }
    DATA_CHECK(lseek(fd, 0, SEEK_SET) == 0);
    DATA_CHECK(writev(fd, m, 1024) == 1024);
    static unsigned char back[1024];
    DATA_CHECK(pread(fd, back, 1024, 0) == 1024 && memcmp(back, many, 1024) == 0);
    DATA_CHECK(close(fd) == 0 && unlink("/data/vsmall") == 0);
    int dir = open("/data", O_RDONLY);
    DATA_CHECK(dir >= 0);
    errno = 0;
    DATA_CHECK(readv(dir, r, 3) == -1 && errno == EISDIR);
    DATA_CHECK(close(dir) == 0);
    return 0;
}

/* Runs `body` in a child that goes by messages, and judges what the child's counters say. */
static int inline_child(int (*body)(void)) {
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) {
        atomic_ban = 1;
        atomic_start();
        struct dcount c0 = dcounts();
        int bad = body();
        struct dcount c = dcounts();
        if (bad == 0 && (c.cell != c0.cell || c.inl == c0.inl)) {
            printf("posix-data: the window was used (%llu cell parts, %llu inline parts)\n", c.cell - c0.cell,
                   c.inl - c0.inl);
            bad = 21;
        }
        _exit(bad == 0 ? 0 : 1);
    }
    return wait_ok(pid);
}

static int mix_whole_scaled(void) {
    /* The form that a break of the leases shows in at once, first: its reads fail the check. */
    int single = mix_form(1, 6, 12);
    return single != 0 ? single : mix_form(2, 200 / atomic_less, 400 / atomic_less);
}
static int mix_whole_inline(void) { return mix_form(2, 6, 12); }
static int append_inline_body(void) { return append_body(3); }

static int check_mix(void) { return mix_whole_scaled(); }

static int check_unmapped(void) {
    struct dcount c = dcounts();
    printf("posix-data: window ready %llu, mappings of its object %llu, free cells %llu\n", c.ready, c.mappings, c.free_cells);
    DATA_CHECK(c.ready == 1 && c.mappings == 1 && c.free_cells == 2);
    return 0;
}

static int check_append(void) { return append_body(100 / atomic_less); }

static int check_inline(void) {
    DATA_CHECK(inline_child(mix_whole_inline) == 0);
    DATA_CHECK(inline_child(append_inline_body) == 0);
    DATA_CHECK(inline_child(append_vector_body) == 0);
    DATA_CHECK(inline_child(readv_inline_body) == 0);
    return 0;
}

/* Three callers in one process (this thread and two more) write 1 MiB at once, each to a file of
 * its own, in a process that has not made its window yet: the window is made by the first call and
 * the others wait for it, and with two cells for three calls the third waits for a cell. Every part
 * goes through a cell: no part is sent by messages (issue 1052).
 *
 * A call that finds no free cell for 2 s goes by messages, whole; a host that stalls for that long
 * brings it about with no fault of the layer. Such a round (every call by messages has the reason
 * `cells busy`, the other calls went through cells, no lease lapsed, the bytes are right and both
 * cells are free at the end) is CELLS_BUSY, and the check runs it again in a new process with a new
 * window, at most CELLS_TRIES times: one round must be clean. A layer that does not wait for a cell
 * sends calls by messages in every round. */
#define CELLS_ROUNDS 6
#define CELLS_CALLERS 3
#define CELLS_CALLS (CELLS_CALLERS * CELLS_ROUNDS)
#define CELLS_TRIES 3
#define CELLS_BUSY 41
static unsigned long long cells_longest[CELLS_CALLERS];
static int cells_fd[CELLS_CALLERS];
static volatile int cells_go;
static volatile int cells_bad[CELLS_CALLERS];

static int cells_write(int k) {
    for (int i = 0; i < CELLS_ROUNDS; i++) {
        unsigned long long began = now_ms();
        if (pwrite(cells_fd[k], big_buf, MIB, 0) != (ssize_t)MIB) return 1;
        unsigned long long took = now_ms() - began;
        if (took > cells_longest[k]) cells_longest[k] = took;
    }
    return 0;
}

static void *cells_thread(void *arg) {
    int k = (int)(intptr_t)arg;
    while (!cells_go) sched_yield();
    cells_bad[k] = cells_write(k);
    return NULL;
}

static int cells_body(void) {
    fill_salt(big_buf, MIB, 30);
    char name[24];
    for (int k = 0; k < CELLS_CALLERS; k++) {
        snprintf(name, sizeof name, "/data/cells%d", k);
        cells_fd[k] = open(name, O_RDWR | O_CREAT | O_TRUNC, 0644);
        DATA_CHECK(cells_fd[k] >= 0);
    }
    pthread_attr_t attr;
    DATA_CHECK(pthread_attr_init(&attr) == 0 && pthread_attr_setstacksize(&attr, 128 * 1024) == 0);
    pthread_t t[CELLS_CALLERS];
    for (int k = 1; k < CELLS_CALLERS; k++) DATA_CHECK(pthread_create(&t[k], &attr, cells_thread, (void *)(intptr_t)k) == 0);
    struct dcount c0 = dcounts();
    cells_go = 1;
    cells_bad[0] = cells_write(0);
    for (int k = 1; k < CELLS_CALLERS; k++) DATA_CHECK(pthread_join(t[k], NULL) == 0);
    struct dcount c1 = dcounts();
    printf("posix-data: three callers: %llu parts through cells, %llu by messages, %llu lapsed calls\n", c1.cell - c0.cell,
           c1.inl - c0.inl, c1.lapsed - c0.lapsed);
    printf("posix-data: calls by messages by reason (handler %llu, no window %llu, claim waited out %llu, claim without window %llu, "
           "WINDOW failed %llu, cells busy %llu, wait broken %llu, no record %llu, NO_WINDOW %llu, fork %llu, ask waited out %llu, "
           "all %llu); last WINDOW status %llx\n",
           c1.why[0] - c0.why[0], c1.why[1] - c0.why[1], c1.why[2] - c0.why[2], c1.why[3] - c0.why[3], c1.why[4] - c0.why[4],
           c1.why[5] - c0.why[5], c1.why[6] - c0.why[6], c1.why[7] - c0.why[7], c1.why[8] - c0.why[8], c1.why[9] - c0.why[9],
           c1.why[10] - c0.why[10], c1.why[11] - c0.why[11], c1.last_send);
    /* A call that waited 2 s while the longest calls of the others are short was passed over. */
    printf("posix-data: three callers: the longest call of each %llu, %llu and %llu ms, free cells %llu\n", cells_longest[0],
           cells_longest[1], cells_longest[2], c1.free_cells);
    for (int k = 0; k < CELLS_CALLERS; k++) {
        DATA_CHECK(cells_bad[k] == 0);
        DATA_CHECK(file_has_salt(cells_fd[k], MIB, 30));
        DATA_CHECK(close(cells_fd[k]) == 0);
        snprintf(name, sizeof name, "/data/cells%d", k);
        DATA_CHECK(unlink(name) == 0);
    }
    DATA_CHECK(c1.lapsed == c0.lapsed);
    DATA_CHECK(c1.free_cells == 2);
    /* 16 parts for each call of 1 MiB, and none by messages but for the calls that waited 2 s. */
    unsigned long long busy = c1.why[5] - c0.why[5];
    DATA_CHECK(c1.why[11] - c0.why[11] == busy && busy <= CELLS_CALLS);
    DATA_CHECK(c1.cell - c0.cell == (CELLS_CALLS - busy) * 16);
    DATA_CHECK((c1.inl == c0.inl) == (busy == 0));
    return busy == 0 ? 0 : CELLS_BUSY;
}

/* ---- the lease: a writer stopped between the parts of a call ---- */

/* Writes 1 MiB again and again at offset 0 until a call comes back short: the lease lapsed. */
static int lapse_writer(void) {
    int fd = open("/data/lapse", O_WRONLY);
    if (fd < 0) return 1;
    fill_salt(big_buf, MIB, 42);
    unsigned long long lapsed0 = dcounts().lapsed;
    for (int i = 0; i < 6000; i++) {
        ssize_t r = pwrite(fd, big_buf, MIB, 0);
        if (r == (ssize_t)MIB) continue;
        unsigned long long lapsed = dcounts().lapsed - lapsed0;
        printf("posix-data: the stopped writer: a call returned %ld of 1 MiB, lapsed calls %llu\n", (long)r, lapsed);
        if (r < 0 || (unsigned long)r % CELL_BYTES_C != 0) return 3;
        return lapsed >= 1 ? 0 : 4;
    }
    return 2;
}

/* The wait of a job that goes first after a lapse of a write lease: the gap of 1 s, the lateness of
 * the lapse (a quarter of a second), and the tail of the rewrite that stopped. The service copies
 * the tail in steps of 64 KiB, one after every job (issue 626, `lib/datafs/src/server/tail.rs`), and
 * the waiter for the file waits for all of them. The cost of a step with the jobs between steps:
 * 44 to 60 ms measured on a Mac with Apple silicon under QEMU; the bound is 100 ms. A slower host
 * copies slower, so the share of the tail in the bound is also allowed `TAIL_FILLS` times the time
 * the run took to write the file (issue 1299). On the arm64 runner of GitHub the wait after the gap
 * was 5 times that time (1.3 s against 260 ms), so 12 leaves more than twice that. */
#define LAPSE_GAP_MS 1000ULL
#define LAPSE_LATE_MS 250ULL
#define TAIL_STEP_MS 100ULL
#define TAIL_STEPS_PER_MIB 16ULL
#define TAIL_FILLS 12ULL
#define LAPSE_BOUND_MS(tail_mib) (LAPSE_GAP_MS + LAPSE_LATE_MS + (tail_mib) * TAIL_STEPS_PER_MIB * TAIL_STEP_MS)

/* The free space of /data in KiB, for the lines of the checks that write a lot. */
static unsigned long long free_kib(void) {
    struct statvfs v;
    if (statvfs("/data", &v) != 0) return 0;
    return (unsigned long long)v.f_bavail * v.f_frsize / 1024;
}

/* A writer stopped in the middle of a rewrite of a file of `prefill_mib` MiB (0: a file that grows):
 * another caller of the file waits for its lease, then for the work of its own job, up to `max_ms`,
 * or the gap, the lateness and `TAIL_FILLS` times the writes of the file where that is longer. */
static int lapse_rewrite(unsigned prefill_mib, unsigned long long max_ms) {
    /* A file a failed run left behind would fake a second failure (EEXIST). */
    unlink("/data/lapse");
    printf("posix-data: free space %llu KiB before the stop\n", free_kib());
    int fd = open("/data/lapse", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    fill_salt(big_buf, MIB, 42);
    unsigned long long fill0 = now_ms();
    for (unsigned k = 0; k < prefill_mib; k++) DATA_CHECK(pwrite(fd, big_buf, MIB, (off_t)k * (off_t)MIB) == (ssize_t)MIB);
    unsigned long long fill = now_ms() - fill0;
    if (prefill_mib != 0) printf("posix-data: the file of %u MiB written in %llu ms\n", prefill_mib, fill);
    unsigned long long scaled = LAPSE_GAP_MS + LAPSE_LATE_MS + TAIL_FILLS * fill;
    if (prefill_mib != 0 && max_ms < scaled) max_ms = scaled;
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) _exit(lapse_writer());
    /* A stop between two calls leaves no lease: the read is quick, and the stop is tried again. */
    unsigned long long waited = 0;
    int attempts = 0;
    while (attempts < 40 && waited < 800) {
        pause_ms(30 + (unsigned)(attempts * 13 % 47));
        DATA_CHECK(kill(pid, SIGSTOP) == 0);
        unsigned long long t0 = now_ms();
        char b;
        DATA_CHECK(pread(fd, &b, 1, 0) >= 0);
        waited = now_ms() - t0;
        DATA_CHECK(kill(pid, SIGCONT) == 0);
        attempts++;
    }
    printf("posix-data: a read of the file of %u MiB of a stopped writer answered after %llu ms (attempt %d, bound %llu ms)\n",
           prefill_mib, waited, attempts, max_ms);
    if (waited < 800) kill(pid, SIGKILL);
    DATA_CHECK(wait_ok(pid) == 0 || waited < 800);
    DATA_CHECK(waited >= 800 && waited <= max_ms);
    DATA_CHECK(close(fd) == 0 && unlink("/data/lapse") == 0);
    return 0;
}

static int check_lapse(void) { return lapse_rewrite(0, 2500); }

/* The known defect of issue 626: a stopped rewrite of a file that is filled already leaves a tail
 * of 1 to 2 MiB (the writer rewrites the first MiB of 2), and the waiter's job writes it out. The
 * service says the disk reads and writes of that job with the lapse (`lease lapse N`). The bound is
 * the gap and the tail at its dearest, scaled up on a slow host; it comes down when the copy goes in
 * slices. */
static int check_lapse_tail(void) { return lapse_rewrite(2, LAPSE_BOUND_MS(2)); }

/* A program killed while its request waits for the lease of a stopped writer: the service drops the
 * request (the line `a waiting read of an ended program dropped`, judged by xtask), and a file that a
 * killed program was growing stays whole (stafeto#1950). A reader with no answer after 200 ms is
 * taken to wait for a lease. A slow host can make that wrong in a round, so readers are killed in
 * several rounds and one line is required of the run. */
static int check_killed_waiter(void) {
    unlink("/data/lapse");
    int fd = open("/data/lapse", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    pid_t writer = fork();
    DATA_CHECK(writer >= 0);
    if (writer == 0) _exit(lapse_writer());
    int killed = 0;
    for (int attempts = 0; attempts < 40 && killed < 5; attempts++) {
        pause_ms(30 + (unsigned)(attempts * 13 % 47));
        DATA_CHECK(kill(writer, SIGSTOP) == 0);
        pid_t reader = fork();
        DATA_CHECK(reader >= 0);
        if (reader == 0) {
            char b;
            _exit(pread(fd, &b, 1, 0) >= 0 ? 0 : 1);
        }
        pause_ms(200);
        int status = 0;
        pid_t ended = waitpid(reader, &status, WNOHANG);
        DATA_CHECK(ended == 0 || ended == reader);
        if (ended == 0) {
            DATA_CHECK(kill(reader, SIGKILL) == 0 && waitpid(reader, &status, 0) == reader);
            killed++;
            pause_ms(100);
        }
        DATA_CHECK(kill(writer, SIGCONT) == 0);
    }
    DATA_CHECK(killed >= 3);
    int status = 0;
    DATA_CHECK(kill(writer, SIGKILL) == 0 && waitpid(writer, &status, 0) == writer);
    DATA_CHECK(ftruncate(fd, 0) == 0);
    /* The kill may land before the growth, in the middle of it or after it: the check does not show
     * which, only that the file is whole in each case. The host test of the dropped jobs covers the
     * middle (`tests_grow`). */
    pid_t grower = fork();
    DATA_CHECK(grower >= 0);
    if (grower == 0) _exit(ftruncate(fd, (off_t)(4 * MIB)) == 0 ? 0 : 1);
    pause_ms(20);
    DATA_CHECK(kill(grower, SIGKILL) == 0 && waitpid(grower, &status, 0) == grower);
    pause_ms(2000);
    struct stat st;
    DATA_CHECK(fstat(fd, &st) == 0 && (st.st_size == 0 || st.st_size == (off_t)(4 * MIB)));
    DATA_CHECK(close(fd) == 0 && unlink("/data/lapse") == 0);
    return 0;
}

/* The vector forms of the lapse: a child calls writev or readv of 16 buffers of 64 KiB (1 MiB)
 * again and again until the count of lapsed calls rises (the lease lapsed while the child was
 * stopped): a writev then comes back short, a readv goes on without the lease and returns all of
 * the 1 MiB, as `read` does. Each buffer on its own would be a call of one cell and no other
 * caller would wait, so only the whole vector holds the file. */
static int lapse_vector_child(int reading) {
    int fd = open("/data/lapse", reading ? O_RDONLY : O_WRONLY);
    if (fd < 0) return 1;
    fill_salt(big_buf, MIB, 42);
    struct iovec v[16];
    for (int k = 0; k < 16; k++) {
        v[k].iov_base = big_buf + (unsigned long)k * CELL_BYTES_C;
        v[k].iov_len = CELL_BYTES_C;
    }
    unsigned long long lapsed0 = dcounts().lapsed;
    for (int i = 0; i < 6000; i++) {
        /* A writer makes the file again each time: the job that goes first after the lapse then
         * has no tail of the old file to write out (littlefs writes it out on any seek, read, sync
         * or close of the shared handle), and its wait is the gap plus one job. The tail has its
         * own check, `check_lapse_tail`. */
        if (!reading && ftruncate(fd, 0) != 0) return 6;
        if (lseek(fd, 0, SEEK_SET) != 0) return 5;
        ssize_t r = reading ? readv(fd, v, 16) : writev(fd, v, 16);
        unsigned long long lapsed = dcounts().lapsed - lapsed0;
        if (reading && r != (ssize_t)MIB) {
            printf("posix-data: the stopped reader: a call returned %ld of 1 MiB\n", (long)r);
            return 3;
        }
        if (r == (ssize_t)MIB && lapsed == 0) continue;
        printf("posix-data: the stopped %s: a call returned %ld of 1 MiB, lapsed calls %llu\n", reading ? "reader" : "writer", (long)r, lapsed);
        if (r < 0 || (!reading && (unsigned long)r % CELL_BYTES_C != 0)) return 3;
        return lapsed >= 1 ? 0 : 4;
    }
    return 2;
}

/* The same stop as `check_lapse`: another caller of the file waits for the lease of the stopped
 * child about a second, and the child's call returns the bytes it moved. */
static int lapse_vector(int reading) {
    unlink("/data/lapse");
    int fd = open("/data/lapse", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    fill_salt(big_buf, MIB, 42);
    DATA_CHECK(pwrite(fd, big_buf, MIB, 0) == (ssize_t)MIB);
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) _exit(lapse_vector_child(reading));
    unsigned long long waited = 0;
    int attempts = 0;
    while (attempts < 40 && waited < 800) {
        pause_ms(30 + (unsigned)(attempts * 13 % 47));
        DATA_CHECK(kill(pid, SIGSTOP) == 0);
        unsigned long long t0 = now_ms();
        /* A reader holds back writers; a writer holds back readers. */
        char b = 42;
        DATA_CHECK((reading ? pwrite(fd, &b, 1, 0) : pread(fd, &b, 1, 0)) >= 0);
        waited = now_ms() - t0;
        DATA_CHECK(kill(pid, SIGCONT) == 0);
        attempts++;
    }
    printf("posix-data: a call on the file of a stopped %s of vectors answered after %llu ms (attempt %d)\n",
           reading ? "reader" : "writer", waited, attempts);
    if (waited < 800) kill(pid, SIGKILL);
    DATA_CHECK(wait_ok(pid) == 0 || waited < 800);
    DATA_CHECK(waited >= 800 && waited <= 2500);
    DATA_CHECK(close(fd) == 0 && unlink("/data/lapse") == 0);
    return 0;
}

static int check_lapse_writev(void) { return lapse_vector(0); }
static int check_lapse_readv(void) { return lapse_vector(1); }

/* The checks with signals, threads and forks run in a process of their own, on a thread with a
 * stack of 128 KiB (the main thread's is 64 KiB, and a handler that calls the layer runs on it
 * above the frames of the call it interrupted): a fault ends only that process, and the check says
 * which signal did it. Its window is its own. */
static int (*thread_body)(void);

static void *thread_main(void *arg) {
    (void)arg;
    return (void *)(intptr_t)thread_body();
}

static int on_big_stack(int (*body)(void)) {
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0 || pthread_attr_setstacksize(&attr, 128 * 1024) != 0) return 20;
    thread_body = body;
    pthread_t t;
    void *result = (void *)99;
    if (pthread_create(&t, &attr, thread_main, NULL) != 0) return 21;
    if (pthread_join(t, &result) != 0) return 22;
    return (int)(intptr_t)result;
}

static int isolated(int (*body)(void)) {
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) _exit(on_big_stack(body) == 0 ? 0 : 30);
    return wait_ok(pid);
}

/* ---- signals in the middle of a large call ---- */

static sigjmp_buf h_jump;
/* What the handler does to the call it interrupts (`h_mode`): one value for a row. */
enum {
    H_NONE,  /* no row is under way */
    H_JUMP,  /* a long jump out of the handler */
    H_EXIT,  /* pthread_exit */
    H_WRITE, /* a write to the file of the call */
    H_FORK,  /* a fork */
    H_CLOSE, /* a close of the number of the call */
    H_END,   /* the end of the thread by rt, without pthread_exit */
};
static volatile int h_mode, h_fired, h_stop;
static volatile unsigned long long h_live, h_cell0, h_ms;
static volatile ssize_t h_wrote;
static volatile int h_child, h_fd, h_stage;
static volatile pid_t h_pid;

/* The handler acts once, in the first call it finds under way (a signal between two calls waits for
 * the next one): a long jump, the end of the thread, a write to the file the call writes, or a fork. */
extern _Noreturn void posix_data_end_thread(void);

static void on_usr1(int sig) {
    (void)sig;
    if (h_fired) return;
    struct dcount c = dcounts();
    if (c.live == 0) return;
    h_live = c.live;
    h_fired = 1;
    if (h_mode == H_JUMP) siglongjmp(h_jump, 1);
    if (h_mode == H_EXIT) pthread_exit(NULL);
    if (h_mode == H_END) posix_data_end_thread();
    if (h_mode == H_WRITE) {
        unsigned char small[1000];
        fill_salt(small, sizeof small, 41);
        unsigned long long t = now_ms();
        h_wrote = pwrite(h_fd, small, sizeof small, (off_t)(2 * MIB));
        h_ms = now_ms() - t;
        return;
    }
    if (h_mode == H_CLOSE) {
        /* Another thread submits a write on the file of the interrupted call, which waits for
         * that call's lease; the handler then closes the number. */
        h_stage = 1;
        while (h_stage != 2) pause_ms(1);
        pause_ms(50);
        unsigned long long t = now_ms();
        h_wrote = close(h_fd);
        h_ms = now_ms() - t;
        return;
    }
    if (h_mode == H_FORK) {
        h_cell0 = c.cell;
        pid_t pid = fork();
        if (pid == 0) {
            h_child = 1;
            return;
        }
        h_pid = pid;
    }
}

/* Sends the signal to `*arg` every 12 ms until the handler has acted. */
/* Held while a creator that jumps out of its signal has not stored the identifier yet. */
static volatile int kick_held;
static void *kicker(void *arg) {
    pthread_t target = *(pthread_t *)arg;
    while (kick_held) pause_ms(1);
    while (!h_fired && !h_stop) {
        pause_ms(12);
        if (!h_fired && !h_stop) pthread_kill(target, SIGUSR1);
    }
    return NULL;
}

static int arm_signal(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sigemptyset(&sa.sa_mask);
    h_fired = 0;
    h_stop = 0;
    return sigaction(SIGUSR1, &sa, NULL);
}

/* The thread that sends the signal of a jump (global: a long jump does not keep locals). */
static pthread_t jump_kick;

/* A thread that leaves a large call by a long jump out of a handler. */
static void *jump_thread(void *arg) {
    (void)arg;
    int fd = open("/data/jump", O_RDWR | O_CREAT, 0644);
    if (fd < 0) return (void *)1;
    fill_salt(big_buf, MIB, 31);
    pthread_t me = pthread_self();
    h_mode = H_JUMP;
    h_live = 0;
    if (sigsetjmp(h_jump, 1) == 0) {
        kick_held = 1;
        if (pthread_create(&jump_kick, NULL, kicker, &me) != 0) return (void *)7;
        kick_held = 0;
        for (int i = 0; i < 4000; i++)
            if (pwrite(fd, big_buf, MIB, 0) != (ssize_t)MIB) return (void *)2;
        return (void *)8; /* the signal never came */
    }
    pthread_join(jump_kick, NULL);
    h_mode = H_NONE;
    struct dcount c = dcounts();
    printf("posix-data: after the jump: %llu calls were live in the handler, %llu now, %llu free cells, %llu leases unrecorded\n",
           h_live, c.live, c.free_cells, c.unrecorded);
    if (c.unrecorded != 0) return (void *)12;
    if (h_live < 1) return (void *)3;
    if (c.live != 0 || c.free_cells != 2) return (void *)4;
    /* The lease went back with RELEASE at once (no timer ran it out), so another call on the file does not wait. */
    struct stat st;
    unsigned long long t = now_ms();
    if (stat("/data/jump", &st) != 0) return (void *)5;
    unsigned long long waited = now_ms() - t;
    if (waited > 500) printf("posix-data: the stat after the jump waited %llu ms\n", waited);
    if (waited > 500) return (void *)6;
    /* The thread has jumped out of a handler and still takes a cell in its next large call. */
    unsigned long long cell = c.cell, inl = c.inl;
    if (pwrite(fd, big_buf, MIB, 0) != (ssize_t)MIB) return (void *)9;
    c = dcounts();
    printf("posix-data: the next large call took %llu cell parts and %llu inline parts\n", c.cell - cell, c.inl - inl);
    if (c.cell <= cell || c.inl != inl) return (void *)10;
    if (close(fd) != 0) return (void *)11;
    return NULL;
}

static int check_jump_body(void) {
    DATA_CHECK(arm_signal() == 0);
    pthread_t t;
    void *result = (void *)99;
    DATA_CHECK(pthread_create(&t, NULL, jump_thread, NULL) == 0);
    DATA_CHECK(pthread_join(t, &result) == 0);
    if (result != NULL) printf("posix-data: the thread of the jump ended with %ld\n", (long)(uintptr_t)result);
    DATA_CHECK(result == NULL);
    DATA_CHECK(unlink("/data/jump") == 0);
    return 0;
}

/* A thread that ends in a handler that interrupted a large call. */
static void *exit_thread(void *arg) {
    (void)arg;
    int fd = open("/data/gone", O_RDWR | O_CREAT, 0644);
    if (fd < 0) return (void *)1;
    fill_salt(big_buf, MIB, 32);
    pthread_t me = pthread_self(), kick;
    h_mode = H_EXIT;
    if (pthread_create(&kick, NULL, kicker, &me) != 0) return (void *)2;
    for (int i = 0; i < 4000; i++)
        if (pwrite(fd, big_buf, MIB, 0) != (ssize_t)MIB) return (void *)3;
    return (void *)4; /* the signal never came */
}

static void *end_thread_mid_call(void *arg) {
    (void)arg;
    int fd = open("/data/ended", O_RDWR | O_CREAT, 0644);
    if (fd < 0) return (void *)1;
    fill_salt(big_buf, MIB, 33);
    pthread_t me = pthread_self(), kick;
    h_mode = H_END;
    if (pthread_create(&kick, NULL, kicker, &me) != 0) return (void *)2;
    for (int i = 0; i < 4000; i++)
        if (pwrite(fd, big_buf, MIB, 0) != (ssize_t)MIB) return (void *)3;
    return (void *)4; /* the signal never came */
}

static int check_exit_body(void) {
    DATA_CHECK(arm_signal() == 0);
    pthread_t t;
    void *result = (void *)99;
    DATA_CHECK(pthread_create(&t, NULL, exit_thread, NULL) == 0);
    DATA_CHECK(pthread_join(t, &result) == 0);
    h_mode = H_NONE;
    /* pthread_exit(NULL) from the handler: the result is NULL, and the handler saw a live call. */
    DATA_CHECK(result == NULL && h_live >= 1);
    struct dcount c = dcounts();
    printf("posix-data: after the exit of the thread: %llu free cells, %llu RELEASEs lost, %llu leases unrecorded\n",
           c.free_cells, c.dropped, c.unrecorded);
    DATA_CHECK(c.free_cells == 2 && c.dropped == 0 && c.unrecorded == 0);
    struct stat st;
    unsigned long long t0 = now_ms();
    DATA_CHECK(stat("/data/gone", &st) == 0);
    unsigned long long waited = now_ms() - t0;
    if (waited > 500) printf("posix-data: the stat after the exit waited %llu ms\n", waited);
    DATA_CHECK(waited <= 500);
    DATA_CHECK(unlink("/data/gone") == 0);
    return 0;
}

/* A thread that ends by the call of `rt` in such a handler, without pthread_exit: it gives the
 * cell and the lease up too. It has no value to join. */
static int check_end_body(void) {
    DATA_CHECK(arm_signal() == 0);
    pthread_t t;
    DATA_CHECK(pthread_create(&t, NULL, end_thread_mid_call, NULL) == 0);
    DATA_CHECK(pthread_detach(t) == 0);
    for (int i = 0; i < 5000 && !h_fired; i++) pause_ms(1);
    DATA_CHECK(h_fired && h_live >= 1);
    pause_ms(100);
    h_mode = H_NONE;
    struct dcount c = dcounts();
    printf("posix-data: after the end of the thread: %llu free cells, %llu RELEASEs lost, %llu leases unrecorded\n",
           c.free_cells, c.dropped, c.unrecorded);
    DATA_CHECK(c.free_cells == 2 && c.dropped == 0 && c.unrecorded == 0);
    struct stat st;
    unsigned long long t0 = now_ms();
    DATA_CHECK(stat("/data/ended", &st) == 0);
    unsigned long long waited = now_ms() - t0;
    if (waited > 500) printf("posix-data: the stat after the end waited %llu ms\n", waited);
    DATA_CHECK(waited <= 500);
    DATA_CHECK(unlink("/data/ended") == 0);
    return 0;
}

/* The handler writes to the file the interrupted call is writing: it waits for the lease, which
 * lapses, and for the tail of the rewrite of the 3 MiB file (at most 3 MiB, `LAPSE_BOUND_MS`); the handler's write is done and nothing hangs, and the call that was interrupted comes back
 * with the parts it had done. */
static int check_handler_write_body(void) {
    DATA_CHECK(arm_signal() == 0);
    int fd = open("/data/hw", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    printf("posix-data: hw: file made\n");
    DATA_CHECK(ftruncate(fd, (off_t)(3 * MIB)) == 0);
    printf("posix-data: hw: file grown\n");
    fill_salt(big_buf, MIB, 40);
    h_fd = fd;
    h_mode = H_WRITE;
    h_wrote = -2;
    h_live = 0;
    pthread_t me = pthread_self(), kick;
    DATA_CHECK(pthread_create(&kick, NULL, kicker, &me) == 0);
    ssize_t r = -3;
    printf("posix-data: hw: writing\n");
    for (int i = 0; i < 4000 && !h_fired; i++) r = pwrite(fd, big_buf, MIB, 0);
    printf("posix-data: hw: the handler has run\n");
    h_stop = 1;
    pthread_join(kick, NULL);
    h_mode = H_NONE;
    printf("posix-data: the call returned %ld of %lu; the handler (live %llu) wrote %ld after %llu ms\n", (long)r, MIB,
           h_live, (long)h_wrote, h_ms);
    DATA_CHECK(h_live >= 1 && h_wrote == 1000 && h_ms < LAPSE_BOUND_MS(3));
    DATA_CHECK(r >= 0 && (r == (ssize_t)MIB || ((unsigned long)r % CELL_BYTES_C == 0)));
    /* What the call wrote is its pattern (this call and the calls before it), and the handler's bytes
     * are at 2 MiB. */
    DATA_CHECK(file_has_salt(fd, (unsigned long)r, 40));
    unsigned char small[1000], mine[1000];
    fill_salt(mine, sizeof mine, 41);
    DATA_CHECK(pread(fd, small, sizeof small, (off_t)(2 * MIB)) == 1000 && memcmp(small, mine, 1000) == 0);
    struct dcount c = dcounts();
    DATA_CHECK(c.free_cells == 2 && c.live == 0);
    DATA_CHECK(close(fd) == 0 && unlink("/data/hw") == 0);
    return 0;
}

/* ---- close in a handler and the requests of aio (#1882) ---- */

static struct aiocb h_aio, h_aio_read;
static unsigned char h_aio_back[16];
static volatile unsigned long long h_read_ms;
static unsigned char h_aio_data[1000];

static void on_usr2(int sig) {
    (void)sig;
    h_wrote = close(h_fd);
}

static int aio_end(struct aiocb *cb) {
    for (int i = 0; i < 30000 && aio_error(cb) == EINPROGRESS; i++) pause_ms(1);
    return aio_error(cb);
}

/* A close in a handler of a file with a large aio write under way waits for it: the write is whole
 * in its own file, and the file that gets the number next stays as it was. */
static int check_aio_close_handler_body(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr2;
    DATA_CHECK(sigaction(SIGUSR2, &sa, NULL) == 0);
    int fd = open("/data/ac", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    fill_salt(big_buf, MIB, 50);
    memset(&h_aio, 0, sizeof h_aio);
    h_aio.aio_fildes = fd;
    h_aio.aio_buf = big_buf;
    h_aio.aio_nbytes = MIB;
    h_fd = fd;
    h_wrote = -2;
    struct dcount before = dcounts();
    DATA_CHECK(aio_write(&h_aio) == 0);
    /* The write is under way: its first part was sent. */
    for (struct dcount now = before; now.cell + now.inl == before.cell + before.inl; now = dcounts()) {
        DATA_CHECK(aio_error(&h_aio) == EINPROGRESS);
        sched_yield();
    }
    DATA_CHECK(aio_error(&h_aio) == EINPROGRESS);
    DATA_CHECK(raise(SIGUSR2) == 0 && h_wrote == 0);
    int victim = open("/data/ac-victim", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(victim == fd && write(victim, "keep", 4) == 4);
    int ended = aio_end(&h_aio);
    ssize_t took = aio_return(&h_aio);
    printf("posix-data: the write under way at the close ended with %d and %ld bytes\n", ended, (long)took);
    DATA_CHECK(ended == 0 && took == (ssize_t)MIB);
    char got[32];
    DATA_CHECK(pread(victim, got, sizeof got, 0) == 4 && memcmp(got, "keep", 4) == 0);
    DATA_CHECK(close(victim) == 0);
    fd = open("/data/ac", O_RDONLY);
    DATA_CHECK(fd >= 0 && file_has_salt(fd, MIB, 50) && close(fd) == 0);
    DATA_CHECK(unlink("/data/ac") == 0 && unlink("/data/ac-victim") == 0);
    return 0;
}

static void *aio_submitter(void *arg) {
    (void)arg;
    while (h_stage != 1 && !h_stop) pause_ms(1);
    if (h_stage != 1) return (void *)1;
    int made = aio_write(&h_aio);
    /* The interrupted call holds the lease: a submission waits for no answer about the file. */
    unsigned long long t = now_ms();
    if (made == 0) made = aio_read(&h_aio_read);
    h_read_ms = now_ms() - t;
    h_stage = 2;
    return (void *)(intptr_t)made;
}

/* A handler interrupts a large write, which holds the lease of the file, and closes the number while
 * an aio write on it waits for that lease: the lease lapses and `close` comes back. */
static int check_aio_close_lease_body(void) {
    DATA_CHECK(arm_signal() == 0);
    int fd = open("/data/al", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    DATA_CHECK(ftruncate(fd, (off_t)(3 * MIB)) == 0);
    fill_salt(big_buf, MIB, 51);
    fill_salt(h_aio_data, sizeof h_aio_data, 52);
    memset(&h_aio, 0, sizeof h_aio);
    h_aio.aio_fildes = fd;
    h_aio.aio_buf = h_aio_data;
    h_aio.aio_nbytes = sizeof h_aio_data;
    h_aio.aio_offset = (off_t)(2 * MIB);
    memset(&h_aio_read, 0, sizeof h_aio_read);
    h_aio_read.aio_fildes = fd;
    h_aio_read.aio_buf = h_aio_back;
    h_aio_read.aio_nbytes = sizeof h_aio_back;
    h_fd = fd;
    h_mode = H_CLOSE;
    h_stage = 0;
    h_wrote = -2;
    pthread_t me = pthread_self(), kick, submit;
    DATA_CHECK(pthread_create(&submit, NULL, aio_submitter, NULL) == 0);
    DATA_CHECK(pthread_create(&kick, NULL, kicker, &me) == 0);
    for (int i = 0; i < 4000 && !h_fired; i++) (void)!pwrite(fd, big_buf, MIB, 0);
    h_stop = 1;
    void *made = (void *)99;
    pthread_join(kick, NULL);
    pthread_join(submit, &made);
    h_mode = H_NONE;
    printf("posix-data: the close in the handler returned %ld after %llu ms\n", (long)h_wrote, h_ms);
    printf("posix-data: a read was submitted in %llu ms while a call held the lease\n", h_read_ms);
    DATA_CHECK(made == NULL && h_wrote == 0);
    DATA_CHECK(h_read_ms < 300);
    DATA_CHECK(aio_end(&h_aio_read) == ECANCELED && aio_return(&h_aio_read) == -1);
    DATA_CHECK(h_ms >= 300 && h_ms < LAPSE_BOUND_MS(3));
    DATA_CHECK(aio_end(&h_aio) == 0 && aio_return(&h_aio) == (ssize_t)sizeof h_aio_data);
    fd = open("/data/al", O_RDONLY);
    unsigned char back[1000];
    DATA_CHECK(fd >= 0 && pread(fd, back, sizeof back, (off_t)(2 * MIB)) == 1000);
    DATA_CHECK(memcmp(back, h_aio_data, sizeof back) == 0);
    DATA_CHECK(close(fd) == 0 && unlink("/data/al") == 0);
    return 0;
}

static int check_aio_close_handler(void) { return isolated(check_aio_close_handler_body); }
static int check_aio_close_lease(void) { return isolated(check_aio_close_lease_body); }

/* A fork inside a handler that interrupts a large call: the child returns from the handler into
 * the call, which goes on by messages and touches no cell of the parent. */
static int check_fork_in_handler_body(void) {
    DATA_CHECK(arm_signal() == 0);
    int fd = open("/data/fh", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    fill_salt(big_buf, MIB, 33);
    h_mode = H_FORK;
    h_child = 0;
    h_pid = 0;
    h_live = 0;
    pthread_t me = pthread_self(), kick;
    DATA_CHECK(pthread_create(&kick, NULL, kicker, &me) == 0);
    ssize_t r = -3;
    for (int i = 0; i < 4000 && h_pid == 0 && !h_child; i++) r = pwrite(fd, big_buf, MIB, 0);
    if (h_child) {
        /* The child: the call it returned into ended; it took no cell after the fork. */
        struct dcount c = dcounts();
        printf("posix-data: the child's call returned %ld; cell parts %llu before the fork, %llu after\n", (long)r,
               h_cell0, c.cell);
        _exit(c.cell == h_cell0 ? 0 : 1);
    }
    h_stop = 1;
    pthread_join(kick, NULL);
    h_mode = H_NONE;
    DATA_CHECK(h_pid > 0);
    DATA_CHECK(wait_ok(h_pid) == 0);
    DATA_CHECK(r == (ssize_t)MIB);
    struct dcount c = dcounts();
    DATA_CHECK(c.free_cells == 2 && c.live == 0);
    DATA_CHECK(file_has_salt(fd, MIB, 33));
    DATA_CHECK(close(fd) == 0 && unlink("/data/fh") == 0);
    return 0;
}

/* ---- fork in another thread's call, and a descriptor passed with SCM_RIGHTS ---- */

static void *fork_writer(void *arg) {
    int fd = *(int *)arg;
    fill_salt(big_buf, MIB, 34);
    for (int i = 0; i < 30; i++)
        if (pwrite(fd, big_buf, MIB, 0) != (ssize_t)MIB) return (void *)2;
    return NULL;
}

/* The child of the fork: its own large write and read-back through its own window. */
static int fork_child_body(void) {
    fill_salt(big_buf, MIB, 35);
    int fd = open("/data/fork-child", O_RDWR | O_CREAT | O_EXCL, 0644);
    if (fd < 0) return 2;
    struct dcount c0 = dcounts();
    if (write(fd, big_buf, MIB) != (ssize_t)MIB) return 3;
    if (!file_has_salt(fd, MIB, 35)) return 4;
    struct dcount c1 = dcounts();
    if (c1.cell <= c0.cell || c1.ready != 1) return 5;
    return close(fd) == 0 ? 0 : 6;
}

static int send_fd(int sock, int fd) {
    char data = 'x';
    char control[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {&data, 1};
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    memset(control, 0, sizeof control);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof control;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof fd);
    return sendmsg(sock, &msg, 0) == 1 ? 0 : -1;
}

static int recv_fd(int sock) {
    char data;
    char control[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {&data, 1};
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof control;
    if (recvmsg(sock, &msg, 0) != 1) return -1;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (c == NULL || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) return -1;
    int fd;
    memcpy(&fd, CMSG_DATA(c), sizeof fd);
    return fd;
}

/* The receiver of the descriptor writes 1 MiB through it in one large call. */
static int scm_receiver(int sock) {
    int fd = recv_fd(sock);
    if (fd < 0) return 1;
    fill_salt(big_buf, MIB, 36);
    struct dcount c0 = dcounts();
    if (pwrite(fd, big_buf, MIB, 0) != (ssize_t)MIB) return 3;
    struct dcount c1 = dcounts();
    return c1.cell > c0.cell ? 0 : 4;
}

static int check_fork_and_scm_body(void) {
    printf("posix-data: free space %llu KiB before the fork check\n", free_kib());
    int fd = open("/data/fork-big", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    pthread_t t;
    DATA_CHECK(pthread_create(&t, NULL, fork_writer, &fd) == 0);
    pause_ms(60);
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) _exit(fork_child_body());
    void *result = (void *)99;
    DATA_CHECK(pthread_join(t, &result) == 0 && result == NULL);
    DATA_CHECK(wait_ok(pid) == 0);
    int child = open("/data/fork-child", O_RDONLY);
    DATA_CHECK(child >= 0 && file_has_salt(child, MIB, 35));
    DATA_CHECK(close(child) == 0 && unlink("/data/fork-child") == 0);
    DATA_CHECK(file_has_salt(fd, MIB, 34));
    /* The descriptor goes to another process, which writes through its own window. */
    int pair[2];
    DATA_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) {
        close(pair[0]);
        _exit(scm_receiver(pair[1]));
    }
    close(pair[1]);
    DATA_CHECK(send_fd(pair[0], fd) == 0);
    DATA_CHECK(wait_ok(pid) == 0);
    DATA_CHECK(close(pair[0]) == 0);
    DATA_CHECK(file_has_salt(fd, MIB, 36));
    DATA_CHECK(close(fd) == 0 && unlink("/data/fork-big") == 0);
    return 0;
}

/* ---- the pages of the window go back with the process ---- */

/* The pool of pages the process service has left, in kB (the line MemFree of /proc/meminfo; the
 * image has no /proc, so the layer is asked as that file is made), 0 when it cannot be asked. */
extern unsigned long long stafeto_probe_pool_free(void);

static long pool_free_kb(void) { return (long)(stafeto_probe_pool_free() >> 10); }

/* The program that makes a window and ends: one large write. */
static int window_child(void) {
    fill_salt(big_buf, MIB, 37);
    int fd = open("/data/wc", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 2;
    if (write(fd, big_buf, MIB) != (ssize_t)MIB) return 3;
    struct dcount c = dcounts();
    return c.ready == 1 && c.cell > 0 ? 0 : 4;
}

static int check_pages_come_back(void) {
    long before = pool_free_kb();
    if (before <= 0) printf("posix-data: the process service did not say its free pages\n");
    DATA_CHECK(before > 0);
    char *argv[] = {"posix-data", "window-child", NULL};
    pid_t pid = 0;
    DATA_CHECK(posix_spawn(&pid, "/bin/posix-data", NULL, NULL, argv, environ) == 0);
    DATA_CHECK(wait_ok(pid) == 0);
    long after = 0;
    for (int i = 0; i < 50; i++) {
        after = pool_free_kb();
        if (after >= before - 32) break;
        pause_ms(100);
    }
    printf("posix-data: free pages before %ld kB, after the process with a window ended %ld kB\n", before, after);
    DATA_CHECK(after >= before - 32);
    DATA_CHECK(unlink("/data/wc") == 0);
    return 0;
}

/* ---- the service restarts in the middle of a long write ---- */

static volatile long long rs_total, rs_last;
static volatile int rs_errno;

static void *restart_writer(void *arg) {
    int fd = *(int *)arg;
    fill_salt(big_buf, MIB, 38);
    for (int i = 0; i < 64; i++) {
        errno = 0;
        ssize_t r = write(fd, big_buf, MIB);
        rs_last = r;
        rs_errno = errno;
        if (r > 0) rs_total += r;
        if (r != (ssize_t)MIB) break;
    }
    return NULL;
}

static int check_restart_body(void) {
    int fd = open("/data/rs", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0);
    pthread_t t;
    DATA_CHECK(pthread_create(&t, NULL, restart_writer, &fd) == 0);
    pause_ms(150);
    int dead = open("/data/.die", O_WRONLY | O_TRUNC);
    if (dead >= 0) {
        printf("posix-data: the service did not end\n");
        return 20;
    }
    DATA_CHECK(pthread_join(t, NULL) == 0);
    printf("posix-data: the long write ended after %lld bytes: last result %lld, errno %d\n", rs_total, rs_last, rs_errno);
    DATA_CHECK(rs_total < (long long)(64 * MIB));
    DATA_CHECK((rs_last == -1 && rs_errno == EIO) || rs_last >= 0);
    /* The new instance takes a few seconds. */
    struct stat st;
    int up = 0;
    for (int i = 0; i < 120 && !up; i++) {
        pause_ms(500);
        up = stat("/data/pub", &st) == 0;
    }
    DATA_CHECK(up);
    struct dcount c0 = dcounts();
    fill_salt(big_buf, MIB, 39);
    int fd2 = open("/data/rs2", O_RDWR | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd2 >= 0);
    DATA_CHECK(write(fd2, big_buf, MIB) == (ssize_t)MIB);
    DATA_CHECK(file_has_salt(fd2, MIB, 39));
    DATA_CHECK(close(fd2) == 0);
    struct dcount c1 = dcounts();
    printf("posix-data: after the restart: %llu cell parts, %llu window retries, %llu mappings of the window\n",
           c1.cell - c0.cell, c1.retries - c0.retries, c1.mappings);
    DATA_CHECK(c1.cell > c0.cell && c1.retries - c0.retries <= 1 && c1.mappings == 1);
    return 0;
}

static int check_cells_only(void) {
    for (int i = 1; i <= CELLS_TRIES; i++) {
        pid_t pid = fork();
        DATA_CHECK(pid >= 0);
        if (pid == 0) {
            int bad = on_big_stack(cells_body);
            _exit(bad == 0 || bad == CELLS_BUSY ? bad : 30);
        }
        int bad = wait_ok(pid);
        if (bad != CELLS_BUSY) return bad;
        printf("posix-data: three callers: round %d of %d met cells busy for 2 s\n", i, CELLS_TRIES);
    }
    return 20;
}
static int check_jump(void) { return isolated(check_jump_body); }
static int check_exit(void) { return isolated(check_exit_body); }
static int check_end(void) { return isolated(check_end_body); }
static int check_handler_write(void) { return isolated(check_handler_write_body); }
static int check_fork_in_handler(void) { return isolated(check_fork_in_handler_body); }
static int check_fork_and_scm(void) { return isolated(check_fork_and_scm_body); }
static int check_restart(void) { return isolated(check_restart_body); }

/* ---- the roles ---- */

static int atomic_run(void) {
    if (getuid() != 0) {
        printf("posix-data: the probe is not user 0\n");
        return 20;
    }
    if (!raise_fsize()) {
        printf("posix-data: the limit on the size of a file could not be lifted\n");
        return 20;
    }
    run_check("1 MiB writes and reads never mix", check_mix);
    run_check("the service keeps no cell mapped", check_unmapped);
    run_check("O_APPEND 200 KiB records whole", check_append);
    run_check("inline parts atomic", check_inline);
    run_check("three callers of 1 MiB send cell parts only", check_cells_only);
    run_check("lease lapses after 1 s", check_lapse);
    run_check("a lapsed write leaves its prefix whole", check_mix_lapse);
    run_check("writev and readv of a program on small vectors", check_vector_small);
    run_check("O_APPEND writev of 2 x 64 KiB whole", check_writev_append);
    run_check("readv of 2 x 64 KiB never mixes", check_readv_whole);
    run_check("writev lease lapses after 1 s", check_lapse_writev);
    run_check("readv lease lapses after 1 s", check_lapse_readv);
    run_check("lease lapse waits for its tail", check_lapse_tail);
    run_check("the request of a killed program is dropped", check_killed_waiter);
    run_check("siglongjmp out of a handler returns the cell", check_jump);
    run_check("thread exit mid-call returns the cell", check_exit);
    run_check("an end by rt mid-call returns the cell", check_end);
    run_check("handler write during a long write", check_handler_write);
    run_check("fork in a handler whose child returns", check_fork_in_handler);
    run_check("close in a handler during a large aio write", check_aio_close_handler);
    run_check("close in a handler with an aio request behind a lease", check_aio_close_lease);
    run_check("fork and scm_rights with windows", check_fork_and_scm);
    run_check("window pages come back", check_pages_come_back);
    run_check("restart during a long write", check_restart);
    if (failures != 0) {
        printf("posix-data: %d checks failed\n", failures);
        return 20;
    }
    printf("posix-data: atomic checks passed\n");
    return 0;
}

/* The run of the steps (the service built with the steps and the counts, under -icount on one CPU
 * or in real time on two): the 64 MiB of data-fast with another process that asks for the state of
 * another file all the time, then the checks of data-atomic that do not depend on the time (a lease
 * lasts a second, and an instruction costs 16 ns under -icount, so the others are for the run in real
 * time), with their loops ten times shorter. */
static int stat_child(int fd) {
    fcntl(fd, F_SETFL, O_NONBLOCK);
    unsigned long long worst = 0, calls = 0;
    struct stat st;
    for (;;) {
        char c;
        if (read(fd, &c, 1) == 0) break;
        unsigned long long t = now_us();
        if (stat("/data/pub", &st) != 0) return 1;
        unsigned long long dt = now_us() - t;
        if (dt > worst) worst = dt;
        calls++;
        pause_ms(3);
    }
    printf("posix-data: stat of another file during the write: %llu calls, longest %llu us\n", calls, worst);
    return 0;
}

static int steps_large(void) {
    int pipefd[2];
    DATA_CHECK(pipe(pipefd) == 0);
    pid_t pid = fork();
    DATA_CHECK(pid >= 0);
    if (pid == 0) {
        close(pipefd[1]);
        _exit(stat_child(pipefd[0]));
    }
    close(pipefd[0]);
    int bad = fast_large();
    close(pipefd[1]);
    DATA_CHECK(wait_ok(pid) == 0);
    return bad;
}

static int steps_run(void) {
    if (getuid() != 0) {
        printf("posix-data: the probe is not user 0\n");
        return 20;
    }
    if (!raise_fsize()) {
        printf("posix-data: the limit on the size of a file could not be lifted\n");
        return 20;
    }
    atomic_less = 10;
    run_check("dd 64 MiB with a stat of another file", steps_large);
    run_check("1 MiB writes and reads never mix", check_mix);
    run_check("the service keeps no cell mapped", check_unmapped);
    run_check("O_APPEND 200 KiB records whole", check_append);
    run_check("fork and scm_rights with windows", check_fork_and_scm);
    run_check("window pages come back", check_pages_come_back);
    if (failures != 0) {
        printf("posix-data: %d checks failed\n", failures);
        return 20;
    }
    printf("posix-data: steps checks passed\n");
    return 0;
}

/* The directory cap alone: 1,016 directories made and removed take about 3 million reads of the
 * volume (a removal looks up the pair before its own in the list of every pair). */
static int cap_run(void) {
    run_check("directory cap", directory_cap);
    if (failures != 0) {
        printf("posix-data: %d checks failed\n", failures);
        return 20;
    }
    printf("posix-data: cap checks passed\n");
    return 0;
}

/* The reserve alone: the volume is filled to it in messages of 1,012 bytes (31,000 calls). */
static int full_run(void) {
    run_check("enospc at the reserve then unlink", enospc_at_the_reserve_then_unlink);
    if (failures != 0) {
        printf("posix-data: %d checks failed\n", failures);
        return 20;
    }
    printf("posix-data: full checks passed\n");
    return 0;
}

/* Every call that has one path follows a link onto /data, as a link of its own walk: the current
 * directory becomes the path of the volume (cd -P), and the calls that make changes make them on the
 * volume. rename and link between the two file systems stay EXDEV. A chain of links that go to
 * /data and back is followed within the budget of 32 and fails with ELOOP past it. */
static int calls_through_a_link_follow(void) {
    struct stat st;
    struct statvfs vfs, vfs_link;
    char buf[PATH_MAX];
    DATA_CHECK(mkdir("/lnk2", 0755) == 0);
    DATA_CHECK(symlink("/data", "/lnk2/abs") == 0);
    DATA_CHECK(symlink("/data/dir", "/lnk2/sub") == 0);
    /* Reads of names. */
    DATA_CHECK(realpath("/lnk2/abs/pub", buf) == buf && strcmp(buf, "/data/pub") == 0);
    errno = 0;
    DATA_CHECK(readlink("/lnk2/abs/pub", buf, sizeof buf) == -1 && errno == EINVAL);
    DATA_CHECK(statvfs("/data", &vfs) == 0 && statvfs("/lnk2/abs", &vfs_link) == 0);
    DATA_CHECK(vfs.f_bsize == vfs_link.f_bsize && vfs.f_namemax == vfs_link.f_namemax);
    DIR *d = opendir("/lnk2/sub");
    DATA_CHECK(d != NULL);
    int names = 0;
    for (struct dirent *e; (e = readdir(d)) != NULL;)
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) names++;
    DATA_CHECK(closedir(d) == 0 && names == 3);
    /* The current directory is the path of the volume. */
    DATA_CHECK(chdir("/lnk2/sub") == 0 && getcwd(buf, sizeof buf) == buf);
    DATA_CHECK(strcmp(buf, "/data/dir") == 0);
    DATA_CHECK(stat("a", &st) == 0 && st.st_size == 10 && st.st_dev == data_device);
    DATA_CHECK(chdir("/") == 0);
    /* Changes land on the volume. */
    DATA_CHECK(mkdir("/lnk2/abs/made", 0755) == 0);
    DATA_CHECK(stat("/data/made", &st) == 0 && S_ISDIR(st.st_mode));
    int fd = open("/lnk2/abs/made/f", O_WRONLY | O_CREAT | O_EXCL, 0644);
    DATA_CHECK(fd >= 0 && write(fd, "abc", 3) == 3 && close(fd) == 0);
    DATA_CHECK(stat("/data/made/f", &st) == 0 && st.st_size == 3);
    DATA_CHECK(chmod("/lnk2/abs/made/f", 0600) == 0);
    DATA_CHECK(stat("/data/made/f", &st) == 0 && (st.st_mode & 07777) == 0600);
    DATA_CHECK(truncate("/lnk2/abs/made/f", 1) == 0);
    DATA_CHECK(stat("/data/made/f", &st) == 0 && st.st_size == 1);
    struct timespec times[2] = {{1700000100, 0}, {1700000200, 0}};
    DATA_CHECK(utimensat(AT_FDCWD, "/lnk2/abs/made/f", times, 0) == 0);
    DATA_CHECK(stat("/data/made/f", &st) == 0 && st.st_mtime == 1700000200);
    DATA_CHECK(chown("/lnk2/abs/made/f", 0, 0) == 0);
    errno = 0;
    DATA_CHECK(symlink("x", "/lnk2/abs/made/s") == -1 && errno == EPERM);
    errno = 0;
    DATA_CHECK(mkfifo("/lnk2/abs/made/p", 0644) == -1 && errno == EPERM);
    /* Two file systems: rename and link are EXDEV through a link (both paths cannot follow yet). */
    errno = 0;
    DATA_CHECK(rename("/lnk2/abs/made/f", "/lnk2/abs/made/g") == -1 && errno == EXDEV);
    DATA_CHECK(unlink("/lnk2/abs/made/f") == 0);
    DATA_CHECK(rmdir("/lnk2/abs/made") == 0);
    errno = 0;
    DATA_CHECK(stat("/data/made", &st) == -1 && errno == ENOENT);
    /* A chain that goes to /data and back: /lnk2/c0 -> /data/../lnk2/c1 -> ... -> /data/pub. */
    char from[64], to[96];
    for (int i = 0; i < 5; i++) {
        snprintf(from, sizeof from, "/lnk2/c%d", i);
        if (i == 4) snprintf(to, sizeof to, "/data/pub");
        else snprintf(to, sizeof to, "/data/../lnk2/c%d", i + 1);
        DATA_CHECK(symlink(to, from) == 0);
    }
    fd = open("/lnk2/c0", O_RDONLY);
    unsigned char head[16];
    DATA_CHECK(fd >= 0 && read_up_to(fd, head, 16) == 16 && pattern_is(head, 0, 16, 1));
    DATA_CHECK(close(fd) == 0);
    for (int i = 0; i < 5; i++) {
        snprintf(from, sizeof from, "/lnk2/c%d", i);
        DATA_CHECK(unlink(from) == 0);
    }
    /* 33 links that go back and forth: each counts once, 32 are followed (LINKS_MAX) and the 33rd is ELOOP. */
    for (int i = 0; i < 33; i++) {
        snprintf(from, sizeof from, "/lnk2/d%d", i);
        if (i == 32) snprintf(to, sizeof to, "/data/pub");
        else snprintf(to, sizeof to, "/data/../lnk2/d%d", i + 1);
        DATA_CHECK(symlink(to, from) == 0);
    }
    errno = 0;
    DATA_CHECK(open("/lnk2/d0", O_RDONLY) == -1 && errno == ELOOP);
    errno = 0;
    DATA_CHECK(stat("/lnk2/d0", &st) == -1 && errno == ELOOP);
    /* The whole budget, from the second link of the chain. */
    DATA_CHECK(stat("/lnk2/d1", &st) == 0 && st.st_size == 5000);
    for (int i = 0; i < 33; i++) {
        snprintf(from, sizeof from, "/lnk2/d%d", i);
        DATA_CHECK(unlink(from) == 0);
    }
    DATA_CHECK(unlink("/lnk2/abs") == 0 && unlink("/lnk2/sub") == 0 && rmdir("/lnk2") == 0);
    return 0;
}

/* A signal handler that makes calls through a link while the open of the interrupted thread is in
 * flight: every redirect travels in the value of its own call, so neither disturbs the other. */
static volatile int redirect_stop, redirect_handled, redirect_bad;
static volatile unsigned long long redirect_slowest_us;
void stafeto_probe_proof_cancel(unsigned *retries, unsigned *given_up);
/* The handler is a stress test: realpath is not async-signal-safe, and the handler calls it (and
 * stat) to make the calls of the layer nest inside an open that a signal interrupted. The time it
 * takes is measured, to tell a signal that comes faster than the handler (starvation of the
 * interrupted thread) from a call that does not end. */
static void on_redirect_signal(int sig) {
    (void)sig;
    struct stat st;
    int saved = errno;
    unsigned long long begin = now_us();
    if (stat("/lnk3/abs/pub", &st) != 0 || st.st_size != 5000 || st.st_dev != data_device)
        redirect_bad++;
    char buf[PATH_MAX];
    if (realpath("/lnk3/abs/dir", buf) != buf || strcmp(buf, "/data/dir") != 0) redirect_bad++;
    redirect_handled++;
    unsigned long long took = now_us() - begin;
    if (took > redirect_slowest_us) redirect_slowest_us = took;
    errno = saved;
}
static void *redirect_kicker(void *arg) {
    pthread_t target = *(pthread_t *)arg;
    while (!redirect_stop) {
        pause_ms(15);
        if (!redirect_stop) pthread_kill(target, SIGUSR1);
    }
    return NULL;
}
static int redirect_under_signals(void) {
    unsigned char head[32];
    DATA_CHECK(mkdir("/lnk3", 0755) == 0 && symlink("/data", "/lnk3/abs") == 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_redirect_signal;
    sigemptyset(&sa.sa_mask);
    DATA_CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
    pthread_t me = pthread_self(), kicker_thread;
    redirect_stop = redirect_handled = redirect_bad = 0;
    DATA_CHECK(pthread_create(&kicker_thread, NULL, redirect_kicker, &me) == 0);
    int failures_here = 0;
    int opens = 0;
    for (; opens < 2000 && redirect_handled < 10; opens++) {
        int fd = open("/lnk3/abs/pub", O_RDONLY);
        if (fd < 0 || read_up_to(fd, head, sizeof head) != (long)sizeof head ||
            !pattern_is(head, 0, sizeof head, 1))
            failures_here++;
        if (fd >= 0) close(fd);
    }
    redirect_stop = 1;
    DATA_CHECK(pthread_join(kicker_thread, NULL) == 0);
    sa.sa_handler = SIG_DFL;
    DATA_CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
    unsigned retries = 0, given_up = 0;
    stafeto_probe_proof_cancel(&retries, &given_up);
    printf("posix-data: the handler ran %d times during %d opens, the slowest took %llu us, "
           "cancels retried %u, given up %u\n",
           redirect_handled, opens, redirect_slowest_us, retries, given_up);
    DATA_CHECK(failures_here == 0 && redirect_bad == 0 && redirect_handled > 0);
    DATA_CHECK(unlink("/lnk3/abs") == 0 && rmdir("/lnk3") == 0);
    return 0;
}

static volatile sig_atomic_t starting, delivered;

static void startup_signal(int sig) {
    if (sig == SIGALRM && starting) delivered++;
}

/* This runs in a fresh copy of the main thread. Paint only below the
 * current SP, before starting the timer. Keep the timer live across every
 * attempt, including the masked part of exec and the return to the caller. */
static int startup_depth(int spawn) {
    char *args[] = {"posix-data", "stack-child", NULL};
    struct sigaction action = {.sa_handler = startup_signal, .sa_flags = SA_RESTART};
    sigemptyset(&action.sa_mask);
    DATA_CHECK(sigaction(SIGALRM, &action, NULL) == 0);
    timer_t timer;
    struct sigevent event = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGALRM};
    DATA_CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    struct itimerspec tick = {.it_interval = {0, 1000000}, .it_value = {0, 1000000}};
    uintptr_t sp;
    __asm__ volatile("mov %0, sp" : "=r"(sp) :: "memory");
    const uintptr_t top = 0x100000000UL, low = top - 65536;
    DATA_CHECK(sp > low && sp < top);
    for (uintptr_t p = low; p < sp; p++) *(volatile unsigned char *)p = 0xa5;
    unsigned long long begin = now_us();
    DATA_CHECK(timer_settime(timer, 0, &tick, NULL) == 0);
    for (int i = 0; i < 64 && delivered < 4; i++) {
        pid_t pid = 0;
        starting = 1;
        if (spawn) {
            DATA_CHECK(posix_spawnp(&pid, "/bin/posix-data", NULL, NULL, args, environ) == 0);
        } else {
            DATA_CHECK(execve("/bin/no-stack-child", args, environ) == -1 && errno == ENOENT);
        }
        starting = 0;
        if (spawn) DATA_CHECK(wait_ok(pid) == 0);
    }
    DATA_CHECK(timer_delete(timer) == 0);
    uintptr_t p = low;
    while (p < sp && *(volatile unsigned char *)p == 0xa5) p++;
    printf("posix-data: %s with %d signals used %lu bytes, %lu free, %llu us\n",
           spawn ? "posix_spawnp" : "execve", delivered, top - p, p - low, now_us() - begin);
    DATA_CHECK(delivered >= 4 && p > low && p < sp);
    return 0;
}

static int startup_stack(void) {
    for (int spawn = 0; spawn <= 1; spawn++) {
        pid_t pid = fork();
        if (!pid) _exit(startup_depth(spawn));
        DATA_CHECK(pid > 0 && wait_ok(pid) == 0);
    }
    return 0;
}

static int first(void) {
    if (getuid() != 0) {
        printf("posix-data: the probe is not user 0\n");
        return 20;
    }
    run_check("no layer service is not waited for", no_layer_service_is_not_waited_for);
    run_check("startup stack under signals", startup_stack);
    run_check("read pub whole", read_whole);
    run_check("pread", read_by_pread);
    run_check("lseek", seeking);
    run_check("stat pub", stat_known);
    run_check("fstat equals stat", fstat_matches);
    run_check("lstat equals stat", lstat_matches);
    run_check("stat directories", stat_directories);
    run_check("stat owners and modes", stat_owners);
    run_check("readdir d_ino equals st_ino", readdir_numbers);
    run_check("readdir 300 entries once", readdir_many);
    run_check("rewinddir telldir seekdir", rewind_tell_seek);
    run_check("access as root", access_as_root);
    run_check("description survives setuid", description_survives_setuid);
    run_check("modes decide for user 1000", modes_decide_for_user);
    run_check("closed directory hides file", closed_directory_hides_file);
    run_check("chdir fchdir relative", chdir_and_relative);
    run_check("openat fstatat faccessat", at_calls);
    run_check("fork shares the position", fork_shares_position);
    run_check("spawn keeps the descriptor", spawn_keeps_descriptor);
    run_check("exec keeps the descriptor", exec_keeps_descriptor);
    run_check("cloexec closed", cloexec_is_closed);
    run_check("clofork stays with the parent", clofork_stays_with_the_parent);
    run_check("set-ID program reads the descriptor", setid_program_reads_descriptor);
    run_check("real and effective access", real_and_effective_access);
    run_check("datax is the RAM service", datax_is_the_ram_service);
    run_check("symlink onto data redirects", symlink_onto_data_redirects);
    run_check("calls through a link follow", calls_through_a_link_follow);
    run_check("redirect under signals", redirect_under_signals);
    run_check("errno for bad paths", errno_for_bad_paths);
    run_check("statvfs", statvfs_of_the_volume);
    run_check("realpath", realpath_of_the_volume);
    if (failures != 0) {
        printf("posix-data: %d checks failed\n", failures);
        return 20;
    }
    printf("posix-data: read checks passed\n");
    return 0;
}

/* ---- the lends of the data file service on one CPU ----
 * `walk-lend`: a SCHED_FIFO 20 program changes the volume while the service walks it after an
 * unclean end, beside a busy SCHED_FIFO 10 thread: the wait lends the walk the level of the waiter.
 * `stuck-lend`: an ordinary program reads a file while a SCHED_FIFO 10 thread is busy for longer
 * than the service's watch of its worker: the service raises the worker and does not end itself.
 * `grow-lend`: an ordinary program grows a file by a long gap beside the busy thread, which each
 * raise of the worker holds back for one step.
 * `crash-lend`: `stuck-lend` with the disk service crashed at the first read beside the busy thread. */
#define LEND_CHECK(expr)                                                                        \
    do {                                                                                       \
        if (!(expr)) {                                                                         \
            printf("posix-data: check failed at line %d: %s (errno %d)\n", __LINE__, #expr, errno); \
            return (void *)20;                                                                 \
        }                                                                                      \
    } while (0)
/* A volume this full keeps the walk at work for about a second (`probe-slow-walk`). */
#define WALK_LEND_BYTES (24UL * 1024UL * 1024UL)
#define WALK_LEND_BUSY_MS 40000
#define WALK_LEND_LIMIT_MS 25000
#define STUCK_LEND_BUSY_MS 45000
#define STUCK_LEND_BYTES (8UL * 1024UL * 1024UL)
/* 1,280 steps of the service: with one step in each raise, every 5 s, the growth outlasts the busy
 * thread; a raise that went on would end it in a second. */
#define GROW_LEND_BYTES (20L * 1024L * 1024L)
#define GROW_LEND_GAP_MS 150

static long monotonic_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

static int take_fifo(int priority) {
    struct sched_param level = {0};
    level.sched_priority = priority;
    return pthread_setschedparam(pthread_self(), SCHED_FIFO, &level);
}

/* The pages charged to the program now (src/main.rs), for the harness, which knows its quota
 * (stafeto#1791). */
extern unsigned long posix_data_pages(void);
static void memory_line(void) {
    printf("posix-data: memory: %lu pages\n", posix_data_pages());
}

/* A thread with a small stack. A thread that goes to a policy of real time takes the frames of
 * its whole stack first, and the quota of the program does not hold those of the main stack. */
static int small_thread(pthread_t *t, void *(*body)(void *), void *arg) {
    pthread_attr_t attr;
    struct sched_param zero = {0};
    if (pthread_attr_init(&attr) != 0 || pthread_attr_setstacksize(&attr, 65536) != 0 ||
        pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) != 0 ||
        pthread_attr_setschedpolicy(&attr, SCHED_OTHER) != 0 ||
        pthread_attr_setschedparam(&attr, &zero) != 0)
        return 1;
    return pthread_create(t, &attr, body, arg);
}

/* Runs a role of the lends in a thread of its own; its status is the status of the role. */
static int in_small_thread(void *(*role)(void *)) {
    pthread_t t;
    void *status = NULL;
    if (small_thread(&t, role, NULL) != 0 || pthread_join(t, &status) != 0) return 20;
    return (int)(long)status;
}

/* Spins as SCHED_FIFO 10 for the milliseconds of the argument. */
static void *busy_at_ten(void *ms) {
    if (take_fifo(10) != 0) return (void *)1;
    long end = monotonic_ms() + (long)ms;
    while (monotonic_ms() < end) {
    }
    return NULL;
}

static void *walk_lend_body(void *unused) {
    (void)unused;
    LEND_CHECK(raise_fsize());
    int big = open("/data/big", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    LEND_CHECK(big >= 0 && write_pattern(big, WALK_LEND_BYTES, 7) == 0 && close(big) == 0);
    pid_t child = fork();
    LEND_CHECK(child >= 0);
    if (child == 0) _exit(open("/data/.die", O_WRONLY | O_TRUNC) < 0 ? 0 : 20);
    LEND_CHECK(wait_ok(child) == 0);
    struct stat st;
    int up = 0;
    for (int i = 0; i < 120 && !up; i++) {
        pause_ms(20);
        up = stat("/data/big", &st) == 0;
    }
    LEND_CHECK(up);
    LEND_CHECK(take_fifo(20) == 0);
    pthread_t busy;
    LEND_CHECK(small_thread(&busy, busy_at_ten, (void *)(long)WALK_LEND_BUSY_MS) == 0);
    /* The busy thread stands below main: it runs when main blocks in the call. */
    long began = monotonic_ms();
    LEND_CHECK(mkdir("/data/lmk", 0755) == 0);
    long took = monotonic_ms() - began;
    printf("posix-data: walk-lend: mkdir during the walk took %ld ms\n", took);
    LEND_CHECK(took < WALK_LEND_LIMIT_MS);
    void *bad = NULL;
    LEND_CHECK(pthread_join(busy, &bad) == 0 && bad == NULL);
    printf("posix-data: walk-lend passed\n");
    return NULL;
}

static int crash_role;
static volatile int stuck_reads;
static volatile int stuck_stop;
/* The reader is past the first part of the file, with the rest of it to ask for. */
static volatile int stuck_reading;

/* Several threads read for `stuck-lend`: while one copies what it read, another has its request with the
 * service, so that a job waits beside the loop wherever the loop starts. */
enum { STUCK_READERS = 3 };

/* Reads the file over and over, as an ordinary thread. */
static void *reads_ordinary(void *number) {
    static unsigned char bufs[STUCK_READERS][65536];
    unsigned char *buf = bufs[(long)number];
    while (!stuck_stop) {
        int fd = open("/data/big", O_RDONLY);
        if (fd < 0) return (void *)1;
        /* The disk service of the crash role goes at the first read, and comes back beside the loop. */
        if (crash_role) stuck_reading = 1;
        unsigned long total = 0;
        ssize_t n;
        while ((n = read(fd, buf, sizeof bufs[0])) > 0) {
            total += (unsigned long)n;
            stuck_reading = 1;
        }
        if (close(fd) != 0 || n != 0 || total != STUCK_LEND_BYTES) return (void *)2;
        stuck_reads++;
    }
    return NULL;
}

static void *stuck_lend_body(void *unused) {
    (void)unused;
    /* A child writes the file, so that the reader starts with none of it in its own cache. */
    pid_t child = fork();
    LEND_CHECK(child >= 0);
    if (child == 0) {
        int fd = open("/data/big", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        _exit(fd >= 0 && write_pattern(fd, STUCK_LEND_BYTES, 11) == 0 && fsync(fd) == 0 ? 0 : 20);
    }
    LEND_CHECK(wait_ok(child) == 0);
    LEND_CHECK(take_fifo(20) == 0);
    pthread_t readers[STUCK_READERS];
    int count = crash_role ? 1 : STUCK_READERS;
    if (crash_role) LEND_CHECK(open("/data/.disk-die", O_RDONLY) < 0);
    for (int i = 0; i < count; i++)
        LEND_CHECK(small_thread(&readers[i], reads_ordinary, (void *)(long)i) == 0);
    /* The loop starts while the first reading is under way: a reader that was through with it would ask
     * the service for nothing during the loop. */
    for (int i = 0; i < 5000 && !stuck_reading; i++) pause_ms(1);
    if (crash_role) pause_ms(20);
    LEND_CHECK(stuck_reading && (crash_role || stuck_reads == 0));
    LEND_CHECK(take_fifo(10) == 0);
    long end = monotonic_ms() + STUCK_LEND_BUSY_MS;
    while (monotonic_ms() < end) {
    }
    LEND_CHECK(take_fifo(20) == 0);
    /* Each reader has its stack, its file and the pages of its cache. */
    memory_line();
    stuck_stop = 1;
    void *bad = NULL;
    for (int i = 0; i < count; i++) LEND_CHECK(pthread_join(readers[i], &bad) == 0 && bad == NULL);
    LEND_CHECK(stuck_reads > 0);
    printf("posix-data: %s passed, %d reads\n", crash_role ? "crash-lend" : "stuck-lend", stuck_reads);
    return NULL;
}

/* Grows the file by a gap, as an ordinary thread. */
static void *grows_ordinary(void *fd) {
    return ftruncate((int)(long)fd, GROW_LEND_BYTES) == 0 ? NULL : (void *)1;
}

static void *grow_lend_body(void *unused) {
    (void)unused;
    LEND_CHECK(raise_fsize());
    int fd = open("/data/grown", O_RDWR | O_CREAT, 0644);
    LEND_CHECK(fd >= 0 && take_fifo(20) == 0);
    pthread_t grower;
    LEND_CHECK(small_thread(&grower, grows_ordinary, (void *)(long)fd) == 0);
    pause_ms(20);
    LEND_CHECK(take_fifo(10) == 0);
    long last = monotonic_ms(), end = last + STUCK_LEND_BUSY_MS, longest_gap = 0;
    while (last < end) {
        long now = monotonic_ms();
        if (now - last > longest_gap) longest_gap = now - last;
        last = now;
    }
    LEND_CHECK(take_fifo(20) == 0);
    printf("posix-data: grow-lend: the busy thread was held back for %ld ms at most\n", longest_gap);
    struct stat st;
    LEND_CHECK(longest_gap < GROW_LEND_GAP_MS);
    /* The old size: the growth is still under way. */
    LEND_CHECK(fstat(fd, &st) == 0 && st.st_size == 0);
    void *bad = NULL;
    LEND_CHECK(pthread_join(grower, &bad) == 0 && bad == NULL);
    LEND_CHECK(fstat(fd, &st) == 0 && st.st_size == GROW_LEND_BYTES && close(fd) == 0);
    printf("posix-data: grow-lend passed\n");
    return NULL;
}

/* The program started again by spawn and by exec: reads `count` bytes at `offset` through the
 * descriptor of its argument, which the first role opened and read up to `offset`. */
static int child_read(char **argv) {
    unsigned char buf[64];
    int fd = atoi(argv[2]);
    long offset = atol(argv[3]), count = atol(argv[4]);
    if (count > (long)sizeof buf) return 2;
    if (read_up_to(fd, buf, (unsigned long)count) != count) return 3;
    return pattern_is(buf, (unsigned long)offset, (unsigned long)count, 1) ? 0 : 4;
}

/* A descriptor made with O_CLOEXEC is not in the new image. */
static int child_closed(char **argv) {
    int fd = atoi(argv[2]);
    errno = 0;
    return fcntl(fd, F_GETFD) == -1 && errno == EBADF ? 0 : 5;
}

/* The program init starts has no code in its map to copy, so it cannot fork (the layer answers
 * ENOSYS); a program the loader starts can. The first role is therefore a launcher: it starts the
 * program from /bin with posix_spawn and passes on how it ended. */
int cache_fork_run(void);

static int launcher(void) {
    /* The role the image was built for: DATA_POSIX_MODE is "run" (the read checks) or the name of
     * another role; the host may have written one into the image. */
    static char written[BOOT_VALUE + 1];
    char *role = DATA_POSIX_MODE;
    if (boot_value(boot_role, sizeof ROLE_MARK - 1, written)) role = written;
    char *argv[] = {"posix-data", role, NULL};
    pid_t pid = 0;
    int code = posix_spawn(&pid, "/bin/posix-data", NULL, NULL, argv, environ);
    if (code != 0) {
        printf("posix-data: the launcher could not start /bin/posix-data (error %d)\n", code);
        return 20;
    }
    int status = wait_ok(pid);
    if (status != 0) printf("posix-data: the program ended with %d\n", status);
    return status == 0 ? 0 : 20;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "stack-child") == 0) return 0;
    if (argc > 2 && strcmp(argv[1], "cache-exec") == 0) return cache_exec(atoi(argv[2]));
    if (argc > 2 && strcmp(argv[1], "read-handed") == 0) return read_handed(atoi(argv[2]));
    if (argc > 2 && strcmp(argv[1], "append-child") == 0) return append_lines("/data/w-append", argv[2][0]);
    if (argc > 2 && strcmp(argv[1], "child-write") == 0) return child_write(argv);
    if (argc > 1 && strcmp(argv[1], "write-run") == 0) return write_run();
    if (argc > 1 && strcmp(argv[1], "cap-run") == 0) return cap_run();
    if (argc > 1 && strcmp(argv[1], "clone-share-run") == 0) return clone_share_run();
    if (argc > 1 && strcmp(argv[1], "throughput-run") == 0) return throughput_run();
    if (argc > 1 && strcmp(argv[1], "fast-run") == 0) return fast_run();
    if (argc > 1 && strcmp(argv[1], "atomic-run") == 0) return atomic_run();
    if (argc > 1 && strcmp(argv[1], "steps-run") == 0) return steps_run();
    if (argc > 1 && strcmp(argv[1], "cache-fork-run") == 0) return cache_fork_run();
    if (argc > 1 && strcmp(argv[1], "window-child") == 0) return window_child();
    if (argc > 1 && strcmp(argv[1], "restart-run") == 0) return restart_run();
    if (argc > 1 && strcmp(argv[1], "crash-run") == 0) return crash_run();
    if (argc > 1 && strcmp(argv[1], "verify-run") == 0) return verify_run();
    if (argc > 1 && strcmp(argv[1], "full-run") == 0) return full_run();
    if (argc > 1 && strcmp(argv[1], "walk-run") == 0) return walk_run();
    if (argc > 1 && strcmp(argv[1], "walk-verify") == 0) return walk_verify();
    if (argc > 1 && strcmp(argv[1], "walk-lend") == 0) return in_small_thread(walk_lend_body);
    if (argc > 1 && strcmp(argv[1], "stuck-lend") == 0) return in_small_thread(stuck_lend_body);
    if (argc > 1 && strcmp(argv[1], "grow-lend") == 0) return in_small_thread(grow_lend_body);
    if (argc > 1 && strcmp(argv[1], "crash-lend") == 0) {
        crash_role = 1;
        return in_small_thread(stuck_lend_body);
    }
    if (argc > 4 && strcmp(argv[1], "child-read") == 0) return child_read(argv);
    if (argc > 2 && strcmp(argv[1], "child-closed") == 0) return child_closed(argv);
    if (argc > 1 && strcmp(argv[1], "run") == 0) return first();
    return launcher();
}
