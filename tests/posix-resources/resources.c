/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <sched.h>
#include <setjmp.h>
#include <spawn.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static int failures;
static volatile sig_atomic_t size_signals;
static sigjmp_buf size_jump;

static void check(const char *what, int good) {
    if (!good) {
        printf("posix-resources: %s failed (errno %d)\n", what, errno);
        failures++;
    }
}
static int reaped(pid_t child, int code) {
    int status = 0;
    return waitpid(child, &status, 0) == child && WIFEXITED(status)
        && WEXITSTATUS(status) == code;
}
static int same_limit(int resource, const struct rlimit *expected) {
    struct rlimit actual;
    return getrlimit(resource, &actual) == 0
        && actual.rlim_cur == expected->rlim_cur
        && actual.rlim_max == expected->rlim_max;
}
static int ram_filesystem(const struct statvfs *fs) {
    return fs->f_bsize == 4096 && fs->f_frsize == 4096
        && fs->f_blocks > 0 && fs->f_files > 0 && fs->f_namemax == 255;
}

static int virtual_filesystem(const struct statvfs *fs) {
    return fs->f_bsize == 4096 && fs->f_frsize == 4096
        && fs->f_blocks == 0 && fs->f_bfree == 0 && fs->f_bavail == 0
        && fs->f_files == 0 && fs->f_ffree == 0 && fs->f_favail == 0
        && fs->f_fsid == 0 && fs->f_flag == 0 && fs->f_namemax == 0;
}

static void metadata_acceptance(void) {
    int before = failures;
    const char *directory = "/tmp/resource-sgid";
    check("setgid directory creation", mkdir(directory, 02775) == 0);
    check("setgid directory mode", chmod(directory, 02775) == 0);
    check("privileged directory chown", chown(directory, 0, 100) == 0);
    struct stat st;
    check("directory chown preserves setgid", stat(directory, &st) == 0
        && (st.st_mode & 07777) == 02775 && st.st_gid == 100);
    check("no-op directory chown", chown(directory, (uid_t)-1, (gid_t)-1) == 0);
    check("no-op directory chown preserves setgid", stat(directory, &st) == 0
        && (st.st_mode & 07777) == 02775 && st.st_gid == 100);
    check("child directory creation", mkdir("/tmp/resource-sgid/child", 0755) == 0);
    check("child inherits directory group and setgid", stat("/tmp/resource-sgid/child", &st) == 0
        && st.st_gid == 100 && (st.st_mode & S_ISGID));
    check("setgid directory opens to others", chmod(directory, 02777) == 0);
    for (int member = 0; member < 2; member++) {
        pid_t creator = fork();
        if (creator == 0) {
            if (setgid(member ? 100 : 200) || setuid(1000)) _exit(40);
            int made = open(member ? "/tmp/resource-sgid/member" : "/tmp/resource-sgid/foreign",
                O_CREAT | O_EXCL | O_WRONLY, 02755);
            if (made < 0) _exit(41);
            close(made);
            if (mkfifo(member ? "/tmp/resource-sgid/member-fifo" : "/tmp/resource-sgid/foreign-fifo",
                    02755)) _exit(42);
            _exit(0);
        }
        check("creator under a set-group-ID directory", creator > 0 && reaped(creator, 0));
    }
    check("file of a foreign group loses set-group-ID", stat("/tmp/resource-sgid/foreign", &st) == 0
        && st.st_gid == 100 && !(st.st_mode & S_ISGID) && (st.st_mode & 0777) == 0755);
    check("fifo of a foreign group loses set-group-ID", stat("/tmp/resource-sgid/foreign-fifo", &st) == 0
        && st.st_gid == 100 && !(st.st_mode & S_ISGID));
    check("file of a member group keeps set-group-ID", stat("/tmp/resource-sgid/member", &st) == 0
        && st.st_gid == 100 && (st.st_mode & S_ISGID));
    check("fifo of a member group keeps set-group-ID", stat("/tmp/resource-sgid/member-fifo", &st) == 0
        && (st.st_mode & S_ISGID));
    check("set-group-ID files cleanup", unlink("/tmp/resource-sgid/foreign") == 0
        && unlink("/tmp/resource-sgid/foreign-fifo") == 0 && unlink("/tmp/resource-sgid/member") == 0
        && unlink("/tmp/resource-sgid/member-fifo") == 0);
    check("setgid child cleanup", rmdir("/tmp/resource-sgid/child") == 0);
    check("setgid directory cleanup", rmdir(directory) == 0);
    struct statvfs fs;
    // This image has no terminal service: /dev/null belongs to RAM,
    // while stdout and pipe descriptors belong to other backends.
    check("RAM device pathname statvfs", statvfs("/dev/null", &fs) == 0
        && ram_filesystem(&fs));
    check("output descriptor statvfs block sizes", fstatvfs(STDOUT_FILENO, &fs) == 0
        && virtual_filesystem(&fs));
    int null = open("/dev/null", O_RDONLY);
    check("null descriptor creation", null >= 0);
    if (null >= 0) {
        check("RAM null descriptor statvfs", fstatvfs(null, &fs) == 0
            && ram_filesystem(&fs));
        close(null);
    }
    int ends[2];
    if (pipe(ends) == 0) {
        check("pipe descriptor statvfs block sizes", fstatvfs(ends[0], &fs) == 0
            && virtual_filesystem(&fs));
        close(ends[0]); close(ends[1]);
    } else check("statvfs pipe creation", 0);
    check("inaccessible PATH directory", mkdir("/tmp/resource-denied", 0700) == 0);
    int file = open("/tmp/resource-denied/procs-child", O_CREAT | O_EXCL | O_WRONLY, 0755);
    check("inaccessible PATH candidate", file >= 0);
    if (file >= 0) close(file);
    pid_t tester = fork();
    if (tester == 0) {
        if (setgid(100) || setuid(1000)) _exit(30);
        char *args[] = {"resources", "f6-path-child", NULL};
        pid_t child;
        if (setenv("PATH", "/tmp/resource-denied:/tmp/resource-missing", 1)) _exit(31);
        if (posix_spawnp(&child, "procs-child", NULL, NULL, args, environ) != EACCES) _exit(32);
        if (setenv("PATH", "/tmp/resource-denied:/bin", 1)) _exit(33);
        if (posix_spawnp(&child, "procs-child", NULL, NULL, args, environ) || !reaped(child, 0)) _exit(34);
        _exit(0);
    }
    check("PATH remembers EACCES and continues to later executable", tester > 0 && reaped(tester, 0));
    check("PATH candidate cleanup", unlink("/tmp/resource-denied/procs-child") == 0);
    check("PATH directory cleanup", rmdir("/tmp/resource-denied") == 0);
    if (failures == before) puts("posix-resources: F6 metadata statvfs and PATH ok");
}

static void acceptance(void) {
    int before = failures;
    const long ram_link_max = 384;
#ifdef LINK_MAX
    check("limits.h defines no LINK_MAX (a pathname variable)", 0);
#endif
    check("pathconf LINK_MAX of the RAM file service is its name limit",
        pathconf("/tmp", _PC_LINK_MAX) == ram_link_max);
    static const struct { const char *input, *tail; long value; } numbers[] = {
        {"08", "8", 0}, {"09", "9", 0}, {"077x", "x", 63},
        {"0", "", 0}, {"0x", "x", 0}, {"0Xg", "Xg", 0},
        {"0x20z", "z", 32}
    };
    for (unsigned i = 0; i < sizeof numbers / sizeof numbers[0]; i++) {
        char *end;
        errno = EDOM;
        long value = strtol(numbers[i].input, &end, 0);
        check("strtol base zero stops at the first invalid digit", value == numbers[i].value
            && strcmp(end, numbers[i].tail) == 0 && errno == EDOM);
        check("strtoul base zero", strtoul(numbers[i].input, &end, 0) == (unsigned long)numbers[i].value
            && strcmp(end, numbers[i].tail) == 0);
        check("strtoll base zero", strtoll(numbers[i].input, &end, 0) == numbers[i].value
            && strcmp(end, numbers[i].tail) == 0);
        check("strtoull base zero", strtoull(numbers[i].input, &end, 0) == (unsigned long long)numbers[i].value
            && strcmp(end, numbers[i].tail) == 0);
        check("strtoimax base zero", strtoimax(numbers[i].input, &end, 0) == numbers[i].value
            && strcmp(end, numbers[i].tail) == 0);
        check("strtoumax base zero", strtoumax(numbers[i].input, &end, 0) == (uintmax_t)numbers[i].value
            && strcmp(end, numbers[i].tail) == 0);
    }
    char *end;
    check("signed octal prefix", strtol("-08", &end, 0) == 0 && strcmp(end, "8") == 0);
    const char *source = "/tmp/resource-links";
    int fd = open(source, O_CREAT | O_EXCL | O_WRONLY, 0600);
    check("link-limit source", fd >= 0);
    if (fd >= 0) {
        unsigned made = 0;
        char path[64];
        for (; made < (unsigned)ram_link_max - 1; made++) {
            snprintf(path, sizeof path, "/tmp/resource-link-%u", made);
            if (link(source, path) != 0) break;
        }
        struct stat st;
        check("links reach the advertised limit", made == (unsigned)ram_link_max - 1
            && fstat(fd, &st) == 0 && st.st_nlink == (nlink_t)ram_link_max);
        for (unsigned i = 0; i < made; i++) {
            snprintf(path, sizeof path, "/tmp/resource-link-%u", i);
            check("link-limit cleanup", unlink(path) == 0);
        }
        close(fd);
        check("link-limit source cleanup", unlink(source) == 0);
    }
    if (failures == before) puts("posix-resources: F6 link limit and integer base ok");
}

static void accounts(void) {
    int before = failures;
    static const struct { const char *name; uid_t uid; gid_t gid; } entries[] = {
        {"root", 0, 0}, {"user", 1000, 100}, {"nobody", 65534, 65534}
    };
    for (unsigned i = 0; i < sizeof entries / sizeof entries[0]; i++) {
        struct passwd *pw = getpwnam(entries[i].name);
        check("account name lookup", pw && pw->pw_uid == entries[i].uid
            && pw->pw_gid == entries[i].gid);
        pw = getpwuid(entries[i].uid);
        check("account ID lookup", pw && strcmp(pw->pw_name, entries[i].name) == 0);
        struct group *gr = getgrnam(entries[i].name);
        check("group name lookup", gr && gr->gr_gid == entries[i].gid);
        gr = getgrgid(entries[i].gid);
        check("group ID lookup", gr && strcmp(gr->gr_name, entries[i].name) == 0);
    }
    struct passwd pw, *pw_result = NULL;
    char pw_buffer[512];
    check("caller-owned password buffer", getpwuid_r(0, &pw, pw_buffer,
        sizeof pw_buffer, &pw_result) == 0 && pw_result == &pw
        && strcmp(pw.pw_name, "root") == 0);
    (void)getpwnam("nobody");
    check("password buffer survives later lookup", pw_result == &pw
        && strcmp(pw.pw_name, "root") == 0);
    pw_result = NULL;
    check("password ERANGE", getpwnam_r("root", &pw, pw_buffer, 1, &pw_result) == ERANGE
        && pw_result == NULL);
    struct group gr, *gr_result = NULL;
    char gr_buffer[512];
    check("caller-owned group buffer", getgrgid_r(0, &gr, gr_buffer,
        sizeof gr_buffer, &gr_result) == 0 && gr_result == &gr
        && strcmp(gr.gr_name, "root") == 0);
    (void)getgrnam("nobody");
    check("group buffer survives later lookup", gr_result == &gr
        && strcmp(gr.gr_name, "root") == 0);
    gr_result = NULL;
    check("group ERANGE", getgrnam_r("root", &gr, gr_buffer, 1, &gr_result) == ERANGE
        && gr_result == NULL);
    check("missing account", getpwnam("missing-resource-user") == NULL);
    check("account prefix is a distinct name", getpwnam("roo") == NULL && getpwnam("root-extra") == NULL);
    check("missing group", getgrnam("missing-resource-group") == NULL);
    check("group prefix is a distinct name", getgrnam("roo") == NULL && getgrnam("root-extra") == NULL);
    gr_result = &gr;
    check("missing group clears caller result", getgrnam_r("missing-resource-group", &gr,
        gr_buffer, sizeof gr_buffer, &gr_result) == 0 && gr_result == NULL);
    char unaligned[513];
    gr_result = NULL;
    check("unaligned caller buffer produces aligned member pointers",
        getgrnam_r("root", &gr, unaligned + 1, sizeof unaligned - 1, &gr_result) == 0
        && gr_result == &gr && (uintptr_t)gr.gr_mem % _Alignof(char *) == 0
        && gr.gr_mem[0] && strcmp(gr.gr_mem[0], "root") == 0 && gr.gr_mem[1] == NULL);
    setpwent();
    unsigned count = 0;
    while (getpwent()) count++;
    endpwent();
    check("password enumeration", count == 3);
    setpwent();
    struct passwd *first = getpwent();
    check("password rewind", first && strcmp(first->pw_name, "root") == 0);
    endpwent();
    setgrent(); count = 0;
    while (getgrent()) count++;
    endgrent();
    check("group enumeration", count == 3);
    setgrent();
    struct group *first_group = getgrent();
    check("group rewind", first_group && strcmp(first_group->gr_name, "root") == 0);
    endgrent();
    check("reported supplementary group capacity", sysconf(_SC_NGROUPS_MAX) == 32 && NGROUPS_MAX == 32);
    gid_t groups[32];
    for (unsigned i = 0; i < 32; i++) groups[i] = 12345;
    int group_count = getgroups(0, NULL);
    check("supplementary group count from actual root credentials", group_count == 1);
    check("zero size does not write", getgroups(0, groups) == group_count && groups[0] == 12345);
    check("supplementary root group", getgroups(32, groups) == group_count && groups[0] == 0);
    errno = 0;
    check("negative group array size", getgroups(-1, groups) == -1 && errno == EINVAL);
    struct stat info;
    check("password database permissions", stat("/etc/passwd", &info) == 0
        && info.st_uid == 0 && (info.st_mode & 0777) == 0644);
    check("group database permissions", stat("/etc/group", &info) == 0
        && info.st_uid == 0 && (info.st_mode & 0777) == 0644);
    if (failures == before) puts("posix-resources: accounts and supplementary groups ok");
}

static void nofile(void) {
    int before = failures;
    struct rlimit saved;
    check("read NOFILE", getrlimit(RLIMIT_NOFILE, &saved) == 0);
    int file = open("/tmp/resource-nofile", O_CREAT | O_TRUNC | O_RDWR, 0600);
    check("NOFILE source", file >= 0);
    if (file < 0) return;
    int high = dup2(file, 20);
    check("existing high descriptor", high == 20);
    struct rlimit small = {8, saved.rlim_max};
    check("set NOFILE8", setrlimit(RLIMIT_NOFILE, &small) == 0 && same_limit(RLIMIT_NOFILE, &small));
    check("sysconf follows current NOFILE", sysconf(_SC_OPEN_MAX) == 8);
    check("existing high descriptor remains usable", write(high, "H", 1) == 1);
    check("same-fd dup2 requires no allocation", dup2(high, high) == high);
    errno = 0;
    check("dup2 ceiling", dup2(file, 8) == -1 && errno == EBADF);
    errno = 0;
    check("dup3 ceiling", dup3(file, 8, 0) == -1 && errno == EBADF);
    errno = 0;
    check("F_DUPFD minimum ceiling", fcntl(file, F_DUPFD, 8) == -1 && errno == EINVAL);
    static int opened[1100];
    int count = 0;
    /* The table of the layer (1 024 numbers) is the physical bound; the file
     * service has more places than that. */
    while (count < 1100) {
        int fd = open("/dev/null", O_RDONLY);
        if (fd < 0) break;
        opened[count++] = fd;
        check("open stays below NOFILE", fd < 8);
    }
    check("NOFILE exhaustion", count == 4 && errno == EMFILE);
    if (count) {
        close(opened[--count]);
        int ends[2] = {-1, -1};
        errno = 0;
        check("pipe refuses partial allocation", pipe(ends) == -1 && errno == EMFILE);
        int last = dup(file);
        check("failed pipe restores vacant descriptor", last == 7);
        if (last >= 0) close(last);
    }
    while (count) close(opened[--count]);
    pid_t child = fork();
    if (child == 0) {
        if (!same_limit(RLIMIT_NOFILE, &small) || write(high, "C", 1) != 1) _exit(1);
        if (setuid(65534)) _exit(2);
        struct rlimit raised = {8, saved.rlim_max + 1};
        errno = 0;
        if (setrlimit(RLIMIT_NOFILE, &raised) != -1 || errno != EPERM
            || !same_limit(RLIMIT_NOFILE, &small)) _exit(3);
        _exit(0);
    }
    check("fork inherits limits and enforces hard-raise privilege", child > 0 && reaped(child, 0));
    struct rlimit infinity = {RLIM_INFINITY, RLIM_INFINITY};
    check("privileged infinity roundtrip", setrlimit(RLIMIT_NOFILE, &infinity) == 0
        && same_limit(RLIMIT_NOFILE, &infinity));
    count = 0;
    /* The table of the layer (1 024 numbers) is the physical bound; the file
     * service has more places than that. */
    while (count < 1100) {
        int fd = open("/dev/null", O_RDONLY);
        if (fd < 0) break;
        opened[count++] = fd;
    }
    check("physical capacity remains finite under infinity", count >= 1000 && count <= 1024 && errno == EMFILE);
    while (count) close(opened[--count]);
    struct rlimit invalid = {9, 8};
    errno = 0;
    check("invalid limits are atomic", setrlimit(RLIMIT_NOFILE, &invalid) == -1
        && errno == EINVAL && same_limit(RLIMIT_NOFILE, &infinity));
    check("restore NOFILE", setrlimit(RLIMIT_NOFILE, &saved) == 0);
    close(high); close(file);
    struct rlimit core = {0, 0};
    check("CORE zero succeeds", setrlimit(RLIMIT_CORE, &core) == 0 && same_limit(RLIMIT_CORE, &core));
    if (failures == before) puts("posix-resources: NOFILE allocation and inherited limits ok");
}
static void size_handler(int signal) {
    if (signal == SIGXFSZ) size_signals++;
}
static void size_jump_handler(int signal) {
    if (signal == SIGXFSZ) siglongjmp(size_jump, 1);
}
static void fsize(void) {
    int before = failures;
    struct rlimit saved;
    check("read FSIZE", getrlimit(RLIMIT_FSIZE, &saved) == 0);
    check("FSIZE is unlimited at start",
        saved.rlim_cur == RLIM_INFINITY && saved.rlim_max == RLIM_INFINITY);
    int file = open("/tmp/resource-fsize", O_CREAT | O_TRUNC | O_RDWR, 0600);
    if (file < 0) { check("FSIZE source", 0); return; }
    struct sigaction action = {.sa_handler = size_handler};
    sigemptyset(&action.sa_mask);
    struct sigaction previous;
    check("install SIGXFSZ handler", sigaction(SIGXFSZ, &action, &previous) == 0);
    struct rlimit small = {16, saved.rlim_max};
    check("set FSIZE16", setrlimit(RLIMIT_FSIZE, &small) == 0 && same_limit(RLIMIT_FSIZE, &small));
    check("write before limit", write(file, "abcdefghijkl", 12) == 12);
    check("write stops at limit", write(file, "mnopqrst", 8) == 4 && size_signals == 0);
    off_t position = lseek(file, 0, SEEK_CUR);
    errno = 0;
    check("FSIZE EFBIG and signal", write(file, "x", 1) == -1
        && errno == EFBIG && size_signals == 1 && lseek(file, 0, SEEK_CUR) == position);
    struct stat info;
    errno = 0;
    check("ftruncate growth is atomic", ftruncate(file, 17) == -1
        && errno == EFBIG && size_signals == 2 && fstat(file, &info) == 0 && info.st_size == 16);
    errno = 0;
    check("pwrite at limit", pwrite(file, "x", 1, 16) == -1 && errno == EFBIG && size_signals == 3);
    check("shrink is permitted", ftruncate(file, 8) == 0);
    check("partial pwrite", pwrite(file, "ABCD", 4, 15) == 1 && lseek(file, 0, SEEK_CUR) == position);
    check("overwrite inside limit", pwrite(file, "W", 1, 0) == 1);
    sigset_t block, old_mask;
    sigemptyset(&block); sigaddset(&block, SIGXFSZ);
    check("block SIGXFSZ", sigprocmask(SIG_BLOCK, &block, &old_mask) == 0);
    errno = 0;
    check("blocked size limit", pwrite(file, "x", 1, 16) == -1 && errno == EFBIG && size_signals == 3);
    sigset_t pending;
    check("SIGXFSZ remains pending", sigpending(&pending) == 0 && sigismember(&pending, SIGXFSZ) == 1);
    check("unblock delivers SIGXFSZ", sigprocmask(SIG_SETMASK, &old_mask, NULL) == 0 && size_signals == 4);
    int append = open("/tmp/resource-fsize", O_WRONLY | O_APPEND);
    check("append source", append >= 0);
    if (append >= 0) {
        check("append shrink setup", ftruncate(file, 8) == 0);
        check("append uses actual EOF", write(append, "abcdefghijkl", 12) == 8);
        check("zero-byte append", write(append, "", 0) == 0 && size_signals == 4);
        errno = 0;
        check("append at limit signals", write(append, "x", 1) == -1 && errno == EFBIG && size_signals == 5);
        check("concurrent append setup", ftruncate(file, 0) == 0);
        pid_t child = fork();
        if (child == 0) {
            ssize_t amount = write(append, "abcdefghijkl", 12);
            _exit(amount == 12 ? 12 : amount == 4 ? 4 : 1);
        }
        ssize_t amount = write(append, "mnopqrstuvwx", 12);
        int status = 0;
        check("concurrent append obeys one shared limit", child > 0
            && waitpid(child, &status, 0) == child && WIFEXITED(status)
            && amount + WEXITSTATUS(status) == 16
            && fstat(file, &info) == 0 && info.st_size == 16);
        close(append);
    }
    pid_t child = fork();
    if (child == 0) {
        signal(SIGXFSZ, SIG_DFL);
        (void)pwrite(file, "x", 1, 16);
        _exit(7);
    }
    int status = 0;
    check("default SIGXFSZ ends the child", child > 0 && waitpid(child, &status, 0) == child
        && WIFSIGNALED(status) && WTERMSIG(status) == SIGXFSZ);
    int vacant = dup(file);
    check("path truncate fd baseline", vacant >= 0);
    if (vacant >= 0) close(vacant);
    struct sigaction jumping = {.sa_handler = size_jump_handler};
    sigemptyset(&jumping.sa_mask);
    check("path truncate jumping handler", sigaction(SIGXFSZ, &jumping, NULL) == 0);
    for (volatile int attempt = 0; attempt < 4; attempt++) {
        if (sigsetjmp(size_jump, 1) == 0) {
            (void)truncate("/tmp/resource-fsize", 17);
            check("path truncate delivers SIGXFSZ before return", 0);
        }
    }
    int after_jump = dup(file);
    check("path truncate cleans internal fd before signal jump", after_jump == vacant);
    if (after_jump >= 0) close(after_jump);
    check("path truncate refusals preserve file size", fstat(file, &info) == 0 && info.st_size == 16);
    check("restore size handler after jumps", sigaction(SIGXFSZ, &action, NULL) == 0);
    struct rlimit wide = {64, saved.rlim_max};
    check("set FSIZE64", setrlimit(RLIMIT_FSIZE, &wide) == 0);
    check("grow past the later limit", ftruncate(file, 40) == 0);
    check("set FSIZE16 again", setrlimit(RLIMIT_FSIZE, &small) == 0);
    int signals = size_signals;
    check("shrink above the limit succeeds", ftruncate(file, 30) == 0 && size_signals == signals
        && fstat(file, &info) == 0 && info.st_size == 30);
    check("path shrink above the limit succeeds", truncate("/tmp/resource-fsize", 20) == 0
        && size_signals == signals && fstat(file, &info) == 0 && info.st_size == 20);
    errno = 0;
    check("growth above the limit is refused", ftruncate(file, 21) == -1
        && errno == EFBIG && size_signals == signals + 1 && fstat(file, &info) == 0
        && info.st_size == 20);
    struct rlimit infinity = {RLIM_INFINITY, RLIM_INFINITY};
    check("FSIZE infinity roundtrip", setrlimit(RLIMIT_FSIZE, &infinity) == 0
        && same_limit(RLIMIT_FSIZE, &infinity));
    check("restore FSIZE", setrlimit(RLIMIT_FSIZE, &saved) == 0);
    check("restore SIGXFSZ action", sigaction(SIGXFSZ, &previous, NULL) == 0);
    close(file);
    if (failures == before) puts("posix-resources: FSIZE writes append and SIGXFSZ ok");
}

/* The room of one file of the RAM file system (ramfs `FILE_PAGES`), and of the pages one
 * account may hold in it (`PAGE_SHARE`). */
#define RAM_FILE_ROOM (8 * 1024 * 1024)

/* Writes `path` until a write fails; the bytes that went, errno of the failure. */
static size_t write_until_refused(const char *path, size_t at_most) {
    static char block[65536];
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (fd < 0) return 0;
    size_t total = 0;
    errno = 0;
    while (total < at_most) {
        ssize_t n = write(fd, block, sizeof block);
        if (n <= 0) break;
        total += (size_t)n;
    }
    int error = errno;
    close(fd);
    errno = error;
    return total;
}

/* The limits of a file are the room of its file system: past the room of one RAM file a write
 * is EFBIG with no SIGXFSZ, a full file system is ENOSPC, and the services go on. */
static void room(void) {
    int before = failures;
    struct sigaction action = {.sa_handler = size_handler}, previous;
    sigemptyset(&action.sa_mask);
    check("install the room handler", sigaction(SIGXFSZ, &action, &previous) == 0);
    int signals = size_signals;
    size_t first = write_until_refused("/tmp/room-a", 2 * RAM_FILE_ROOM);
    int error = errno;
    int fd = open("/tmp/room-a", O_WRONLY);
    errno = 0;
    int grown = fd >= 0 ? ftruncate(fd, RAM_FILE_ROOM + 1) : 0;
    check("a write past the room of a RAM file is EFBIG with no SIGXFSZ",
        first == RAM_FILE_ROOM && error == EFBIG && grown == -1 && errno == EFBIG
        && size_signals == signals);
    if (fd >= 0) close(fd);
    size_t second = write_until_refused("/tmp/room-b", RAM_FILE_ROOM);
    error = errno;
    check("a full RAM file system is ENOSPC",
        second > 0 && second < RAM_FILE_ROOM && error == ENOSPC && size_signals == signals);
    check("remove the large files", unlink("/tmp/room-a") == 0 && unlink("/tmp/room-b") == 0);
    /* The pages of a removed file come back step by step. */
    int again = 0;
    for (int attempt = 0; attempt < 100 && !again; attempt++) {
        again = write_until_refused("/tmp/room-c", 65536) == 65536;
        if (!again) nanosleep(&(struct timespec){.tv_nsec = 100000000}, NULL);
    }
    struct stat info;
    pid_t child = fork();
    if (child == 0) _exit(0);
    check("the services stay after a full file system",
        again && stat("/tmp/room-c", &info) == 0 && info.st_size == 65536
        && child > 0 && reaped(child, 0));
    unlink("/tmp/room-c");
    check("restore the action after the room rows", sigaction(SIGXFSZ, &previous, NULL) == 0);
    if (failures == before) puts("posix-resources: room of the RAM file system ok");
}

static int copy_image(const char *path) {
    int input = open("/bin/procs-child", O_RDONLY);
    if (input < 0) { printf("posix-resources: ELF input open failed errno %d\n", errno); return -1; }
    int output = open(path, O_CREAT | O_TRUNC | O_RDWR, 0755);
    if (output < 0) { printf("posix-resources: ELF output open failed errno %d\n", errno); close(input); return -1; }
    char bytes[2048];
    ssize_t length;
    while ((length = read(input, bytes, sizeof bytes)) > 0) {
        size_t copied = 0;
        while (copied < (size_t)length) {
            ssize_t wrote = write(output, bytes + copied, (size_t)length - copied);
            if (wrote <= 0) {
                printf("posix-resources: ELF copy write failed at %lu errno %d\n", (unsigned long)copied, errno);
                close(input); close(output); return -1;
            }
            copied += (size_t)wrote;
        }
    }
    close(input);
    if (length < 0 || fchmod(output, 0755)) { printf("posix-resources: ELF read or chmod failed errno %d\n", errno); close(output); return -1; }
    return output;
}
static void fexec_checks(void) {
    int before = failures;
    char *args[] = {"resources", "executed", "0", "-1", "0", NULL};
    errno = 0;
    check("fexecve bad descriptor", fexecve(-1, args, environ) == -1 && errno == EBADF);
    int invalid = open("/tmp/resource-invalid", O_CREAT | O_TRUNC | O_RDWR, 0755);
    if (invalid >= 0) {
        check("invalid ELF fixture", write(invalid, "invalid-ELF", 11) == 11);
        errno = 0;
        check("invalid ELF preserves old descriptor", fexecve(invalid, args, environ) == -1
            && errno == ENOEXEC && fcntl(invalid, F_GETFD) >= 0 && lseek(invalid, 0, SEEK_CUR) == 11);
        close(invalid);
    } else check("invalid ELF fixture open", 0);
    int directory = open("/tmp", O_RDONLY | O_DIRECTORY);
    if (directory >= 0) {
        check("directory exec rejected before commit", fexecve(directory, args, environ) == -1
            && fcntl(directory, F_GETFD) >= 0);
        close(directory);
    }
    int file = copy_image("/tmp/resource-elf");
    check("create executable RAM ELF", file >= 0);
    if (file < 0) return;
    struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 1};
    check("rollback PID lock setup", fcntl(file, F_SETLK, &lock) == 0);
    check("early failure CLOEXEC setup", fcntl(file, F_SETFD, FD_CLOEXEC) == 0);
    check("revoke execute permission", fchmod(file, 0644) == 0);
    errno = 0;
    check("exec rechecks current permission", fexecve(file, args, environ) == -1
        && errno == EACCES && fcntl(file, F_GETFD) == FD_CLOEXEC);
    pid_t rollback_child = fork();
    if (rollback_child == 0) {
        struct flock seen = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 1};
        _exit(fcntl(file, F_GETLK, &seen) == 0 && seen.l_type == F_WRLCK
            && seen.l_pid == getppid() && seen.l_start == 0 && seen.l_len == 1 ? 0 : 23);
    }
    check("failed descriptor exec preserves parent PID locks", rollback_child > 0
        && reaped(rollback_child, 0));
    check("restore execute permission", fchmod(file, 0755) == 0);
    close(file);
    file = open("/tmp/resource-elf", O_WRONLY);
    check("write-only executable descriptor", file >= 0);
    if (file < 0) return;
    check("select nonzero offset", lseek(file, 17, SEEK_SET) == 17);
    struct rlimit saved;
    check("exec limit snapshot", getrlimit(RLIMIT_NOFILE, &saved) == 0);
    struct rlimit small = {12, saved.rlim_max};
    check("exec inheritance limit", setrlimit(RLIMIT_NOFILE, &small) == 0);
    pid_t ofd_child = fork();
    if (ofd_child == 0) {
        close(file);
        int source = open("/tmp/resource-elf", O_WRONLY);
        int observer = open("/tmp/resource-elf", O_RDONLY);
        struct flock ofd = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 1};
        if (source < 0 || observer < 0 || fcntl(source, F_OFD_SETLK, &ofd)
            || fcntl(source, F_SETFD, FD_CLOEXEC)) _exit(24);
        struct flock pid_lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 2, .l_len = 1};
        if (fcntl(source, F_SETLK, &pid_lock)) _exit(27);
        char pid_text[32], fd_text[32], observer_text[32];
        snprintf(pid_text, sizeof pid_text, "%ld", (long)getpid());
        snprintf(fd_text, sizeof fd_text, "%d", source);
        snprintf(observer_text, sizeof observer_text, "%d", observer);
        char *exec_args[] = {"resources", "executed", pid_text, fd_text, "1", observer_text, NULL};
        char *exec_env[] = {"RESOURCE_EXEC_ENV=verified", NULL};
        fexecve(source, exec_args, exec_env);
        _exit(25);
    }
    check("CLOEXEC source releases its final OFD lock before new image", ofd_child > 0
        && reaped(ofd_child, 0));
    check("rename selected inode", rename("/tmp/resource-elf", "/tmp/resource-renamed") == 0);
    check("unlink selected inode", unlink("/tmp/resource-renamed") == 0);
    int replacement = open("/tmp/resource-elf", O_CREAT | O_TRUNC | O_WRONLY, 0755);
    check("replace original pathname", replacement >= 0 && write(replacement, "invalid-ELF", 11) == 11);
    if (replacement >= 0) close(replacement);
    for (int cloexec = 0; cloexec < 2; cloexec++) {
        check("source CLOEXEC flags", fcntl(file, F_SETFD, cloexec ? FD_CLOEXEC : 0) == 0);
        pid_t child = fork();
        if (child == 0) {
            char pid_text[32], fd_text[32], close_text[8];
            snprintf(pid_text, sizeof pid_text, "%ld", (long)getpid());
            snprintf(fd_text, sizeof fd_text, "%d", file);
            snprintf(close_text, sizeof close_text, "%d", cloexec);
            char *exec_args[] = {"resources", "executed", pid_text, fd_text, close_text, NULL};
            char *exec_env[] = {"RESOURCE_EXEC_ENV=verified", NULL};
            fexecve(file, exec_args, exec_env);
            _exit(19);
        }
        check("descriptor-selected exec ignores offset/path and applies CLOEXEC",
            child > 0 && reaped(child, 0));
        check("parent descriptor and offset survive child exec", fcntl(file, F_GETFD) >= 0
            && lseek(file, 0, SEEK_CUR) == 17);
    }
    check("restore exec test limit", setrlimit(RLIMIT_NOFILE, &saved) == 0);
    close(file);
    if (failures == before) puts("posix-resources: fexecve exact inode offset and CLOEXEC ok");
}
/* RLIMIT_MEMLOCK lives in the process service: fork, posix_spawn and exec
 * keep it, and a process that is not privileged cannot raise the hard
 * limit. */
static void memlock(void) {
    int before = failures;
    struct rlimit lock = {111, 222};
    check("set MEMLOCK", setrlimit(RLIMIT_MEMLOCK, &lock) == 0 && same_limit(RLIMIT_MEMLOCK, &lock));
    pid_t forked = fork();
    if (forked == 0) {
        if (!same_limit(RLIMIT_MEMLOCK, &lock)) _exit(1);
        if (setuid(65534)) _exit(2);
        struct rlimit raised = {111, 223};
        errno = 0;
        if (setrlimit(RLIMIT_MEMLOCK, &raised) != -1 || errno != EPERM
            || !same_limit(RLIMIT_MEMLOCK, &lock)) _exit(3);
        struct rlimit lower = {50, 222};
        if (setrlimit(RLIMIT_MEMLOCK, &lower) || !same_limit(RLIMIT_MEMLOCK, &lower)) _exit(4);
        _exit(0);
    }
    check("fork inherits MEMLOCK, the hard limit needs privilege", forked > 0 && reaped(forked, 0));
    check("the parent's MEMLOCK stays", same_limit(RLIMIT_MEMLOCK, &lock));
    char *spawn_args[] = {"resources", "memlock-child", NULL};
    pid_t spawned;
    check("posix_spawn gives MEMLOCK", posix_spawn(&spawned, "/bin/procs-child", NULL, NULL, spawn_args, environ) == 0
        && reaped(spawned, 0));
    pid_t execed = fork();
    if (execed == 0) {
        struct rlimit other = {333, 444};
        if (setrlimit(RLIMIT_MEMLOCK, &other)) _exit(1);
        char *exec_args[] = {"resources", "memlock-exec", NULL};
        execv("/bin/procs-child", exec_args);
        _exit(2);
    }
    check("exec keeps the MEMLOCK set before it", execed > 0 && reaped(execed, 0));
    check("restore MEMLOCK", setrlimit(RLIMIT_MEMLOCK, &(struct rlimit){RLIM_INFINITY, RLIM_INFINITY}) == 0);
    if (failures == before) puts("posix-resources: MEMLOCK through fork, spawn and exec ok");
}

/* The limits of musl that the layer takes: limits.h, sysconf and the layer agree. */
#define G32_BASE 5000
static int groups_are_the_32(void) {
    gid_t got[33];
    if (getgroups(0, NULL) != 32 || getgroups(33, got) != 32) return 0;
    for (int i = 0; i < 32; i++) if (got[i] != (gid_t)(G32_BASE + i)) return 0;
    return 1;
}
static int argmax_len(void) {
    /* argv of three strings and an empty environment: 5 pointers, two of them NULL. */
    int mode = (int)strlen("argmax-") + 6 + 1;
    return ARG_MAX - 8 * 5 - (int)strlen("resources") - 1 - mode - 1;
}
static char *argmax_text(int len) {
    char *text = malloc((size_t)len + 1);
    if (!text) return NULL;
    for (int i = 0; i < len; i++) text[i] = (char)('a' + i % 26);
    text[len] = 0;
    return text;
}
static int argmax_ok(const char *mode, const char *text) {
    int len = atoi(mode + strlen("argmax-"));
    if ((int)strlen(text) != len || environ[0] != NULL) return 0;
    for (int i = 0; i < len; i++) if (text[i] != (char)('a' + i % 26)) return 0;
    return 1;
}
/* One spawn or exec of the program with a text of `len` bytes: the status it ends with, or the error. */
static int argmax_run(int len, int by_exec) {
    char mode[32];
    snprintf(mode, sizeof mode, "argmax-%06d", len);
    char *text = argmax_text(len);
    if (!text) return -1;
    char *args[] = {"resources", mode, text, NULL};
    char *empty[] = {NULL};
    int result;
    if (by_exec) {
        pid_t child = fork();
        if (child == 0) {
            execve("/bin/procs-child", args, empty);
            _exit(errno == E2BIG ? 99 : 98);
        }
        int status = 0;
        if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status)) result = -1;
        else result = WEXITSTATUS(status) == 99 ? E2BIG : WEXITSTATUS(status) == 98 ? -2 : WEXITSTATUS(status);
    } else {
        pid_t child;
        int error = posix_spawn(&child, "/bin/procs-child", NULL, NULL, args, empty);
        if (error) result = error;
        else {
            int status = 0;
            if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) result = -1;
            else result = WEXITSTATUS(status);
        }
    }
    free(text);
    return result;
}

/* Pathnames of up to 4095 bytes (PATH_MAX 4096): the library brings them down to the 511 bytes the
 * services take. The objects have short canonical paths; the length is made by "./" and slashes. */
static char *long_name(const char *dir, const char *name, size_t total) {
    size_t d = strlen(dir), n = strlen(name);
    char *text = malloc(total + 1);
    if (!text) return NULL;
    memcpy(text, dir, d);
    size_t at = d;
    if (d == 0 || dir[d - 1] != '/') text[at++] = '/';
    while (at + n + 2 <= total) { text[at++] = '.'; text[at++] = '/'; }
    while (at + n < total) text[at++] = '/';
    memcpy(text + at, name, n);
    at += n;
    text[at] = 0;
    return text;
}
static int long_exists(const char *path) {
    struct stat info;
    return stat(path, &info) == 0;
}

static void *small_stack_open(void *arg) {
    const char *path = arg;
    int fd = open(path, O_RDONLY);
    int ok = fd >= 0;
    if (fd >= 0) close(fd);
    struct stat info;
    ok = ok && stat(path, &info) == 0;
    return (void *)(long)ok;
}
static void long_paths(void) {
    int before = failures;
    const char *dir = "/tmp";
    char *file = long_name(dir, "lp-file", 4000);
    char *other = long_name(dir, "lp-other", 3000);
    char *folder = long_name(dir, "lp-dir", 3500);
    char *linkname = long_name(dir, "lp-link", 3200);
    char *symname = long_name(dir, "lp-sym", 3300);
    check("pathnames built", file && other && folder && linkname && symname);
    if (!(file && other && folder && linkname && symname)) return;
    check("a 4000-byte pathname is under PATH_MAX", strlen(file) == 4000 && PATH_MAX == 4096);
    unlink("/tmp/lp-file"); unlink("/tmp/lp-file2"); unlink("/tmp/lp-other"); unlink("/tmp/lp-link");
    unlink("/tmp/lp-sym"); rmdir("/tmp/lp-dir");
    int fd = open(file, O_CREAT | O_EXCL | O_RDWR, 0644);
    check("open with O_CREAT of a 4000-byte pathname", fd >= 0 && write(fd, "x", 1) == 1 && close(fd) == 0);
    errno = 0;
    check("O_CREAT|O_EXCL of the same name is EEXIST", open(file, O_CREAT | O_EXCL | O_RDWR, 0644) == -1 && errno == EEXIST);
    check("the object has its short path", long_exists("/tmp/lp-file"));
    struct stat info;
    check("stat", stat(file, &info) == 0 && info.st_size == 1);
    check("lstat", lstat(file, &info) == 0 && S_ISREG(info.st_mode));
    check("access", access(file, R_OK | W_OK) == 0);
    check("chmod", chmod(file, 0600) == 0 && stat("/tmp/lp-file", &info) == 0 && (info.st_mode & 0777) == 0600);
    fd = open(file, O_RDONLY);
    char byte = 0;
    check("open of the existing file", fd >= 0 && read(fd, &byte, 1) == 1 && byte == 'x' && close(fd) == 0);
    check("pathconf says PATH_MAX", pathconf("/", _PC_PATH_MAX) == PATH_MAX && PATH_MAX == 4096);
    {
        pthread_attr_t attr;
        pthread_t thread;
        void *result = NULL;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 16384);
        check("a thread with a stack of 16 KiB", pthread_create(&thread, &attr, small_stack_open, file) == 0
              && pthread_join(thread, &result) == 0 && result == (void *)1);
    }
    errno = 0;
    check("O_NOFOLLOW of a file is no error", (fd = open(file, O_RDONLY | O_NOFOLLOW)) >= 0 && close(fd) == 0);
    check("mkdir", mkdir(folder, 0755) == 0 && long_exists("/tmp/lp-dir"));
    check("rmdir", rmdir(folder) == 0 && !long_exists("/tmp/lp-dir"));
    check("rename, the old name long", rename(file, "/tmp/lp-file2") == 0 && long_exists("/tmp/lp-file2") && !long_exists("/tmp/lp-file"));
    check("rename, the new name long", rename("/tmp/lp-file2", file) == 0 && long_exists("/tmp/lp-file"));
    check("rename, both names long", rename(file, other) == 0 && long_exists("/tmp/lp-other") && !long_exists("/tmp/lp-file"));
    check("link with two long names", link(other, linkname) == 0 && stat("/tmp/lp-other", &info) == 0 && info.st_nlink == 2);
    check("symlink with a long name", symlink("lp-other", symname) == 0);
    char target[64] = {0};
    check("readlink of a long name", readlink(symname, target, sizeof target - 1) == 8 && strcmp(target, "lp-other") == 0);
    check("lstat of a long link name is the link", lstat(symname, &info) == 0 && S_ISLNK(info.st_mode));
    errno = 0;
    check("O_NOFOLLOW of a link is ELOOP", open(symname, O_RDONLY | O_NOFOLLOW) == -1 && errno == ELOOP);
    check("stat through a link", stat(symname, &info) == 0 && S_ISREG(info.st_mode));
    char *real = realpath(other, NULL);
    check("realpath", real && strcmp(real, "/tmp/lp-other") == 0);
    free(real);
    check("unlink of a long link", unlink(symname) == 0 && unlink(linkname) == 0 && !long_exists("/tmp/lp-link"));
    errno = 0;
    check("a name that does not exist is ENOENT", stat(file, &info) == -1 && errno == ENOENT);
    /* A directory in the middle: ENOTDIR through a file, ENOENT for a missing one. */
    char *through = long_name("/tmp/lp-other", "x", 2000);
    errno = 0;
    check("a file in the middle is ENOTDIR", through && stat(through, &info) == -1 && errno == ENOTDIR);
    free(through);
    char *missing = long_name("/tmp/lp-missing-dir/a", "x", 2000);
    errno = 0;
    check("a missing directory in the middle is ENOENT", missing && stat(missing, &info) == -1 && errno == ENOENT);
    free(missing);
    char *dotdot = malloc(4001);
    if (dotdot) {
        size_t at = 0;
        memcpy(dotdot, "/tmp/", 5); at = 5;
        while (at + 12 < 3990) { memcpy(dotdot + at, "lp-dir/../", 10); at += 10; }
        memcpy(dotdot + at, "lp-other", 9);
        errno = 0;
        check("a path spelled with many .. goes through a missing directory", stat(dotdot, &info) == -1 && errno == ENOENT);
        free(dotdot);
    }
    /* chdir, getcwd, opendir and a directory descriptor. */
    char *home = long_name("/tmp", "", 3800);
    char cwd_before[512];
    check("getcwd before", getcwd(cwd_before, sizeof cwd_before) != NULL);
    check("chdir by a long pathname", home && chdir(home) == 0);
    char here[512];
    check("getcwd after", getcwd(here, sizeof here) && strcmp(here, "/tmp") == 0);
    check("chdir back", chdir(cwd_before) == 0);
    DIR *directory = home ? opendir(home) : NULL;
    check("opendir", directory != NULL);
    if (directory) closedir(directory);
    int dirfd = open("/tmp", O_RDONLY | O_DIRECTORY);
    char *relative = long_name("", "lp-other", 3000);
    check("openat against a descriptor", dirfd >= 0 && relative && (fd = openat(dirfd, relative + 1, O_RDONLY)) >= 0 && close(fd) == 0);
    check("fstatat against a descriptor", relative && fstatat(dirfd, relative + 1, &info, 0) == 0 && S_ISREG(info.st_mode));
    if (dirfd >= 0) close(dirfd);
    free(relative);
    free(home);
    /* Running a program by a long path. */
    char *program = long_name("/bin", "procs-child", 3900);
    char *args[] = {"resources", "long-run", NULL};
    pid_t child;
    check("posix_spawn by a long path", program && posix_spawn(&child, program, NULL, NULL, args, environ) == 0 && reaped(child, 0));
    pid_t execed = fork();
    if (execed == 0) {
        if (program) execv(program, args);
        _exit(2);
    }
    check("execv by a long path", execed > 0 && reaped(execed, 0));
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    char *start = long_name("/bin", "", 3600);
    char *output = long_name("/tmp", "lp-out", 3000);
    posix_spawn_file_actions_addchdir(&actions, start);
    posix_spawn_file_actions_addopen(&actions, 7, output, O_CREAT | O_WRONLY, 0644);
    char *args_dir[] = {"resources", "long-dir", NULL};
    check("posix_spawn with a Chdir and an Open action of long pathnames",
          start && output && posix_spawn(&child, "/bin/procs-child", &actions, NULL, args_dir, environ) == 0 && reaped(child, 0) && long_exists("/tmp/lp-out"));
    posix_spawn_file_actions_destroy(&actions);
    unlink("/tmp/lp-out");
    free(start); free(output); free(program);
    /* A name whose canonical path passes 511 bytes is ENAMETOOLONG and leaves nothing behind. */
    char a[256], b[256];
    memset(a, 'a', 240); a[240] = 0;
    memset(b, 'b', 240); b[240] = 0;
    char deep[600];
    snprintf(deep, sizeof deep, "/tmp/%s", a);
    check("a deep directory", mkdir(deep, 0755) == 0);
    snprintf(deep, sizeof deep, "/tmp/%s/%s", a, b);
    check("a deeper directory", mkdir(deep, 0755) == 0);
    char *over = long_name(deep, "name-past-the-limit-of-the-path-xxxxxx", 1200);
    errno = 0;
    check("creating past the limit is ENAMETOOLONG", over && open(over, O_CREAT | O_EXCL | O_RDWR, 0644) == -1 && errno == ENAMETOOLONG);
    DIR *listing = opendir(deep);
    int entries = 0;
    if (listing) {
        struct dirent *entry;
        while ((entry = readdir(listing)) != NULL) if (entry->d_name[0] != '.') entries++;
        closedir(listing);
    }
    check("nothing was left behind", listing != NULL && entries == 0);
    /* A current directory of 400 bytes and a relative path of 300 bytes that names a short object. */
    char *deepdir = malloc(512);
    snprintf(deepdir, 512, "/tmp/%.200s", a);
    check("the parent of the 400-byte directory", mkdir(deepdir, 0755) == 0);
    snprintf(deepdir, 512, "/tmp/%.200s/%.150s", a, b);
    check("the 400-byte directory", mkdir(deepdir, 0755) == 0);
    check("chdir into it", chdir(deepdir) == 0);
    char *rel = long_name("", "lp-rel", 300);
    char *name = rel ? rel + 1 : NULL;
    fd = name ? open(name, O_CREAT | O_EXCL | O_RDWR, 0644) : -1;
    check("a relative pathname of 300 bytes against a directory of 359", fd >= 0 && close(fd) == 0 && stat("lp-rel", &info) == 0);
    check("unlink of it", name && unlink(name) == 0);
    chdir("/");
    free(rel); free(deepdir); free(over);
    snprintf(deep, sizeof deep, "/tmp/%.200s/%.150s", a, b);
    rmdir(deep);
    snprintf(deep, sizeof deep, "/tmp/%s/%s", a, b);
    rmdir(deep);
    snprintf(deep, sizeof deep, "/tmp/%s", a);
    rmdir(deep);
    snprintf(deep, sizeof deep, "/tmp/%.200s", a);
    rmdir(deep);
    unlink("/tmp/lp-other");
    free(file); free(other); free(folder); free(linkname); free(symname);
    if (failures == before) puts("posix-resources: pathnames of 4000 bytes ok");
}

/* The cases of the walk that the first rows do not reach: a link at a piece boundary, access() with
 * the real IDs, a pathname against a descriptor and the search of PATH with a long entry. */
static void long_paths_more(void) {
    int before = failures;
    char a[256], b[256], text[1024];
    memset(a, 'a', 200); a[200] = 0;
    memset(b, 'b', 200); b[200] = 0;
    char d1[600], d2[600];
    snprintf(d1, sizeof d1, "/tmp/%s", a);
    snprintf(d2, sizeof d2, "%s/%s", d1, b);
    check("the two deep directories", mkdir(d1, 0755) == 0 && mkdir(d2, 0755) == 0);
    snprintf(text, sizeof text, "%s/lp-c", d1);
    check("a sibling of the deep directory", mkdir(text, 0755) == 0);
    unlink("/tmp/lp-l");
    check("a link to the deep directory (407 bytes of text)", symlink(d2, "/tmp/lp-l") == 0);
    /* A link at the end of a piece: `..` is the parent of its target, not of the link. */
    char *through = long_name("/tmp/lp-l/../lp-c", "f", 3000);
    char *plain = through ? long_name("/tmp/lp-l", "../lp-c/f", 3000) : NULL;
    int fd = plain ? open(plain, O_CREAT | O_EXCL | O_RDWR, 0644) : -1;
    check("create below the physical parent of a link", fd >= 0 && close(fd) == 0);
    snprintf(text, sizeof text, "%s/lp-c/f", d1);
    struct stat info;
    check("the file is in the sibling of the target, not in /tmp", stat(text, &info) == 0 && stat("/tmp/lp-c/f", &info) == -1);
    unlink(text);
    free(through); free(plain);
    /* A link text of 407 bytes followed by 100 bytes of path: the walk of the service says too long
     * for the whole piece, and the link is resolved alone. */
    char path[1024], dir[1024];
    snprintf(dir, sizeof dir, "%s", d2);
    int made = 1;
    for (int i = 0; i < 50 && made; i++) {
        strcat(dir, "/m");
        made = mkdir(dir, 0755) == 0;
    }
    check("fifty directories below the link target", made);
    strcpy(path, "/tmp/lp-l");
    for (int i = 0; i < 50; i++) strcat(path, "/m");
    strcat(path, "/f");
    fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0644);
    check("a link and 100 bytes of path in one pathname", fd >= 0 && close(fd) == 0);
    snprintf(text, sizeof text, "%s/f", dir);
    check("the file is there", stat(text, &info) == 0);
    check("and through the link", stat(path, &info) == 0);
    unlink(text);
    while (strlen(dir) > strlen(d2)) { rmdir(dir); *strrchr(dir, '/') = 0; }

    /* access() checks the directories on the way with the real IDs: a set-ID root program started by
     * user 1000 is refused a pathname through a directory only root may search; AT_EACCESS says the
     * effective IDs (root) and passes. */
    check("a directory closed to others", mkdir("/tmp/lp-closed", 0700) == 0 && mkdir("/tmp/lp-open", 0755) == 0);
    fd = open("/tmp/lp-open/f", O_CREAT | O_RDWR, 0666);
    check("a file in the open directory", fd >= 0 && fchmod(fd, 0666) == 0 && close(fd) == 0);
    check("procs-child is set-user-ID root for a moment", chmod("/bin/procs-child", 04755) == 0);
    pid_t user = fork();
    if (user == 0) {
        if (setuid(1000) != 0) _exit(errno);
        char *role[] = {"resources", "access-real", NULL};
        execv("/bin/procs-child", role);
        _exit(errno);
    }
    int user_status = -1;
    if (user > 0 && waitpid(user, &user_status, 0) != user) user_status = -1;
    if (user_status != 0) printf("posix-resources: the set-ID child of access ended with status %#x\n", user_status);
    check("access of a long pathname checks the directories with the real IDs", user_status == 0);
    check("procs-child is a plain program again", chmod("/bin/procs-child", 0755) == 0);
    /* A pathname against a descriptor starts from the open directory. */
    check("a directory to hold", mkdir("/tmp/lp-fd", 0755) == 0 && mkdir("/tmp/lp-fd/x", 0755) == 0);
    int dirfd = open("/tmp/lp-fd", O_RDONLY | O_DIRECTORY);
    char relative[4096];
    size_t at = 0;
    memcpy(relative, "x/../", 5); at = 5;
    while (at + 12 < 3500) { relative[at++] = '.'; relative[at++] = '/'; }
    memcpy(relative + at, "name", 5);
    fd = dirfd >= 0 ? openat(dirfd, relative, O_CREAT | O_EXCL | O_RDWR, 0644) : -1;
    check("openat of a long pathname with a piece to resolve", fd >= 0 && close(fd) == 0 && stat("/tmp/lp-fd/name", &info) == 0);
    check("renameat with both names long against a descriptor", dirfd >= 0 && renameat(dirfd, relative, dirfd, "x/moved") == 0 && stat("/tmp/lp-fd/x/moved", &info) == 0);
    check("unlinkat of a long pathname", unlinkat(dirfd, "x/../x/moved", 0) == 0);
    if (dirfd >= 0) close(dirfd);
    /* The search of PATH with an entry that is long. */
    char entry[1200];
    strcpy(entry, "/bin");
    while (strlen(entry) < 700) strcat(entry, "/.");
    char *saved = getenv("PATH");
    char keep[256];
    snprintf(keep, sizeof keep, "%s", saved ? saved : "/bin");
    setenv("PATH", entry, 1);
    pid_t child;
    char *args[] = {"resources", "long-run", NULL};
    check("posix_spawnp finds a program by a long entry of PATH", posix_spawnp(&child, "procs-child", NULL, NULL, args, environ) == 0 && reaped(child, 0));
    setenv("PATH", keep, 1);
    /* Clean up. */
    unlink("/tmp/lp-l");
    unlink("/tmp/lp-open/f");
    rmdir("/tmp/lp-open"); rmdir("/tmp/lp-closed");
    rmdir("/tmp/lp-fd/x"); unlink("/tmp/lp-fd/name"); rmdir("/tmp/lp-fd");
    snprintf(text, sizeof text, "%s/lp-c", d1);
    rmdir(text);
    rmdir(d2); rmdir(d1);
    if (failures == before) puts("posix-resources: links, real IDs, descriptors and PATH with long pathnames ok");
}

static void limits_of_musl(void) {
    int before = failures;
    check("sysconf and limits.h say ARG_MAX 131072", sysconf(_SC_ARG_MAX) == 131072 && ARG_MAX == 131072);
    check("sysconf and limits.h say NGROUPS_MAX 32", sysconf(_SC_NGROUPS_MAX) == 32 && NGROUPS_MAX == 32);
    int top = argmax_len();
    check("120 KiB of arguments through posix_spawn", argmax_run(120 * 1024, 0) == 0);
    check("120 KiB of arguments through exec", argmax_run(120 * 1024, 1) == 0);
    check("the whole ARG_MAX through posix_spawn", argmax_run(top, 0) == 0);
    check("the whole ARG_MAX through exec", argmax_run(top, 1) == 0);
    check("ARG_MAX and one byte: posix_spawn says E2BIG", argmax_run(top + 1, 0) == E2BIG);
    check("ARG_MAX and one byte: exec says E2BIG", argmax_run(top + 1, 1) == E2BIG);
    pid_t holder = fork();
    if (holder == 0) {
        gid_t list[33];
        for (int i = 0; i < 33; i++) list[i] = (gid_t)(G32_BASE + i);
        if (setgroups(32, list) != 0 || !groups_are_the_32()) _exit(1);
        errno = 0;
        if (setgroups(33, list) != -1 || errno != EINVAL || !groups_are_the_32()) _exit(2);
        pid_t forked = fork();
        if (forked == 0) _exit(groups_are_the_32() ? 0 : 3);
        int status = 0;
        if (forked < 0 || waitpid(forked, &status, 0) != forked || !WIFEXITED(status) || WEXITSTATUS(status)) _exit(4);
        char *args[] = {"resources", "groups32-child", NULL};
        pid_t spawned;
        if (posix_spawn(&spawned, "/bin/procs-child", NULL, NULL, args, environ) != 0 || !reaped(spawned, 0)) _exit(5);
        /* Group 32 grants access to a file of mode 070 on the RAM file system. */
        const char *path = "/tmp/groups32-file";
        unlink(path);
        int fd = open(path, O_CREAT | O_RDWR, 0600);
        if (fd < 0 || fchown(fd, 0, (gid_t)(G32_BASE + 31)) != 0 || fchmod(fd, 0070) != 0 || close(fd) != 0) _exit(6);
        pid_t user = fork();
        if (user == 0) {
            if (setgid(2000) != 0 || setuid(1000) != 0) _exit(10);
            if (!groups_are_the_32()) _exit(11);
            int granted = open(path, O_RDWR);
            if (granted < 0) _exit(12);
            close(granted);
            _exit(0);
        }
        int ustatus = 0;
        if (user < 0 || waitpid(user, &ustatus, 0) != user) _exit(7);
        if (!WIFEXITED(ustatus) || WEXITSTATUS(ustatus)) _exit(100 + (WIFEXITED(ustatus) ? WEXITSTATUS(ustatus) : 50));
        /* Without group 32 in the list the same user is refused. */
        pid_t denied = fork();
        if (denied == 0) {
            if (setgroups(31, list) != 0 || setgid(2000) != 0 || setuid(1000) != 0) _exit(20);
            errno = 0;
            if (open(path, O_RDWR) != -1 || errno != EACCES) _exit(21);
            _exit(0);
        }
        int dstatus = 0;
        if (denied < 0 || waitpid(denied, &dstatus, 0) != denied) _exit(8);
        if (!WIFEXITED(dstatus) || WEXITSTATUS(dstatus)) _exit(150 + (WIFEXITED(dstatus) ? WEXITSTATUS(dstatus) : 50));
        unlink(path);
        char *exec_args[] = {"resources", "groups32-exec", NULL};
        execv("/bin/procs-child", exec_args);
        _exit(9);
    }
    int held = -1;
    if (holder > 0 && waitpid(holder, &held, 0) != holder) held = -1;
    if (held != 0) printf("posix-resources: the holder of 32 groups ended with status %#x\n", held);
    check("32 groups: set, 33 is EINVAL, fork, spawn, exec and the RAM file system's access check", held == 0);
    if (failures == before) puts("posix-resources: ARG_MAX 131072 and NGROUPS_MAX 32 ok");
}
#include "main-stack.c"
#include "boundaries.h"

int main(int argc, char **argv) {
    if (argc == 2 && strncmp(argv[1], "main-stack-", 11) == 0) return stack_role(argv[1]);
    if (argc == 2 && strcmp(argv[1], "access-real") == 0) {
        if (geteuid() != 0 || getuid() != 1000) return 60;
        const char *short_walk = "/tmp/lp-closed/../lp-open/f";
        errno = 0;
        if (access(short_walk, R_OK) != -1 || errno != EACCES) return 61;
        if (faccessat(AT_FDCWD, short_walk, R_OK, AT_EACCESS) != 0) return 62;
        char *walk = long_name("/tmp/lp-closed/../lp-open", "f", 3000);
        if (!walk) return 63;
        errno = 0;
        if (access(walk, R_OK) != -1 || errno != EACCES) return 64;
        if (faccessat(AT_FDCWD, walk, R_OK, AT_EACCESS) != 0) return 65;
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "long-run") == 0) return 0;
    if (argc == 2 && strcmp(argv[1], "long-dir") == 0) {
        char here[512];
        return getcwd(here, sizeof here) && strcmp(here, "/bin") == 0 && fcntl(7, F_GETFD) >= 0 ? 0 : 50;
    }
    if (argc == 2 && strcmp(argv[1], "groups32-child") == 0) return groups_are_the_32() ? 0 : 40;
    if (argc == 2 && strcmp(argv[1], "groups32-exec") == 0) return groups_are_the_32() ? 0 : 41;
    if (argc == 3 && strncmp(argv[1], "argmax-", 7) == 0) return argmax_ok(argv[1], argv[2]) ? 0 : 42;

    if (argc == 2 && strcmp(argv[1], "memlock-child") == 0) {
        struct rlimit lock = {111, 222};
        return same_limit(RLIMIT_MEMLOCK, &lock) ? 0 : 30;
    }
    if (argc == 2 && strcmp(argv[1], "memlock-exec") == 0) {
        struct rlimit lock = {333, 444};
        return same_limit(RLIMIT_MEMLOCK, &lock) ? 0 : 31;
    }
    if (argc == 1) {
        char *args[] = {"resources", "run", NULL};
        pid_t child;
        int error = posix_spawn(&child, "/bin/procs-child", NULL, NULL, args, environ);
        if (error) { printf("posix-resources: launcher failed %d\n", error); return 1; }
        return reaped(child, 0) ? 0 : 1;
    }
    if ((argc == 5 || argc == 6) && strcmp(argv[1], "executed") == 0) {
        int fd = atoi(argv[3]), closed = atoi(argv[4]);
        struct rlimit limits;
        const char *value = getenv("RESOURCE_EXEC_ENV");
        if (getpid() != (pid_t)strtol(argv[2], NULL, 10) || !value || strcmp(value, "verified")
            || getrlimit(RLIMIT_NOFILE, &limits) || limits.rlim_cur != 12 || getgroups(0, NULL) != 1) return 20;
        errno = 0;
        if (closed) {
            if (fcntl(fd, F_GETFD) != -1 || errno != EBADF) return 21;
            if (argc == 6) {
                struct flock seen = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 1};
                if (fcntl(atoi(argv[5]), F_GETLK, &seen) || seen.l_type != F_UNLCK) return 26;
                seen.l_type = F_WRLCK;
                seen.l_start = 2;
                if (fcntl(atoi(argv[5]), F_OFD_GETLK, &seen) || seen.l_type != F_UNLCK) return 28;
            }
            return 0;
        }
        return fcntl(fd, F_GETFD) >= 0 && lseek(fd, 0, SEEK_CUR) == 17 ? 0 : 22;
    }
    if (argc == 2 && strcmp(argv[1], "f6-path-child") == 0) return 0;
    if (CHECK_BOUNDARIES) boundaries();
    acceptance();
    metadata_acceptance();
    accounts();
    nofile();
    fsize();
    memlock();
    fexec_checks();
    limits_of_musl();
    long_paths();
    long_paths_more();
    main_stack();
    room();
    return failures ? 1 : 0;
}
