/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The probe of the POSIX layer on the layered root. Built with -fno-builtin; every result is
 * compared. The image has the layer service, and every path of the root but the pass-through names
 * (/data /proc /dev /tmp /run) is decided by it. The volume is made offline (xtask
 * data_image::LAYER_POSIX_VOLUME_ENTRIES) and the lower set is the boot image (xtask rootfs,
 * boot-layer-posix.img); this file knows both by heart:
 *
 *   lower (the file service)                  the layer of the user (layer 00 of the volume)
 *   /bin/layer-posix, -suid, -gone            bin/.wh.layer-posix-gone, bin/layer-upper-prog
 *   /etc/layer-hidden, /etc/layer-lower       etc/.wh.layer-hidden, layer-note, layer-own (0640
 *                                             1000:1000, number tag|5), layer-secret (0600),
 *                                             layer-world
 *   /lower/{hidden,keep,shadowed}             lower/.wh.hidden, shadowed (other bytes)
 *   /lowdir/{l1,l2}                           lowdir/.wh..wh..opq (opaque), u1
 *   /many/f00 to f19                          many/.wh.f00 to .wh.f15, own
 *   /lowpriv (0700) /f, /plain/{a,b,c}        (no name: the file service lists them)
 *   /private/lower                            private (0700) /f
 *
 * Started by init as a POSIX process of the root (user 0) after the layer service said READY: the
 * launcher role starts /bin/layer-posix with posix_spawn (a loader-started process can fork), and
 * that program (role "run") makes the checks. The first call on a path of the root takes a session
 * from the process service. The roles "child-list", "forged", "setid" and "genuine" are the program
 * started again by spawn and by exec, and the set-ID program.
 *
 * Every check prints "layer-posix: <name> ok" or "layer-posix: <name> FAILED" after the line of the
 * condition that failed, and the next check runs: one boot shows every defect. The end is
 * "layer-posix: checks passed" with no failure.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <mntent.h>
#include <netdb.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;
extern int lp_session(void);
extern unsigned lp_wait_ends(int event, int how);
extern unsigned lp_told_late(void);
extern void lp_arm_signal_in_route(void);
extern unsigned lp_recheck_waits(void);
extern unsigned lp_recheck_armed(void);
extern unsigned lp_walking_answers(void);
extern unsigned lp_walk_wait_ends(int how);
extern int lp_timer_end(unsigned index, unsigned long long *ticket, unsigned long long *armed,
                        unsigned long long *fired);
extern unsigned lp_retries(void);
extern unsigned lp_stale_looks(void);
extern int stafeto_probe_loader_start(unsigned mode);
extern unsigned stafeto_probe_loader_listen(void);
extern unsigned stafeto_probe_loader_stop(void);

#ifndef LAYER_POSIX_MODE
#define LAYER_POSIX_MODE "run"
#endif

/* st_dev of every name of the layered root (the bytes of "layr"), and the number a file the layer of
 * the user made has (bit 62 and the number the volume gave). */
#define LAYERED_DEVICE 0x6c617972UL
#define DATA_DEVICE 0x64617461UL
#define UPPER_TAG (1ULL << 62)
#define OWN_BYTES "owned bytes of the layer\n"

#define LP_CHECK(cond)                                                                       \
    do {                                                                                     \
        if (!(cond)) {                                                                       \
            printf("layer-posix: check failed at line %d: %s (errno %d)\n", __LINE__, #cond,  \
                   errno);                                                                   \
            return 20;                                                                       \
        }                                                                                    \
    } while (0)

/* The result of a call that must fail with `err`. */
#define FAILS(call, err) (((call) == -1) && errno == (err))
#define FAILS_NULL(call, err) (((call) == NULL) && errno == (err))

static int wait_ok(pid_t pid) {
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return -1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 128 + (WTERMSIG(status) & 0x7f);
}

/* Reads a whole small file: its length, or -1 (errno from the failed call). */
static long read_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t got = 0;
    for (;;) {
        ssize_t r = read(fd, buf + got, cap - 1 - got);
        if (r < 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        if (r == 0) break;
        got += (size_t)r;
        if (got >= cap - 1) break;
    }
    close(fd);
    buf[got] = 0;
    return (long)got;
}

/* Whether the file at `path` has exactly the bytes `want`. */
static int has_bytes(const char *path, const char *want) {
    char buf[256];
    long n = read_file(path, buf, sizeof buf);
    return n == (long)strlen(want) && strcmp(buf, want) == 0;
}

static int fd_has_bytes(int fd, const char *want) {
    char buf[256];
    long got = 0;
    for (;;) {
        ssize_t r = read(fd, buf + got, sizeof buf - 1 - (size_t)got);
        if (r < 0) return 0;
        if (r == 0) break;
        got += r;
    }
    buf[got] = 0;
    return got == (long)strlen(want) && strcmp(buf, want) == 0;
}

/* The names of a directory stream with their d_type. */
#define MAX_NAMES 96
struct names {
    char name[MAX_NAMES][64];
    unsigned char type[MAX_NAMES];
    int count;
};

static int collect(DIR *d, struct names *out) {
    struct dirent *e;
    out->count = 0;
    errno = 0;
    while ((e = readdir(d)) != NULL) {
        if (out->count == MAX_NAMES || strlen(e->d_name) >= sizeof out->name[0]) return -1;
        strcpy(out->name[out->count], e->d_name);
        out->type[out->count] = e->d_type;
        out->count++;
    }
    return errno == 0 ? 0 : -1;
}

/* How many times `name` is in the list. */
static int occurrences(const struct names *l, const char *name) {
    int n = 0;
    for (int i = 0; i < l->count; i++)
        if (strcmp(l->name[i], name) == 0) n++;
    return n;
}

static unsigned char type_of(const struct names *l, const char *name) {
    for (int i = 0; i < l->count; i++)
        if (strcmp(l->name[i], name) == 0) return l->type[i];
    return 0;
}

/* The names a listing of /etc must have: the layer's and the lower set's, each once, without the
 * one the layer deletes. */
static int etc_list_is_right(const struct names *l) {
    return occurrences(l, ".") == 1 && occurrences(l, "..") == 1 && occurrences(l, "layer-note") == 1 &&
           occurrences(l, "layer-own") == 1 && occurrences(l, "layer-secret") == 1 &&
           occurrences(l, "layer-world") == 1 && occurrences(l, "layer-lower") == 1 &&
           occurrences(l, "layer-hidden") == 0;
}

/* ---- the reads of files ---- */

static int upper_file(void) {
    struct stat st, fst;
    int fd = open("/etc/layer-own", O_RDONLY);
    LP_CHECK(fd >= 0);
    LP_CHECK(fstat(fd, &fst) == 0);
    LP_CHECK(fd_has_bytes(fd, OWN_BYTES));
    LP_CHECK(stat("/etc/layer-own", &st) == 0);
    LP_CHECK(S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0640);
    LP_CHECK(st.st_uid == 1000 && st.st_gid == 1000 && st.st_size == (off_t)strlen(OWN_BYTES));
    /* The root is one device, for a stat of the path and for the description it gave. */
    LP_CHECK(st.st_dev == LAYERED_DEVICE && fst.st_dev == LAYERED_DEVICE);
    LP_CHECK(st.st_ino == fst.st_ino && (st.st_ino >> 62) == 1 && (st.st_ino & 0xffff) == 5);
    LP_CHECK(close(fd) == 0);
    LP_CHECK(lstat("/etc/layer-own", &st) == 0 && st.st_dev == LAYERED_DEVICE);
    return 0;
}

static int lower_file(void) {
    struct stat st, fst;
    int fd = open("/etc/layer-lower", O_RDONLY);
    LP_CHECK(fd >= 0);
    LP_CHECK(fstat(fd, &fst) == 0 && stat("/etc/layer-lower", &st) == 0);
    LP_CHECK(fd_has_bytes(fd, "lower of etc\n"));
    LP_CHECK(close(fd) == 0);
    LP_CHECK(S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0644 && st.st_uid == 0);
    /* The same device and the same number from the path and from the description, and the device
     * is the root's one number. */
    LP_CHECK(st.st_dev == LAYERED_DEVICE && fst.st_dev == LAYERED_DEVICE);
    LP_CHECK(st.st_ino == fst.st_ino && (st.st_ino >> 62) == 0);
    LP_CHECK(stat("/bin/layer-posix", &st) == 0 && S_ISREG(st.st_mode) &&
             (st.st_mode & 07777) == 0755 && st.st_dev == LAYERED_DEVICE);
    return 0;
}

/* The room of a name of the layered root is the data volume's, where what is written goes, and
 * `df` finds the file system of a name through /proc/mounts by its st_dev (stafeto#1678). */
static int room_is(const struct statvfs *got, const struct statvfs *want) {
    return got->f_blocks == want->f_blocks && got->f_bsize == want->f_bsize &&
           got->f_frsize == want->f_frsize;
}

static int the_room_of_the_root_is_the_volumes(void) {
    struct statvfs data, tmp, at;
    LP_CHECK(statvfs("/data", &data) == 0 && data.f_blocks > 0 && data.f_bavail > 0);
    LP_CHECK(statvfs("/tmp", &tmp) == 0 && !room_is(&tmp, &data));
    /* A link that leads out of the root answers for the file system it comes to. */
    struct statvfs run, var;
    struct stat at_run, at_var, opened;
    LP_CHECK(mkdir("/run", 0755) == 0 || errno == EEXIST);
    LP_CHECK(statvfs("/run", &run) == 0 && !room_is(&run, &data));
    LP_CHECK(statvfs("/var/run", &var) == 0 && room_is(&var, &run));
    LP_CHECK(stat("/run", &at_run) == 0 && stat("/var/run", &at_var) == 0 && at_var.st_dev == at_run.st_dev);
    int out = open("/var/run", O_RDONLY | O_DIRECTORY);
    LP_CHECK(out >= 0 && fstatvfs(out, &var) == 0 && room_is(&var, &run));
    LP_CHECK(fstat(out, &opened) == 0 && opened.st_dev == at_run.st_dev && close(out) == 0);

    static const char *const names[] = {"/", "/etc", "/etc/layer-own", "/lower/keep"};
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
        LP_CHECK(statvfs(names[i], &at) == 0 && room_is(&at, &data));
        int fd = open(names[i], O_RDONLY);
        LP_CHECK(fd >= 0 && fstatvfs(fd, &at) == 0 && room_is(&at, &data) && close(fd) == 0);
    }
    /* Each file system that `df` lists, and the one it names for a path. */
    static const struct {
        const char *path, *mount;
    } wanted[] = {{"/lower/keep", "/"}, {"/etc", "/"}, {"/data", "/data"}, {"/tmp", "/tmp"}};
    for (unsigned i = 0; i < sizeof wanted / sizeof *wanted; i++) {
        struct stat st, dir;
        LP_CHECK(stat(wanted[i].path, &st) == 0);
        FILE *table = setmntent("/proc/mounts", "r");
        LP_CHECK(table != NULL);
        int found = 0;
        struct mntent *m;
        while (!found && (m = getmntent(table)) != NULL)
            found = stat(m->mnt_dir, &dir) == 0 && dir.st_dev == st.st_dev &&
                    !strcmp(m->mnt_dir, wanted[i].mount);
        endmntent(table);
        LP_CHECK(found);
    }
    return 0;
}

static int shadow_and_keep(void) {
    LP_CHECK(has_bytes("/lower/shadowed", "upper shadow\n"));
    LP_CHECK(has_bytes("/lower/keep", "lower keep\n"));
    LP_CHECK(has_bytes("/etc/layer-note", "layer note\n"));
    return 0;
}

static int deleted_names(void) {
    struct stat st;
    LP_CHECK(FAILS(open("/etc/layer-hidden", O_RDONLY), ENOENT));
    LP_CHECK(FAILS(stat("/etc/layer-hidden", &st), ENOENT));
    LP_CHECK(FAILS(lstat("/etc/layer-hidden", &st), ENOENT));
    LP_CHECK(FAILS(access("/etc/layer-hidden", F_OK), ENOENT));
    LP_CHECK(FAILS(open("/lower/hidden", O_RDONLY), ENOENT));
    LP_CHECK(FAILS(open("/lowdir/l1", O_RDONLY), ENOENT));
    char link[32];
    LP_CHECK(FAILS(readlink("/etc/layer-hidden", link, sizeof link), ENOENT));
    LP_CHECK(FAILS(open("/etc/never-was", O_RDONLY), ENOENT));
    return 0;
}

static int stat_of_paths(void) {
    struct stat st;
    LP_CHECK(stat("/etc", &st) == 0 && S_ISDIR(st.st_mode) && st.st_dev == LAYERED_DEVICE);
    LP_CHECK(stat("/etc/", &st) == 0 && S_ISDIR(st.st_mode));
    LP_CHECK(stat("/", &st) == 0 && S_ISDIR(st.st_mode) && st.st_dev == LAYERED_DEVICE);
    LP_CHECK(stat("/plain", &st) == 0 && S_ISDIR(st.st_mode) && st.st_dev == LAYERED_DEVICE);
    LP_CHECK(FAILS(stat("/etc/layer-lower/", &st), ENOTDIR));
    LP_CHECK(FAILS(stat("/etc/layer-own/", &st), ENOTDIR));
    LP_CHECK(FAILS(stat("/etc/layer-own/x", &st), ENOTDIR));
    LP_CHECK(stat("/etc/../etc/./layer-own", &st) == 0 && st.st_uid == 1000);
    /* The names the root passes through keep the devices of their own services. */
    LP_CHECK(stat("/tmp", &st) == 0 && st.st_dev != LAYERED_DEVICE);
    LP_CHECK(stat("/data", &st) == 0 && st.st_dev == DATA_DEVICE);
    LP_CHECK(stat("/dev/null", &st) == 0 && st.st_dev != LAYERED_DEVICE);
    return 0;
}

static int access_and_links(void) {
    char link[32];
    LP_CHECK(access("/etc/layer-own", R_OK) == 0);
    LP_CHECK(access("/etc/layer-lower", R_OK) == 0);
    LP_CHECK(access("/bin/layer-posix", X_OK) == 0);
    /* A file of the layer of the user is no program. */
    LP_CHECK(FAILS(access("/bin/layer-upper-prog", X_OK), EACCES));
    LP_CHECK(access("/etc/layer-own", W_OK) == 0);
    LP_CHECK(FAILS(readlink("/etc/layer-own", link, sizeof link), EINVAL));
    LP_CHECK(FAILS(readlink("/etc/layer-lower", link, sizeof link), EINVAL));
    return 0;
}

/* ---- the listings ---- */

static int merged_listing(void) {
    struct names l;
    DIR *d = opendir("/etc");
    LP_CHECK(d != NULL);
    LP_CHECK(collect(d, &l) == 0);
    LP_CHECK(etc_list_is_right(&l));
    LP_CHECK(type_of(&l, "layer-own") == DT_REG && type_of(&l, "layer-lower") == DT_REG);
    LP_CHECK(type_of(&l, ".") == DT_DIR && type_of(&l, "..") == DT_DIR);
    int total = l.count;
    /* rewinddir starts again; telldir and seekdir go back to an entry. */
    rewinddir(d);
    struct dirent *e;
    LP_CHECK((e = readdir(d)) != NULL);
    LP_CHECK((e = readdir(d)) != NULL);
    char second[64];
    strcpy(second, e->d_name);
    long where = telldir(d);
    LP_CHECK((e = readdir(d)) != NULL);
    char third[64];
    strcpy(third, e->d_name);
    int seen = 3;
    while (readdir(d) != NULL) seen++;
    LP_CHECK(seen == total);
    seekdir(d, where);
    LP_CHECK((e = readdir(d)) != NULL && strcmp(e->d_name, third) == 0);
    LP_CHECK(strcmp(second, third) != 0);
    LP_CHECK(closedir(d) == 0);
    /* The same list from a descriptor, through fdopendir; fstat of the description is the root's. */
    int fd = open("/etc", O_RDONLY | O_DIRECTORY);
    LP_CHECK(fd >= 0);
    struct stat st;
    LP_CHECK(fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_dev == LAYERED_DEVICE);
    /* A directory has nothing to make durable, as one of the file service. */
    LP_CHECK(fsync(fd) == 0);
    d = fdopendir(fd);
    LP_CHECK(d != NULL && collect(d, &l) == 0 && etc_list_is_right(&l) && l.count == total);
    LP_CHECK(closedir(d) == 0);
    /* The root, a directory of the layer too. */
    d = opendir("/");
    LP_CHECK(d != NULL && collect(d, &l) == 0);
    LP_CHECK(occurrences(&l, "etc") == 1 && occurrences(&l, "bin") == 1 && occurrences(&l, "plain") == 1);
    LP_CHECK(closedir(d) == 0);
    return 0;
}

static int lower_listing(void) {
    struct names l;
    DIR *d = opendir("/plain");
    LP_CHECK(d != NULL && collect(d, &l) == 0);
    LP_CHECK(occurrences(&l, "a") == 1 && occurrences(&l, "b") == 1 && occurrences(&l, "c") == 1 && l.count == 5);
    LP_CHECK(closedir(d) == 0);
    d = opendir("/lowpriv");
    LP_CHECK(d != NULL && collect(d, &l) == 0 && occurrences(&l, "f") == 1);
    LP_CHECK(closedir(d) == 0);
    LP_CHECK(FAILS_NULL(opendir("/etc/layer-lower"), ENOTDIR));
    LP_CHECK(FAILS_NULL(opendir("/etc/layer-hidden"), ENOENT));
    return 0;
}

/* The listing of /many has no entry in the first replies: the layer hides the first sixteen of the
 * twenty lower files in a row, and the replies that took them say there is more. */
static int listing_over_empty_replies(void) {
    struct names l;
    DIR *d = opendir("/many");
    LP_CHECK(d != NULL && collect(d, &l) == 0);
    LP_CHECK(l.count == 2 + 4 + 1);
    LP_CHECK(occurrences(&l, "own") == 1 && occurrences(&l, "f16") == 1 && occurrences(&l, "f17") == 1 &&
             occurrences(&l, "f18") == 1 && occurrences(&l, "f19") == 1);
    for (int i = 0; i < 16; i++) {
        char name[8];
        snprintf(name, sizeof name, "f%02d", i);
        LP_CHECK(occurrences(&l, name) == 0);
    }
    LP_CHECK(closedir(d) == 0);
    LP_CHECK(has_bytes("/many/f16", "many 16\n"));
    LP_CHECK(FAILS(open("/many/f03", O_RDONLY), ENOENT));
    return 0;
}

static int opaque_directory(void) {
    struct names l;
    DIR *d = opendir("/lowdir");
    LP_CHECK(d != NULL && collect(d, &l) == 0);
    LP_CHECK(occurrences(&l, "u1") == 1 && occurrences(&l, "l1") == 0 && occurrences(&l, "l2") == 0 && l.count == 3);
    LP_CHECK(closedir(d) == 0);
    LP_CHECK(has_bytes("/lowdir/u1", "u1\n"));
    return 0;
}

/* ---- the relative paths and the current directory ---- */

static int paths_against_a_merged_directory(void) {
    struct stat st;
    int d = open("/etc", O_RDONLY | O_DIRECTORY);
    LP_CHECK(d >= 0);
    int fd = openat(d, "layer-own", O_RDONLY);
    LP_CHECK(fd >= 0 && fd_has_bytes(fd, OWN_BYTES));
    close(fd);
    fd = openat(d, "layer-lower", O_RDONLY);
    LP_CHECK(fd >= 0 && fd_has_bytes(fd, "lower of etc\n"));
    close(fd);
    LP_CHECK(FAILS(openat(d, "layer-hidden", O_RDONLY), ENOENT));
    LP_CHECK(fstatat(d, "layer-own", &st, 0) == 0 && st.st_uid == 1000 && st.st_dev == LAYERED_DEVICE);
    LP_CHECK(FAILS(fstatat(d, "layer-hidden", &st, 0), ENOENT));
    LP_CHECK(faccessat(d, "layer-lower", R_OK, 0) == 0);
    LP_CHECK(FAILS(faccessat(d, "layer-hidden", F_OK, 0), ENOENT));
    /* `..` of a description is the root. */
    fd = openat(d, "../lower/keep", O_RDONLY);
    LP_CHECK(fd >= 0 && fd_has_bytes(fd, "lower keep\n"));
    close(fd);
    LP_CHECK(fstatat(d, "..", &st, 0) == 0 && S_ISDIR(st.st_mode));
    close(d);
    return 0;
}

static int paths_against_a_lower_directory(void) {
    struct stat st;
    int d = open("/plain", O_RDONLY | O_DIRECTORY);
    LP_CHECK(d >= 0);
    int fd = openat(d, "a", O_RDONLY);
    LP_CHECK(fd >= 0 && fd_has_bytes(fd, "a\n"));
    LP_CHECK(fstat(fd, &st) == 0 && st.st_dev == LAYERED_DEVICE);
    close(fd);
    LP_CHECK(fstatat(d, "b", &st, 0) == 0 && st.st_dev == LAYERED_DEVICE);
    /* A path that leaves the directory by `..` reaches a name of the layer through the service. */
    fd = openat(d, "../etc/layer-own", O_RDONLY);
    LP_CHECK(fd >= 0 && fd_has_bytes(fd, OWN_BYTES));
    close(fd);
    LP_CHECK(FAILS(openat(d, "../etc/layer-hidden", O_RDONLY), ENOENT));
    LP_CHECK(FAILS(openat(d, "z", O_RDONLY), ENOENT));
    close(d);
    return 0;
}

static int pass_through_names(void) {
    struct stat st, fst;
    LP_CHECK(mkdir("/tmp/lp", 0755) == 0);
    int d = open("/tmp/lp", O_RDONLY | O_DIRECTORY);
    LP_CHECK(d >= 0);
    int fd = openat(d, "f", O_CREAT | O_WRONLY, 0644);
    LP_CHECK(fd >= 0 && write(fd, "tmp bytes\n", 10) == 10 && close(fd) == 0);
    LP_CHECK(has_bytes("/tmp/lp/f", "tmp bytes\n"));
    /* A call that makes a name finds it there: EEXIST, before the root's refusal of a write. */
    LP_CHECK(FAILS(mkdir("/tmp", 0755), EEXIST));
    LP_CHECK(FAILS(mkdir("/tmp/", 0755), EEXIST));
    LP_CHECK(FAILS(mkfifo("/tmp", 0644), EEXIST));
    LP_CHECK(FAILS(symlink("x", "/tmp"), EEXIST));
    LP_CHECK(FAILS(link("/tmp/lp/f", "/tmp"), EEXIST));
    LP_CHECK(FAILS(open("/tmp", O_CREAT | O_EXCL | O_WRONLY, 0644), EEXIST));
    LP_CHECK(FAILS(mkdir("/etc", 0755), EEXIST));
    LP_CHECK(FAILS(open("/etc/layer-lower", O_CREAT | O_EXCL | O_WRONLY, 0644), EEXIST));
    /* A rename onto a name of the root replaces it: still refused. */
    LP_CHECK(FAILS(rename("/tmp/lp/f", "/tmp"), EROFS));
    fd = openat(d, "f", O_RDONLY);
    LP_CHECK(fd >= 0 && fstat(fd, &fst) == 0 && stat("/tmp/lp/f", &st) == 0);
    LP_CHECK(fst.st_dev != LAYERED_DEVICE);
    LP_CHECK(st.st_dev == fst.st_dev);
    LP_CHECK(st.st_ino == fst.st_ino);
    close(fd);
    LP_CHECK(rename("/tmp/lp/f", "/tmp/lp/g") == 0 && has_bytes("/tmp/lp/g", "tmp bytes\n"));
    LP_CHECK(unlink("/tmp/lp/g") == 0 && FAILS(open("/tmp/lp/g", O_RDONLY), ENOENT));
    close(d);
    LP_CHECK(rmdir("/tmp/lp") == 0);
    /* /run is made by the probe, as an image with no such directory has it made. */
    LP_CHECK(mkdir("/run", 0755) == 0 || errno == EEXIST);
    LP_CHECK(mkdir("/run/lp", 0755) == 0 && rmdir("/run/lp") == 0);
    return 0;
}

/* A path against a directory below a pass-through name that leaves it by `..` is the root's. */
static int dotdot_out_of_tmp(void) {
    LP_CHECK(mkdir("/tmp/lq", 0755) == 0);
    int d = open("/tmp/lq", O_RDONLY | O_DIRECTORY);
    LP_CHECK(d >= 0);
    LP_CHECK(FAILS(openat(d, "../../etc/layer-hidden", O_RDONLY), ENOENT));
    int fd = openat(d, "../../etc/layer-own", O_RDONLY);
    LP_CHECK(fd >= 0 && fd_has_bytes(fd, OWN_BYTES));
    close(fd);
    close(d);
    LP_CHECK(rmdir("/tmp/lq") == 0);
    return 0;
}

/* A link below a pass-through name that leads into the root, met by a path against a descriptor of
 * the directory (the file service walks it from the descriptor): the walk is routed through the
 * layer service, so a read sees the merged view and a write to a lower program is refused (a program
 * is never copied up, so the refusal is the layer service's: a plain file would be copied). */
static int link_below_a_pass_through_directory(void) {
    struct stat st;
    LP_CHECK(mkdir("/tmp/ld", 0755) == 0);
    LP_CHECK(symlink("/etc", "/tmp/ld/l") == 0);
    LP_CHECK(symlink("/bin", "/tmp/ld/b") == 0);
    int d = open("/tmp/ld", O_RDONLY | O_DIRECTORY);
    LP_CHECK(d >= 0);
    LP_CHECK(FAILS(openat(d, "l/layer-hidden", O_RDONLY), ENOENT));
    int fd = openat(d, "l/layer-own", O_RDONLY);
    LP_CHECK(fd >= 0 && fd_has_bytes(fd, OWN_BYTES));
    close(fd);
    LP_CHECK(fstatat(d, "l/layer-own", &st, 0) == 0 && st.st_dev == LAYERED_DEVICE);
    LP_CHECK(FAILS(openat(d, "b/layer-posix", O_WRONLY), EROFS));
    LP_CHECK(has_bytes("/etc/layer-lower", "lower of etc\n"));
    close(d);
    LP_CHECK(unlink("/tmp/ld/l") == 0 && unlink("/tmp/ld/b") == 0 && rmdir("/tmp/ld") == 0);
    return 0;
}

static int current_directory(void) {
    char cwd[64];
    LP_CHECK(chdir("/etc") == 0);
    LP_CHECK(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/etc") == 0);
    LP_CHECK(has_bytes("layer-own", OWN_BYTES) && has_bytes("./layer-lower", "lower of etc\n"));
    LP_CHECK(FAILS(open("layer-hidden", O_RDONLY), ENOENT));
    LP_CHECK(has_bytes("../lower/keep", "lower keep\n"));
    int d = open("/lower", O_RDONLY | O_DIRECTORY);
    LP_CHECK(d >= 0 && fchdir(d) == 0);
    close(d);
    LP_CHECK(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/lower") == 0);
    LP_CHECK(has_bytes("keep", "lower keep\n") && has_bytes("shadowed", "upper shadow\n"));
    /* A directory of the lower set alone: the file service gives its canonical path. */
    LP_CHECK(chdir("/plain") == 0);
    LP_CHECK(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/plain") == 0);
    LP_CHECK(has_bytes("a", "a\n"));
    d = open("/plain", O_RDONLY | O_DIRECTORY);
    LP_CHECK(d >= 0 && chdir("/") == 0 && fchdir(d) == 0);
    close(d);
    LP_CHECK(has_bytes("b", "b\n"));
    LP_CHECK(FAILS(chdir("/etc/layer-lower"), ENOTDIR));
    LP_CHECK(FAILS(chdir("/etc/layer-hidden"), ENOENT));
    LP_CHECK(FAILS(chdir("/lowdir/l1"), ENOENT));
    LP_CHECK(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/plain") == 0);
    LP_CHECK(chdir("/") == 0);
    LP_CHECK(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/") == 0);
    LP_CHECK(has_bytes("etc/layer-own", OWN_BYTES));
    return 0;
}

static int real_paths(void) {
    char buf[PATH_MAX];
    LP_CHECK(realpath("/etc/../etc/layer-own", buf) != NULL && strcmp(buf, "/etc/layer-own") == 0);
    LP_CHECK(realpath("/plain/../plain/a", buf) != NULL && strcmp(buf, "/plain/a") == 0);
    LP_CHECK(realpath("/etc/layer-lower", buf) != NULL && strcmp(buf, "/etc/layer-lower") == 0);
    LP_CHECK(FAILS_NULL(realpath("/etc/layer-hidden", buf), ENOENT));
    LP_CHECK(FAILS_NULL(realpath("/etc/layer-own/x", buf), ENOTDIR));
    return 0;
}

/* ---- fork, spawn and exec ---- */

/* The role of a program that lists the directory its descriptor `argv[2]` names, and ends 0 when
 * the list is the one of /etc. */
static int child_list(char **argv) {
    struct names l;
    int fd = atoi(argv[2]);
    DIR *d = fdopendir(fd);
    if (d == NULL || collect(d, &l) != 0) return 2;
    return etc_list_is_right(&l) ? 0 : 3;
}

static int fork_shares_the_description(void) {
    struct names l;
    int fd = open("/etc", O_RDONLY | O_DIRECTORY);
    LP_CHECK(fd >= 0);
    DIR *d = fdopendir(fd);
    LP_CHECK(d != NULL);
    pid_t pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        /* The child reads through the description it inherited: all of it, as the parent read none. */
        _exit(collect(d, &l) == 0 && etc_list_is_right(&l) ? 0 : 1);
    }
    LP_CHECK(wait_ok(pid) == 0);
    /* One description, one position: the child's reads moved the parent's too, so the parent finds
     * the end. */
    LP_CHECK(collect(d, &l) == 0 && l.count == 0);
    rewinddir(d);
    LP_CHECK(collect(d, &l) == 0 && etc_list_is_right(&l));
    LP_CHECK(closedir(d) == 0);
    return 0;
}

static int spawn_child_list(const char *file, int fd) {
    char fdtext[16];
    snprintf(fdtext, sizeof fdtext, "%d", fd);
    char *argv[] = {"layer-posix", "child-list", fdtext, NULL};
    pid_t pid = 0;
    if (posix_spawn(&pid, file, NULL, NULL, argv, environ) != 0) return -1;
    return wait_ok(pid);
}

static int spawn_shares_the_description(void) {
    struct names l;
    int fd = open("/etc", O_RDONLY | O_DIRECTORY);
    LP_CHECK(fd >= 0);
    LP_CHECK(spawn_child_list("/bin/layer-posix", fd) == 0);
    DIR *d = fdopendir(fd);
    LP_CHECK(d != NULL && collect(d, &l) == 0 && l.count == 0);
    LP_CHECK(closedir(d) == 0);
    /* A descriptor with FD_CLOEXEC is not in the new image. */
    fd = open("/etc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    LP_CHECK(fd >= 0);
    LP_CHECK(spawn_child_list("/bin/layer-posix", fd) == 2);
    close(fd);
    return 0;
}

static int exec_keeps_the_description(void) {
    struct names l;
    int fd = open("/etc", O_RDONLY | O_DIRECTORY);
    LP_CHECK(fd >= 0);
    pid_t pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        char fdtext[16];
        snprintf(fdtext, sizeof fdtext, "%d", fd);
        char *argv[] = {"layer-posix", "child-list", fdtext, NULL};
        execv("/bin/layer-posix", argv);
        _exit(99);
    }
    LP_CHECK(wait_ok(pid) == 0);
    DIR *d = fdopendir(fd);
    LP_CHECK(d != NULL && collect(d, &l) == 0 && l.count == 0);
    LP_CHECK(closedir(d) == 0);
    return 0;
}

static int programs_of_the_layers(void) {
    pid_t pid = 0;
    char *argv[] = {"layer-posix", "exit0", NULL};
    /* A program the layer deletes is not there, and a file of the layer of the user is no program:
     * one with the execute bit that is no script and no ELF file is ENOEXEC, so that a shell runs it
     * itself (an ELF file of a layer is EACCES, see the script phase). */
    LP_CHECK(posix_spawn(&pid, "/bin/layer-posix-gone", NULL, NULL, argv, environ) == ENOENT);
    LP_CHECK(posix_spawn(&pid, "/bin/layer-upper-prog", NULL, NULL, argv, environ) == ENOEXEC);
    LP_CHECK(posix_spawn(&pid, "/bin/never-was", NULL, NULL, argv, environ) == ENOENT);
    LP_CHECK(posix_spawn(&pid, "/bin/layer-posix", NULL, NULL, argv, environ) == 0);
    LP_CHECK(wait_ok(pid) == 0);
    LP_CHECK(FAILS(execv("/bin/layer-posix-gone", argv), ENOENT));
    LP_CHECK(FAILS(execv("/bin/layer-upper-prog", argv), ENOEXEC));
    LP_CHECK(FAILS(execv("/etc/layer-lower", argv), EACCES));
    return 0;
}

/* The child of a fork binds the clone of the session with its own identity at its first call: as
 * user 1000 it is refused what the parent, the superuser, reads. */
static int fork_binds_its_own_identity(void) {
    char buf[64];
    LP_CHECK(has_bytes("/etc/layer-secret", "secret\n"));
    pid_t pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        if (!has_bytes("/etc/layer-secret", "secret\n")) _exit(1);
        if (setgid(100) != 0 || setuid(1000) != 0) _exit(2);
        /* The identity changed: the binding lapses and the layer binds again. */
        if (!FAILS(open("/etc/layer-secret", O_RDONLY), EACCES)) _exit(3);
        if (!has_bytes("/etc/layer-own", OWN_BYTES)) _exit(4);
        _exit(0);
    }
    LP_CHECK(wait_ok(pid) == 0);
    /* The parent's session is its own and still the superuser's. */
    LP_CHECK(read_file("/etc/layer-secret", buf, sizeof buf) == 7);
    return 0;
}


/* ---- pathnames of up to 4095 bytes ---- */

static char *lp_long(const char *dir, const char *name, size_t total) {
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

/* The layered root takes a pathname of 4000 bytes: the library brings it down to the canonical path,
 * and the checks of the layer (the rights, the names of the layers of the user that are no program)
 * apply to the short path. */
static int long_paths_on_the_layered_root(void) {
    char *own = lp_long("/etc", "layer-own", 4000);
    char *etc = lp_long("/etc", "", 3800);
    char *program = lp_long("/bin", "layer-posix", 3900);
    char *upper = lp_long("/bin", "layer-upper-prog", 3900);
    LP_CHECK(own && etc && program && upper);
    struct stat st;
    LP_CHECK(has_bytes(own, OWN_BYTES));
    LP_CHECK(stat(own, &st) == 0 && st.st_dev == LAYERED_DEVICE);
    LP_CHECK(lstat(own, &st) == 0 && access(own, R_OK) == 0);
    char *real = realpath(own, NULL);
    LP_CHECK(real && strcmp(real, "/etc/layer-own") == 0);
    free(real);
    char here[512];
    LP_CHECK(chdir(etc) == 0 && getcwd(here, sizeof here) && strcmp(here, "/etc") == 0);
    LP_CHECK(chdir("/") == 0);
    DIR *directory = opendir(etc);
    LP_CHECK(directory != NULL && closedir(directory) == 0);
    errno = 0;
    char *missing = lp_long("/etc", "layer-hidden", 3000);
    LP_CHECK(missing && FAILS(stat(missing, &st), ENOENT));
    free(missing);
    pid_t pid;
    char *argv[] = {"layer-posix", "exit0", NULL};
    LP_CHECK(posix_spawn(&pid, program, NULL, NULL, argv, environ) == 0 && wait_ok(pid) == 0);
    LP_CHECK(posix_spawn(&pid, upper, NULL, NULL, argv, environ) == ENOEXEC);
    pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        execv(upper, argv);
        _exit(errno == ENOEXEC ? 0 : 1);
    }
    LP_CHECK(wait_ok(pid) == 0);
    free(own); free(etc); free(program); free(upper);
    return 0;
}

/* A relative path under 511 bytes that passes 511 together with the current directory: the program
 * is found by spawn and by exec, as the layer's routes and checks see the short path. */
static int long_cwd_with_a_short_relative_path(void) {
    char a[256], b[256], deep[600];
    memset(a, 'a', 200); a[200] = 0;
    memset(b, 'b', 150); b[150] = 0;
    snprintf(deep, sizeof deep, "/tmp/%s", a);
    LP_CHECK(mkdir(deep, 0755) == 0);
    snprintf(deep, sizeof deep, "/tmp/%s/%s", a, b);
    LP_CHECK(mkdir(deep, 0755) == 0);
    char relative[512] = "";
    for (int i = 0; i < 70; i++) strcat(relative, "./");
    strcat(relative, "../../../bin/layer-posix");
    LP_CHECK(strlen(relative) < 511 && strlen(deep) + 1 + strlen(relative) > 511);
    LP_CHECK(chdir(deep) == 0);
    pid_t pid;
    char *argv[] = {"layer-posix", "exit0", NULL};
    int spawned = posix_spawn(&pid, relative, NULL, NULL, argv, environ);
    LP_CHECK(spawned == 0 && wait_ok(pid) == 0);
    pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        execv(relative, argv);
        _exit(2);
    }
    LP_CHECK(wait_ok(pid) == 0);
    char refused[512] = "";
    for (int i = 0; i < 70; i++) strcat(refused, "./");
    strcat(refused, "../../../bin/layer-upper-prog");
    LP_CHECK(posix_spawn(&pid, refused, NULL, NULL, argv, environ) == ENOEXEC);
    LP_CHECK(chdir("/") == 0);
    snprintf(deep, sizeof deep, "/tmp/%s/%s", a, b);
    LP_CHECK(rmdir(deep) == 0);
    snprintf(deep, sizeof deep, "/tmp/%s", a);
    LP_CHECK(rmdir(deep) == 0);
    return 0;
}

/* ---- the rights ---- */

/* NGROUPS_MAX 32: the layered root counts the 32nd supplementary group. /etc/layer-own is 0640 of
 * 1000:1000, so a user of another group reads it only with 1000 in the list, here in the last place. */
static int group_32_of_the_layered_root(void) {
    pid_t pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        gid_t list[32];
        for (int i = 0; i < 31; i++) list[i] = (gid_t)(5000 + i);
        list[31] = 1000;
        if (setgroups(32, list) != 0 || setgid(2000) != 0 || setuid(2000) != 0) _exit(1);
        if (!has_bytes("/etc/layer-own", OWN_BYTES)) _exit(2);
        if (access("/etc/layer-own", R_OK) != 0) _exit(3);
        _exit(0);
    }
    LP_CHECK(wait_ok(pid) == 0);
    pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        gid_t list[31];
        for (int i = 0; i < 31; i++) list[i] = (gid_t)(5000 + i);
        if (setgroups(31, list) != 0 || setgid(2000) != 0 || setuid(2000) != 0) _exit(1);
        if (!FAILS(open("/etc/layer-own", O_RDONLY), EACCES)) _exit(2);
        _exit(0);
    }
    LP_CHECK(wait_ok(pid) == 0);
    return 0;
}

static int rights_of_another_user(void) {
    pid_t pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        struct names l;
        struct stat st;
        if (setgid(100) != 0 || setuid(1000) != 0) _exit(1);
        /* A file of the layer whose own mode closes it, and a directory of the layer that is closed. */
        if (!FAILS(open("/etc/layer-secret", O_RDONLY), EACCES)) _exit(2);
        if (!FAILS(open("/private/f", O_RDONLY), EACCES)) _exit(3);
        /* Both checks must pass: the closed directory of the layer hides the lower name too. */
        if (!FAILS(open("/private/lower", O_RDONLY), EACCES)) _exit(4);
        if (!FAILS(stat("/private/lower", &st), EACCES)) _exit(5);
        /* A closed directory of the lower set alone is the file service's to refuse. */
        if (!FAILS(open("/lowpriv/f", O_RDONLY), EACCES)) _exit(6);
        if (!FAILS_NULL(opendir("/lowpriv"), EACCES)) _exit(7);
        /* What the mode allows is read. */
        if (!has_bytes("/etc/layer-own", OWN_BYTES)) _exit(8);
        if (!has_bytes("/etc/layer-world", "for everyone\n")) _exit(9);
        if (!has_bytes("/etc/layer-lower", "lower of etc\n")) _exit(10);
        DIR *d = opendir("/etc");
        if (d == NULL || collect(d, &l) != 0 || !etc_list_is_right(&l)) _exit(11);
        closedir(d);
        if (!FAILS(access("/etc/layer-secret", R_OK), EACCES)) _exit(12);
        _exit(0);
    }
    int code = wait_ok(pid);
    if (code != 0) printf("layer-posix: the other user's child ended with %d\n", code);
    LP_CHECK(code == 0);
    return 0;
}

/* ---- a read only file system ---- */

static int writes_to_the_lower_set_are_refused(void) {
    struct stat st;
    struct timespec times[2] = {{1, 0}, {1, 0}};
    /* A program of the lower set is never copied up: every write to it is refused. A file that is no
     * program is copied up when it is written (the copy phase, `layer-posix copy`). */
    LP_CHECK(FAILS(open("/bin/layer-posix", O_WRONLY), EROFS));
    LP_CHECK(FAILS(open("/bin/layer-posix", O_RDWR), EROFS));
    LP_CHECK(FAILS(open("/bin/layer-posix", O_RDONLY | O_TRUNC), EROFS));
    LP_CHECK(FAILS(chmod("/bin/layer-posix", 0600), EROFS));
    LP_CHECK(FAILS(chown("/bin/layer-posix", 1, 1), EROFS));
    LP_CHECK(FAILS(utimensat(AT_FDCWD, "/bin/layer-posix", times, 0), EROFS));
    LP_CHECK(FAILS(truncate("/bin/layer-posix", 0), EROFS));
    /* A directory is not opened for writing. */
    LP_CHECK(FAILS(open("/plain", O_WRONLY), EISDIR));
    /* A lower directory is not renamed (EXDEV), a lower program is EROFS, a lower file is copied up
     * and renamed (the copy phase), a name does not leave the root, and the volume has no hard links. */
    LP_CHECK(FAILS(rename("/plain", "/plain-renamed"), EXDEV));
    LP_CHECK(FAILS(rename("/etc/layer-lower", "/tmp/renamed"), EXDEV));
    LP_CHECK(FAILS(rename("/bin/layer-posix", "/bin/renamed"), EROFS));
    LP_CHECK(FAILS(link("/etc/layer-lower", "/etc/hard"), EMLINK));
    /* LINK_MAX varies by path: no constant in limits.h, 1 for pathconf on the layered root. */
#ifdef LINK_MAX
    LP_CHECK(0);
#endif
    LP_CHECK(pathconf("/etc/layer-lower", _PC_LINK_MAX) == 1);
    LP_CHECK(pathconf("/", _PC_LINK_MAX) == 1);
    LP_CHECK(pathconf("/tmp", _PC_LINK_MAX) == 384);
    /* A path against a description of a lower directory is refused as well. */
    int lower = open("/plain", O_RDONLY | O_DIRECTORY);
    LP_CHECK(lower >= 0);
    LP_CHECK(FAILS(openat(lower, "../bin/layer-posix", O_WRONLY), EROFS));
    LP_CHECK(FAILS(renameat(lower, "../bin/layer-posix", lower, "../bin/layer-posix-renamed"), EROFS));
    close(lower);
    /* Nothing was written below the layers. */
    LP_CHECK(has_bytes("/etc/layer-lower", "lower of etc\n") && has_bytes("/plain/a", "a\n"));
    LP_CHECK(stat("/etc/layer-lower", &st) == 0 && (st.st_mode & 07777) == 0644 && st.st_uid == 0);
    LP_CHECK(stat("/bin/layer-posix", &st) == 0 && (st.st_mode & 07777) == 0755 && st.st_uid == 0);
    LP_CHECK(FAILS(stat("/etc/renamed", &st), ENOENT) && FAILS(stat("/etc/hard", &st), ENOENT));
    return 0;
}

/* The attributes of a lower file or directory are not changed through a description either. */
static int attributes_of_descriptions(void) {
    struct stat st;
    struct timespec times[2] = {{1, 0}, {1, 0}};
    const char *paths[] = {"/etc/layer-lower", "/plain"};
    for (int i = 0; i < 2; i++) {
        int fd = open(paths[i], O_RDONLY);
        LP_CHECK(fd >= 0);
        LP_CHECK(FAILS(fchmod(fd, 0777), EROFS));
        LP_CHECK(FAILS(fchown(fd, 1, 1), EROFS));
        LP_CHECK(FAILS(futimens(fd, times), EROFS));
        close(fd);
    }
    LP_CHECK(stat("/etc/layer-lower", &st) == 0 && (st.st_mode & 07777) == 0644 && st.st_uid == 0);
    LP_CHECK(stat("/etc/layer-own", &st) == 0 && (st.st_mode & 07777) == 0640 && st.st_uid == 1000);
    return 0;
}

/* A child that inherited the descriptions of a lower and a layer file: the role `dev-child` after an
 * exec (the mark of the lower one crosses it, the layer one's does not: the departure). */
static int dev_child(char **argv) {
    struct stat low, up;
    if (fstat(atoi(argv[2]), &low) != 0 || fstat(atoi(argv[3]), &up) != 0) return 2;
    if (low.st_dev != LAYERED_DEVICE) return 3;
    if (up.st_dev != DATA_DEVICE) return 4;
    return 0;
}

static int device_across_fork_and_exec(void) {
    struct stat st;
    int low = open("/etc/layer-lower", O_RDONLY);
    int up = open("/etc/layer-own", O_RDONLY);
    int fork_only = open("/etc/layer-note", O_RDONLY | O_CLOFORK);
    LP_CHECK(low >= 0 && up >= 0 && fork_only >= 0);
    pid_t pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        if (fstat(low, &st) != 0 || st.st_dev != LAYERED_DEVICE) _exit(1);
        if (fstat(up, &st) != 0 || st.st_dev != LAYERED_DEVICE) _exit(2);
        /* O_CLOFORK of the pass is kept: the description is not in the child. */
        if (!FAILS(fstat(fork_only, &st), EBADF)) _exit(3);
        _exit(0);
    }
    LP_CHECK(wait_ok(pid) == 0);
    LP_CHECK(fstat(fork_only, &st) == 0);
    pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        char a[16], b[16];
        snprintf(a, sizeof a, "%d", low);
        snprintf(b, sizeof b, "%d", up);
        char *argv[] = {"layer-posix", "dev-child", a, b, NULL};
        execv("/bin/layer-posix", argv);
        _exit(99);
    }
    LP_CHECK(wait_ok(pid) == 0);
    close(low);
    close(up);
    close(fork_only);
    return 0;
}

/* The role `nopath-child`: a description of the service that crossed an exec has no path. */
static int nopath_child(char **argv) {
    int fd = atoi(argv[2]);
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode)) return 2;
    if (!FAILS(openat(fd, "layer-own", O_RDONLY), EOPNOTSUPP)) return 3;
    if (!FAILS(fchdir(fd), EOPNOTSUPP)) return 4;
    DIR *d = fdopendir(fd);
    struct names l;
    if (d == NULL || collect(d, &l) != 0 || !etc_list_is_right(&l)) return 5;
    return 0;
}

static int no_path_after_exec(void) {
    int fd = open("/etc", O_RDONLY | O_DIRECTORY);
    LP_CHECK(fd >= 0);
    pid_t pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        char a[16];
        snprintf(a, sizeof a, "%d", fd);
        char *argv[] = {"layer-posix", "nopath-child", a, NULL};
        execv("/bin/layer-posix", argv);
        _exit(99);
    }
    LP_CHECK(wait_ok(pid) == 0);
    close(fd);
    return 0;
}

/* ---- the session in the slot ---- */

/* The listener of a forged layer service: the count of the requests it got. */
static void *forged_listener(void *unused) {
    (void)unused;
    return (void *)(unsigned long)stafeto_probe_loader_listen();
}

/* Starts `path` in the role `role` with a channel of the probe's own in the Layer place (mode 9),
 * served here as a forged service. Its exit status goes to `*status`, the requests the forged
 * service got to `*requests`. The probe holds a description of the service, so that the child has a
 * session of its own to be given. */
static int forged_run(const char *path, const char *role, int *status, unsigned *requests) {
    pthread_t listener;
    void *count = NULL;
    char fdtext[16];
    int held = open("/etc", O_RDONLY | O_DIRECTORY);
    if (held < 0) return -1;
    snprintf(fdtext, sizeof fdtext, "%d", held);
    char *argv[] = {"layer-posix", (char *)role, fdtext, NULL};
    pid_t pid = 0;
    if (stafeto_probe_loader_start(9) != 0) return -1;
    if (pthread_create(&listener, NULL, forged_listener, NULL) != 0) return -1;
    if (posix_spawn(&pid, path, NULL, NULL, argv, environ) != 0) return -1;
    if (waitpid(pid, status, 0) != pid) return -1;
    if (stafeto_probe_loader_stop() != 0) return -1;
    if (pthread_join(listener, &count) != 0) return -1;
    *requests = (unsigned)(unsigned long)count;
    close(held);
    return 0;
}

/* The role `forged`: a program that is not set-ID has the forged channel in the place, which
 * answers nothing the names need. */
static int forged_role(void) {
    if (lp_session() != 1) return 2;
    if (open("/etc/layer-lower", O_RDONLY) >= 0) return 3;
    return 0;
}

/* The role `setid`: a set-ID program has the service's session of its own in the place of the
 * forged one, and reads. */
static int setid_role(void) {
    char buf[64];
    if (read_file("/etc/layer-lower", buf, sizeof buf) != 13) return 2;
    if (strcmp(buf, "lower of etc\n") != 0) return 3;
    return 0;
}

/* The role `genuine`: a set-ID program that got the parent's genuine session keeps it with the
 * description the parent holds, and the session is bound to the program's own identity: the
 * effective user 1000 is refused what the superuser parent reads. */
static int genuine_role(char **argv) {
    struct names l;
    int fd = atoi(argv[2]);
    DIR *d = fdopendir(fd);
    if (d == NULL || collect(d, &l) != 0 || !etc_list_is_right(&l)) return 2;
    if (!FAILS(open("/etc/layer-secret", O_RDONLY), EACCES)) return 3;
    if (!has_bytes("/etc/layer-world", "for everyone\n")) return 4;
    if (geteuid() != 1000 || getuid() != 0) return 5;
    return 0;
}

static int slot_checks(void) {
    int status = 0;
    unsigned requests = 0;
    /* A program that is not set-ID takes the forged channel and asks it. */
    LP_CHECK(forged_run("/bin/layer-posix", "forged", &status, &requests) == 0);
    LP_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    LP_CHECK(requests != 0);
    /* A set-ID program is given a new session of the service, and the forgery gets no request. */
    LP_CHECK(forged_run("/bin/layer-posix-suid", "setid", &status, &requests) == 0);
    LP_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    LP_CHECK(requests == 0);
    /* The parent's own session stands. */
    LP_CHECK(has_bytes("/etc/layer-lower", "lower of etc\n"));
    return 0;
}

static int setid_keeps_the_genuine_session(void) {
    char fdtext[16];
    int fd = open("/etc", O_RDONLY | O_DIRECTORY);
    LP_CHECK(fd >= 0);
    snprintf(fdtext, sizeof fdtext, "%d", fd);
    char *argv[] = {"layer-posix", "genuine", fdtext, NULL};
    pid_t pid = 0;
    LP_CHECK(posix_spawn(&pid, "/bin/layer-posix-suid", NULL, NULL, argv, environ) == 0);
    int code = wait_ok(pid);
    if (code != 0) printf("layer-posix: the set-ID program ended with %d\n", code);
    LP_CHECK(code == 0);
    LP_CHECK(has_bytes("/etc/layer-secret", "secret\n"));
    close(fd);
    return 0;
}

/* ---- a lock file below /var/lock and /var/run reaches the locks of the RAM file service ---- */

/* The lower set has /var/lock and /var/run, links to /run, a pass-through name: the shell images
 * have the same two links. A file made below them is a file of the RAM file service, which has
 * flock. */
static int locks_below_var(void) {
    static const char *const names[] = {"/var/lock/lp-lock", "/var/run/lp-lock"};
    char buf[16];
    /* /run is made by the check of the pass-through names, which runs first. */
    LP_CHECK(readlink("/var/lock", buf, sizeof buf) == 4 && memcmp(buf, "/run", 4) == 0);
    for (int i = 0; i < 2; i++) {
        int a = open(names[i], O_CREAT | O_RDWR, 0644);
        int b = open(names[i], O_RDWR);
        LP_CHECK(a >= 0 && b >= 0);
        LP_CHECK(flock(a, LOCK_EX | LOCK_NB) == 0);
        LP_CHECK(FAILS(flock(b, LOCK_EX | LOCK_NB), EWOULDBLOCK));
        LP_CHECK(flock(a, LOCK_UN) == 0 && flock(b, LOCK_EX | LOCK_NB) == 0);
        LP_CHECK(close(a) == 0 && close(b) == 0);
    }
    LP_CHECK(unlink("/run/lp-lock") == 0);
    return 0;
}

/* ---- a lower link leads through the merged view ---- */

/* The lower set has /lowlink (to `lower`) and /lower/ln (to `keep`). The RAM file service answers
 * the expansion of a link with a redirect that routes by the path, so the layer service decides
 * what the target is: the name the layer deletes is gone and the one it shadows is the layer's. */
static int lower_links(void) {
    struct stat st;
    char buf[64];
    LP_CHECK(lstat("/lower/ln", &st) == 0 && S_ISLNK(st.st_mode) && st.st_dev == LAYERED_DEVICE);
    LP_CHECK(readlink("/lower/ln", buf, sizeof buf) == 4 && memcmp(buf, "keep", 4) == 0);
    LP_CHECK(has_bytes("/lower/ln", "lower keep\n"));
    LP_CHECK(stat("/lower/ln", &st) == 0 && S_ISREG(st.st_mode) && st.st_dev == LAYERED_DEVICE);
    LP_CHECK(lstat("/lowlink", &st) == 0 && S_ISLNK(st.st_mode));
    LP_CHECK(has_bytes("/lowlink/keep", "lower keep\n"));
    LP_CHECK(has_bytes("/lowlink/shadowed", "upper shadow\n"));
    LP_CHECK(FAILS(open("/lowlink/hidden", O_RDONLY), ENOENT));
    LP_CHECK(stat("/lowlink", &st) == 0 && S_ISDIR(st.st_mode));
    DIR *d = opendir("/lowlink");
    LP_CHECK(d != NULL);
    struct names l;
    LP_CHECK(collect(d, &l) == 0 && occurrences(&l, "keep") == 1 && occurrences(&l, "hidden") == 0);
    LP_CHECK(closedir(d) == 0);
    char path[PATH_MAX];
    LP_CHECK(realpath("/lowlink/keep", path) != NULL && strcmp(path, "/lower/keep") == 0);
    /* A program of the lower set that a link names is run through its canonical path. */
    LP_CHECK(chdir("/lowlink") == 0 && getcwd(path, sizeof path) != NULL && strcmp(path, "/lower") == 0);
    LP_CHECK(chdir("/") == 0);
    return 0;
}

/* ---- the write phase: the changes of names on the layer (the role "write") ---- */

#define SLASH_PROBE "layer-posix"
#include "../posix-data/slash.h"

/* The layer of the user, a lower file of the root and the two services it passes on to. */
static int refused_slashes_change_nothing(void) {
    int failed = slash_refusals("/etc/w-slash") != 0;
    slash_failures = 0;
    slash_of_a_file("/etc/layer-lower", "lower of etc\n");
    failed |= slash_failures != 0;
    failed |= slash_refusals("/data/w-slash") != 0;
    failed |= slash_refusals("/tmp/w-slash") != 0;
    LP_CHECK(!failed);
    return 0;
}

#define WRITE_BYTES "written through the layer\n"

static int put_file(const char *path, const char *bytes, mode_t mode) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode);
    if (fd < 0) return -1;
    size_t n = strlen(bytes);
    if (write(fd, bytes, n) != (ssize_t)n) {
        close(fd);
        return -1;
    }
    return close(fd);
}

static int exists(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0;
}

/* Whether `name` is listed in the directory `dir`, `times` times. */
static int listed(const char *dir, const char *name, int times) {
    struct names l;
    DIR *d = opendir(dir);
    if (d == NULL) return 0;
    int ok = collect(d, &l) == 0 && occurrences(&l, name) == times;
    closedir(d);
    return ok;
}

static int created_file(void) {
    struct stat st, fst;
    int fd = open("/etc/w-new", O_CREAT | O_EXCL | O_RDWR, 0640);
    LP_CHECK(fd >= 0);
    LP_CHECK(write(fd, WRITE_BYTES, strlen(WRITE_BYTES)) == (ssize_t)strlen(WRITE_BYTES));
    LP_CHECK(lseek(fd, 0, SEEK_SET) == 0);
    LP_CHECK(fd_has_bytes(fd, WRITE_BYTES));
    LP_CHECK(fstat(fd, &fst) == 0 && close(fd) == 0);
    LP_CHECK(stat("/etc/w-new", &st) == 0);
    LP_CHECK(S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0640 && st.st_uid == 0);
    LP_CHECK(st.st_size == (off_t)strlen(WRITE_BYTES));
    /* The number is the layer's (bit 62), and the device is the root's, from the path and from the
     * description. */
    LP_CHECK(st.st_dev == LAYERED_DEVICE && fst.st_dev == LAYERED_DEVICE && st.st_ino == fst.st_ino);
    LP_CHECK((st.st_ino >> 62) == 1);
    LP_CHECK(has_bytes("/etc/w-new", WRITE_BYTES));
    LP_CHECK(listed("/etc", "w-new", 1));
    LP_CHECK(FAILS(open("/etc/w-new", O_CREAT | O_EXCL | O_WRONLY, 0600), EEXIST));
    fd = open("/etc/w-new", O_CREAT | O_RDONLY, 0600);
    LP_CHECK(fd >= 0 && fd_has_bytes(fd, WRITE_BYTES) && close(fd) == 0);
    LP_CHECK((stat("/etc/w-new", &st) == 0) && (st.st_mode & 07777) == 0640);
    /* In a directory of the lower set alone: the layer makes the directory first. */
    LP_CHECK(put_file("/plain/w-new", "p\n", 0644) == 0);
    LP_CHECK(stat("/plain", &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0755);
    LP_CHECK(listed("/plain", "a", 1) && listed("/plain", "w-new", 1) && listed("/plain", "c", 1));
    LP_CHECK(has_bytes("/plain/a", "a\n") && has_bytes("/plain/w-new", "p\n"));
    /* A directory made in a directory of the layer that also has lower names. */
    LP_CHECK(mkdir("/many/w-a", 0755) == 0 && put_file("/many/w-a/f", "deep\n", 0600) == 0);
    LP_CHECK(has_bytes("/many/w-a/f", "deep\n"));
    return 0;
}

static int rewritten_file(void) {
    struct stat st;
    struct timespec times[2] = {{1, 0}, {2, 0}};
    LP_CHECK(put_file("/etc/layer-own", "short\n", 0600) == 0);
    LP_CHECK(has_bytes("/etc/layer-own", "short\n"));
    /* The mode a file has is the file's: the one it had stays. */
    LP_CHECK(stat("/etc/layer-own", &st) == 0 && (st.st_mode & 07777) == 0640 && st.st_uid == 1000);
    int fd = open("/etc/layer-own", O_WRONLY | O_APPEND);
    LP_CHECK(fd >= 0 && write(fd, "more\n", 5) == 5 && close(fd) == 0);
    LP_CHECK(has_bytes("/etc/layer-own", "short\nmore\n"));
    LP_CHECK(truncate("/etc/layer-own", 3) == 0);
    LP_CHECK(stat("/etc/layer-own", &st) == 0 && st.st_size == 3 && has_bytes("/etc/layer-own", "sho"));
    /* The attributes of a file of the layer: by the path and by the description. */
    LP_CHECK(chmod("/etc/layer-own", 0600) == 0);
    LP_CHECK(stat("/etc/layer-own", &st) == 0 && (st.st_mode & 07777) == 0600);
    fd = open("/etc/layer-own", O_RDWR);
    LP_CHECK(fd >= 0 && fchmod(fd, 0640) == 0 && fchown(fd, 1000, 1000) == 0 && futimens(fd, times) == 0);
    LP_CHECK(fstat(fd, &st) == 0 && (st.st_mode & 07777) == 0640 && st.st_mtime == 2 && close(fd) == 0);
    LP_CHECK(chown("/etc/layer-own", 1000, 100) == 0);
    LP_CHECK(utimensat(AT_FDCWD, "/etc/layer-own", times, 0) == 0);
    LP_CHECK(stat("/etc/layer-own", &st) == 0 && st.st_gid == 100 && st.st_mtime == 2 && st.st_uid == 1000);
    LP_CHECK(chown("/etc/layer-own", 1000, 1000) == 0);
    return 0;
}

static int directories(void) {
    struct stat st;
    LP_CHECK(mkdir("/etc/w-dir", 0750) == 0);
    LP_CHECK(stat("/etc/w-dir", &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0750);
    LP_CHECK(st.st_uid == 0 && st.st_dev == LAYERED_DEVICE && listed("/etc", "w-dir", 1));
    LP_CHECK(FAILS(mkdir("/etc/w-dir", 0755), EEXIST) && FAILS(mkdir("/plain", 0755), EEXIST));
    LP_CHECK(FAILS(mkdir("/etc/layer-lower", 0755), EEXIST) && FAILS(mkdir("/", 0755), EEXIST));
    LP_CHECK(FAILS(mkdir("/etc/layer-lower/x", 0755), ENOTDIR) && FAILS(mkdir("/nowhere/x", 0755), ENOENT));
    LP_CHECK(put_file("/etc/w-dir/f", "f\n", 0644) == 0);
    LP_CHECK(FAILS(rmdir("/etc/w-dir"), ENOTEMPTY));
    LP_CHECK(FAILS(rmdir("/etc/layer-world"), ENOTDIR) && FAILS(rmdir("/etc/none"), ENOENT));
    LP_CHECK(unlink("/etc/w-dir/f") == 0 && rmdir("/etc/w-dir") == 0);
    LP_CHECK(FAILS(stat("/etc/w-dir", &st), ENOENT) && listed("/etc", "w-dir", 0));
    /* A directory of the lower set alone is copied up with its own mode, then holds the new one. */
    LP_CHECK(mkdir("/lowpriv/sub", 0755) == 0);
    LP_CHECK(stat("/lowpriv", &st) == 0 && (st.st_mode & 07777) == 0700);
    LP_CHECK(listed("/lowpriv", "f", 1) && listed("/lowpriv", "sub", 1));
    return 0;
}

static int deletions(void) {
    struct stat st;
    /* A name of the layer alone. */
    LP_CHECK(unlink("/etc/layer-note") == 0);
    LP_CHECK(FAILS(stat("/etc/layer-note", &st), ENOENT) && FAILS(open("/etc/layer-note", O_RDONLY), ENOENT));
    LP_CHECK(listed("/etc", "layer-note", 0));
    /* A name of the lower set: a mark of deletion, so it is gone and not listed. */
    LP_CHECK(unlink("/etc/layer-lower") == 0);
    LP_CHECK(FAILS(stat("/etc/layer-lower", &st), ENOENT) && FAILS(open("/etc/layer-lower", O_RDONLY), ENOENT));
    LP_CHECK(FAILS(access("/etc/layer-lower", F_OK), ENOENT) && listed("/etc", "layer-lower", 0));
    LP_CHECK(unlink("/lower/keep") == 0 && FAILS(open("/lower/keep", O_RDONLY), ENOENT));
    LP_CHECK(listed("/lower", "keep", 0) && listed("/lower", "shadowed", 1));
    /* A file of the layer over a lower name: both go. */
    LP_CHECK(unlink("/lower/shadowed") == 0 && FAILS(open("/lower/shadowed", O_RDONLY), ENOENT));
    LP_CHECK(listed("/lower", "shadowed", 0));
    /* The marks are no names. */
    LP_CHECK(listed("/etc", ".wh.layer-lower", 0) && FAILS(stat("/etc/.wh.layer-lower", &st), ENOENT));
    LP_CHECK(FAILS(unlink("/etc/layer-lower"), ENOENT) && FAILS(unlink("/etc/never"), ENOENT));
    LP_CHECK(FAILS(unlink("/etc"), EPERM) && FAILS(unlink("/plain"), EPERM));
    /* The name made again is a new file, with the mark out of the way. */
    LP_CHECK(put_file("/etc/layer-lower", "recreated\n", 0644) == 0);
    LP_CHECK(has_bytes("/etc/layer-lower", "recreated\n") && listed("/etc", "layer-lower", 1));
    return 0;
}

static int removed_directories(void) {
    struct stat st;
    struct names l;
    LP_CHECK(unlink("/plain/w-new") == 0);
    LP_CHECK(FAILS(rmdir("/plain"), ENOTEMPTY) && FAILS(rmdir("/lowdir"), ENOTEMPTY));
    LP_CHECK(unlink("/plain/a") == 0 && unlink("/plain/b") == 0 && unlink("/plain/c") == 0);
    LP_CHECK(rmdir("/plain") == 0);
    LP_CHECK(FAILS(stat("/plain", &st), ENOENT) && FAILS(open("/plain/a", O_RDONLY), ENOENT));
    LP_CHECK(listed("/", "plain", 0));
    /* A directory made over it is opaque: nothing of the lower one shows through. */
    LP_CHECK(mkdir("/plain", 0711) == 0);
    LP_CHECK(stat("/plain", &st) == 0 && (st.st_mode & 07777) == 0711);
    DIR *d = opendir("/plain");
    LP_CHECK(d != NULL && collect(d, &l) == 0 && l.count == 2 && closedir(d) == 0);
    LP_CHECK(FAILS(open("/plain/a", O_RDONLY), ENOENT));
    LP_CHECK(put_file("/plain/x", "x\n", 0644) == 0 && listed("/plain", "x", 1) && listed("/plain", "a", 0));
    return 0;
}

static int opaque_directory_stays_removed(void) {
    struct stat st;
    /* /lowdir is a directory of the layer over a lower one (opaque): removing it must not bring the
     * lower one back, and nor must moving it. */
    LP_CHECK(unlink("/lowdir/u1") == 0 && rmdir("/lowdir") == 0);
    LP_CHECK(FAILS(stat("/lowdir", &st), ENOENT) && FAILS(open("/lowdir/l1", O_RDONLY), ENOENT));
    LP_CHECK(mkdir("/lowdir", 0755) == 0 && listed("/lowdir", "l1", 0));
    LP_CHECK(rmdir("/lowdir") == 0);
    LP_CHECK(FAILS(stat("/lowdir", &st), ENOENT) && FAILS(open("/lowdir/l2", O_RDONLY), ENOENT));
    LP_CHECK(listed("/", "lowdir", 0));
    LP_CHECK(mkdir("/lowdir", 0755) == 0 && put_file("/lowdir/n", "n\n", 0644) == 0);
    LP_CHECK(rename("/lowdir", "/lowdir2") == 0);
    LP_CHECK(FAILS(stat("/lowdir", &st), ENOENT) && FAILS(open("/lowdir/l1", O_RDONLY), ENOENT));
    LP_CHECK(has_bytes("/lowdir2/n", "n\n") && listed("/lowdir2", "l1", 0) && listed("/lowdir2", "n", 1));
    /* A directory moved onto an opaque one over a lower directory is opaque too. */
    LP_CHECK(mkdir("/lowdir", 0755) == 0 && mkdir("/lowsrc", 0755) == 0 && put_file("/lowsrc/s", "s\n", 0644) == 0);
    LP_CHECK(rename("/lowsrc", "/lowdir") == 0);
    LP_CHECK(listed("/lowdir", "s", 1) && listed("/lowdir", "l1", 0));
    return 0;
}

static int renames(void) {
    struct stat before, st;
    char buf[64];
    LP_CHECK(stat("/etc/w-new", &before) == 0);
    LP_CHECK(rename("/etc/w-new", "/etc/w-moved") == 0);
    LP_CHECK(FAILS(stat("/etc/w-new", &st), ENOENT) && has_bytes("/etc/w-moved", WRITE_BYTES));
    LP_CHECK(stat("/etc/w-moved", &st) == 0 && st.st_ino == before.st_ino && (st.st_mode & 07777) == 0640);
    LP_CHECK(listed("/etc", "w-new", 0) && listed("/etc", "w-moved", 1));
    /* A directory with what is in it, open while it moves. */
    LP_CHECK(mkdir("/etc/w-d1", 0755) == 0 && put_file("/etc/w-d1/f", "d1f\n", 0644) == 0);
    LP_CHECK(mkdir("/etc/w-d1/sub", 0755) == 0 && put_file("/etc/w-d1/sub/g", "g\n", 0644) == 0);
    DIR *d = opendir("/etc/w-d1");
    LP_CHECK(d != NULL);
    LP_CHECK(rename("/etc/w-d1", "/etc/w-d2") == 0);
    LP_CHECK(FAILS(stat("/etc/w-d1", &st), ENOENT) && has_bytes("/etc/w-d2/sub/g", "g\n"));
    struct names l;
    LP_CHECK(collect(d, &l) == 0 && occurrences(&l, "f") == 1 && occurrences(&l, "sub") == 1);
    LP_CHECK(closedir(d) == 0);
    /* Into another directory, and over an existing file. */
    LP_CHECK(rename("/etc/w-d2/f", "/many/w-f") == 0 && has_bytes("/many/w-f", "d1f\n"));
    LP_CHECK(put_file("/etc/w-over", "over\n", 0600) == 0);
    LP_CHECK(rename("/etc/w-moved", "/etc/w-over") == 0 && has_bytes("/etc/w-over", WRITE_BYTES));
    /* A name of the layer that shadows a lower one: the lower one stays hidden. */
    LP_CHECK(rename("/etc/layer-lower", "/etc/w-ll") == 0);
    LP_CHECK(FAILS(stat("/etc/layer-lower", &st), ENOENT) && has_bytes("/etc/w-ll", "recreated\n"));
    LP_CHECK(listed("/etc", "layer-lower", 0) && listed("/etc", "w-ll", 1));
    /* What it refuses. */
    LP_CHECK(FAILS(rename("/lowpriv", "/lowpriv2"), EXDEV) && FAILS(rename("/lower", "/lower2"), EXDEV));
    LP_CHECK(FAILS(rename("/etc/w-over", "/tmp/w-over"), EXDEV) && FAILS(rename("/tmp", "/etc/w-tmp-dir"), EXDEV));
    LP_CHECK(FAILS(rename("/etc/never", "/etc/x"), ENOENT));
    LP_CHECK(FAILS(rename("/etc/w-d2", "/etc/w-d2/sub/x"), EINVAL));
    LP_CHECK(FAILS(rename("/etc/w-over", "/etc/w-d2"), EISDIR) && FAILS(rename("/etc/w-d2", "/etc/w-over"), ENOTDIR));
    LP_CHECK(mkdir("/etc/w-full", 0755) == 0 && put_file("/etc/w-full/x", "x\n", 0644) == 0);
    LP_CHECK(FAILS(rename("/etc/w-d2/sub", "/etc/w-full"), ENOTEMPTY));
    LP_CHECK(unlink("/etc/w-full/x") == 0 && rename("/etc/w-d2/sub", "/etc/w-full") == 0);
    LP_CHECK(has_bytes("/etc/w-full/g", "g\n"));
    (void)buf;
    return 0;
}

static int symbolic_links(void) {
    struct stat st;
    char buf[64];
    LP_CHECK(symlink("layer-world", "/etc/w-link") == 0);
    LP_CHECK(readlink("/etc/w-link", buf, sizeof buf) == 11 && memcmp(buf, "layer-world", 11) == 0);
    LP_CHECK(lstat("/etc/w-link", &st) == 0 && S_ISLNK(st.st_mode) && st.st_size == 11 && st.st_dev == LAYERED_DEVICE);
    LP_CHECK(stat("/etc/w-link", &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 13);
    LP_CHECK(has_bytes("/etc/w-link", "for everyone\n"));
    struct names l;
    DIR *d = opendir("/etc");
    LP_CHECK(d != NULL && collect(d, &l) == 0 && type_of(&l, "w-link") == DT_LNK && closedir(d) == 0);
    LP_CHECK(FAILS(symlink("x", "/etc/w-link"), EEXIST) && FAILS(symlink("x", "/etc/layer-world"), EEXIST));
    LP_CHECK(FAILS(readlink("/etc/layer-world", buf, sizeof buf), EINVAL));
    LP_CHECK(FAILS(open("/etc/w-link", O_RDONLY | O_NOFOLLOW), ELOOP));
    /* A link to a directory, in the root: a path through it, the canonical path, chdir. */
    LP_CHECK(symlink("/etc", "/w-dlink") == 0);
    LP_CHECK(has_bytes("/w-dlink/layer-world", "for everyone\n") && stat("/w-dlink", &st) == 0 && S_ISDIR(st.st_mode));
    char path[PATH_MAX];
    LP_CHECK(realpath("/w-dlink/layer-world", path) != NULL && strcmp(path, "/etc/layer-world") == 0);
    LP_CHECK(chdir("/w-dlink") == 0 && getcwd(path, sizeof path) != NULL && strcmp(path, "/etc") == 0);
    LP_CHECK(has_bytes("layer-world", "for everyone\n") && chdir("/") == 0);
    /* The changes through it are the changes of the directory it names. */
    LP_CHECK(mkdir("/w-dlink/w-via", 0755) == 0 && stat("/etc/w-via", &st) == 0 && S_ISDIR(st.st_mode));
    LP_CHECK(put_file("/w-dlink/w-via/f", "via\n", 0644) == 0 && has_bytes("/etc/w-via/f", "via\n"));
    LP_CHECK(rename("/w-dlink/w-via", "/etc/w-via2") == 0 && has_bytes("/etc/w-via2/f", "via\n"));
    LP_CHECK(unlink("/w-dlink/w-via2/f") == 0 && rmdir("/w-dlink/w-via2") == 0);
    /* A link with a `..`, to a name of the lower set that the layer changed, and to a name of the
     * lower set the layer did not. */
    LP_CHECK(symlink("../etc/layer-world", "/lower/w-rel") == 0);
    LP_CHECK(has_bytes("/lower/w-rel", "for everyone\n"));
    LP_CHECK(symlink("/etc/w-ll", "/many/w-ll") == 0 && has_bytes("/many/w-ll", "recreated\n"));
    /* A link to a pass-through name: what is written through it is the service's. */
    LP_CHECK(symlink("/tmp", "/etc/w-tmp") == 0);
    LP_CHECK(put_file("/etc/w-tmp/w-t", "tmp via link\n", 0644) == 0 && has_bytes("/tmp/w-t", "tmp via link\n"));
    LP_CHECK(unlink("/etc/w-tmp/w-t") == 0 && FAILS(stat("/tmp/w-t", &st), ENOENT));
    LP_CHECK(unlink("/etc/w-tmp") == 0);
    /* A loop. */
    LP_CHECK(symlink("w-b", "/etc/w-a") == 0 && symlink("w-a", "/etc/w-b") == 0);
    LP_CHECK(FAILS(open("/etc/w-a", O_RDONLY), ELOOP) && FAILS(stat("/etc/w-a", &st), ELOOP));
    LP_CHECK(lstat("/etc/w-a", &st) == 0 && S_ISLNK(st.st_mode));
    LP_CHECK(unlink("/etc/w-a") == 0 && unlink("/etc/w-b") == 0);
    /* A link is removed, and the name it led to stays. */
    LP_CHECK(unlink("/etc/w-link") == 0 && FAILS(lstat("/etc/w-link", &st), ENOENT));
    LP_CHECK(has_bytes("/etc/layer-world", "for everyone\n"));
    /* A link made where a name of the lower set was deleted. */
    LP_CHECK(symlink("recreated-elsewhere", "/etc/layer-hidden") == 0);
    LP_CHECK(readlink("/etc/layer-hidden", buf, sizeof buf) == 19);
    LP_CHECK(unlink("/etc/layer-hidden") == 0 && FAILS(lstat("/etc/layer-hidden", &st), ENOENT));
    /* A change through a link of the lower set (to /lower): the directory is made canonical first. */
    LP_CHECK(mkdir("/lowlink/w-ld", 0755) == 0 && stat("/lower/w-ld", &st) == 0 && S_ISDIR(st.st_mode));
    LP_CHECK(put_file("/lowlink/w-ld/f", "ld\n", 0644) == 0 && has_bytes("/lower/w-ld/f", "ld\n"));
    LP_CHECK(rename("/lowlink/w-ld/f", "/lowlink/w-ld/g") == 0 && has_bytes("/lower/w-ld/g", "ld\n"));
    LP_CHECK(symlink("g", "/lowlink/w-ld/h") == 0 && has_bytes("/lower/w-ld/h", "ld\n"));
    LP_CHECK(unlink("/lowlink/w-ld/h") == 0 && unlink("/lowlink/w-ld/g") == 0 && rmdir("/lowlink/w-ld") == 0);
    LP_CHECK(FAILS(stat("/lower/w-ld", &st), ENOENT));
    return 0;
}

static int reserved_names_and_limits(void) {
    struct stat st;
    LP_CHECK(FAILS(link("/etc/layer-world", "/etc/w-hard"), EMLINK));
    LP_CHECK(symlink("/etc/layer-world", "/tmp/w-source") == 0);
    LP_CHECK(FAILS(linkat(AT_FDCWD, "/tmp/w-source", AT_FDCWD, "/tmp/w-hard", AT_SYMLINK_FOLLOW), EXDEV));
    LP_CHECK(FAILS(lstat("/tmp/w-hard", &st), ENOENT) && unlink("/tmp/w-source") == 0);
    LP_CHECK(FAILS(open("/etc/.wh.x", O_CREAT | O_WRONLY, 0644), EINVAL));
    LP_CHECK(FAILS(open("/etc/.wh..wh..opq", O_CREAT | O_WRONLY, 0644), EINVAL));
    LP_CHECK(FAILS(mkdir("/etc/.wh.x", 0755), EINVAL) && FAILS(symlink("x", "/etc/.wh.y"), EINVAL));
    LP_CHECK(FAILS(rename("/etc/layer-world", "/etc/.wh.z"), EINVAL) && FAILS(unlink("/etc/.wh.q"), EINVAL));
    LP_CHECK(FAILS(stat("/etc/.wh.layer-hidden", &st), ENOENT) && has_bytes("/etc/layer-world", "for everyone\n"));
    LP_CHECK(FAILS(mkfifo("/etc/w-fifo", 0644), EPERM));
    /* A name of 250 bytes is fine, and a path through two of them passes what the volume keeps. */
    char path[PATH_MAX];
    int n = snprintf(path, sizeof path, "/etc/");
    memset(path + n, 'a', 250);
    n += 250;
    path[n] = 0;
    LP_CHECK(mkdir(path, 0755) == 0);
    path[n] = '/';
    memset(path + n + 1, 'b', 250);
    path[n + 251] = 0;
    LP_CHECK(FAILS(mkdir(path, 0755), ENAMETOOLONG));
    LP_CHECK(FAILS(open(path, O_CREAT | O_WRONLY, 0644), ENAMETOOLONG));
    path[n] = 0;
    LP_CHECK(rmdir(path) == 0);
    return 0;
}

/* The rights of another user: `body` runs as user 1000, group 100, in a child that ends with the code
 * of the first thing that went wrong. */
static int as_user(int (*body)(void)) {
    pid_t pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        if (setgid(100) != 0 || setuid(1000) != 0) _exit(1);
        _exit(body());
    }
    int code = wait_ok(pid);
    if (code != 0) printf("layer-posix: the other user's child ended with %d\n", code);
    LP_CHECK(code == 0);
    return 0;
}

static int user_rights_body(void) {
    struct stat st;
    struct timespec times[2] = {{3, 0}, {3, 0}};
    /* /etc is 0755 of root: no name is made or removed there by user 1000. */
    if (!FAILS(open("/etc/w-user", O_CREAT | O_WRONLY, 0644), EACCES)) return 2;
    if (!FAILS(mkdir("/etc/w-userdir", 0755), EACCES)) return 3;
    if (!FAILS(unlink("/etc/layer-world"), EACCES)) return 4;
    if (!FAILS(symlink("x", "/etc/w-userlink"), EACCES)) return 5;
    /* A directory of the lower set that is closed to the user: the same. */
    if (!FAILS(open("/lowpriv/w-user", O_CREAT | O_WRONLY, 0644), EACCES)) return 6;
    /* A file that is another's: not written, not changed. */
    if (!FAILS(open("/etc/layer-world", O_WRONLY), EACCES)) return 7;
    if (!FAILS(chmod("/etc/layer-world", 0777), EPERM)) return 8;
    if (!FAILS(utimensat(AT_FDCWD, "/etc/layer-world", times, 0), EPERM)) return 9;
    /* The owner of a file may change it. */
    if (chmod("/etc/layer-own", 0600) != 0 || chmod("/etc/layer-own", 0640) != 0) return 10;
    int fd = open("/etc/layer-own", O_WRONLY | O_APPEND);
    if (fd < 0 || write(fd, "u", 1) != 1 || close(fd) != 0) return 11;
    /* A new name is the user's: owner, group and the mode with the mask. */
    if (open("/world/mine", O_CREAT | O_WRONLY, 0666) < 0) return 12;
    if (stat("/world/mine", &st) != 0 || st.st_uid != 1000 || st.st_gid != 100) return 13;
    if (mkdir("/world/udir", 0755) != 0 || rmdir("/world/udir") != 0) return 14;
    if (symlink("mine", "/world/ulink") != 0 || unlink("/world/ulink") != 0) return 15;
    if (rename("/world/mine", "/world/mine2") != 0 || unlink("/world/mine2") != 0) return 16;
    return 0;
}

static int rights_of_another_user_on_the_layer(void) {
    LP_CHECK(as_user(user_rights_body) == 0);
    /* The refusals changed nothing, and the user's file did not outlive its removal. */
    struct stat st;
    LP_CHECK(!exists("/etc/w-user") && !exists("/etc/w-userdir") && !exists("/lowpriv/w-user"));
    LP_CHECK(stat("/etc/layer-world", &st) == 0 && (st.st_mode & 07777) == 0644 && has_bytes("/etc/layer-world", "for everyone\n"));
    LP_CHECK(!exists("/world/mine") && !exists("/world/mine2"));
    return 0;
}

/* The sticky bit of /world (01777 of root): user 1000 removes and moves its own names only. */
static int sticky_body(void) {
    if (put_file("/world/own", "own\n", 0644) != 0) return 2;
    if (!FAILS(unlink("/world/rootfile"), EPERM)) return 3;
    if (!FAILS(rename("/world/rootfile", "/world/stolen"), EPERM)) return 4;
    if (!FAILS(rename("/world/own", "/world/rootfile"), EPERM)) return 5;
    if (!FAILS(rmdir("/world/rootdir"), EPERM)) return 6;
    if (!exists("/world/rootfile") || !exists("/world/rootdir")) return 7;
    if (unlink("/world/own") != 0) return 8;
    return 0;
}

static int a_sticky_directory_is_kept(void) {
    LP_CHECK(as_user(sticky_body) == 0);
    LP_CHECK(exists("/world/rootfile") && exists("/world/rootdir") && !exists("/world/stolen"));
    return 0;
}

static int the_lower_set_is_not_written(void) {
    struct stat st;
    struct timespec times[2] = {{1, 0}, {1, 0}};
    /* A program of the lower set is not copied up, so it is not written; the files are (`copy`). */
    LP_CHECK(FAILS(open("/bin/layer-posix", O_WRONLY), EROFS) && FAILS(open("/bin/layer-posix", O_RDONLY | O_TRUNC), EROFS));
    LP_CHECK(FAILS(truncate("/bin/layer-posix", 0), EROFS) && FAILS(chmod("/bin/layer-posix", 0600), EROFS));
    LP_CHECK(FAILS(chown("/bin/layer-posix", 1, 1), EROFS) && FAILS(utimensat(AT_FDCWD, "/bin/layer-posix", times, 0), EROFS));
    LP_CHECK(FAILS(link("/lowpriv/f", "/lowpriv/h"), EMLINK));
    /* The attributes of a description of a lower file are not changed through it (the path of the
     * description is not known to the layer, so no copy is made). */
    int fd = open("/lowpriv/f", O_RDONLY);
    LP_CHECK(fd >= 0 && FAILS(fchmod(fd, 0600), EROFS) && FAILS(fchown(fd, 1, 1), EROFS));
    LP_CHECK(close(fd) == 0);
    LP_CHECK(has_bytes("/lowpriv/f", "lower closed\n"));
    LP_CHECK(stat("/lowpriv/f", &st) == 0 && (st.st_mode & 07777) == 0644 && st.st_uid == 0);
    return 0;
}

static int closed_directory_body(void) {
    /* The mode set through the description of a directory of the layer is what the walk checks. */
    if (!FAILS(open("/world/w-fch/f", O_RDONLY), EACCES)) return 2;
    return 0;
}

static int mode_by_description_of_a_directory_of_the_layer(void) {
    struct stat st;
    LP_CHECK(mkdir("/world/w-fch", 0755) == 0);
    int fd = open("/world/w-fch/f", O_CREAT | O_WRONLY, 0644);
    LP_CHECK(fd >= 0 && close(fd) == 0);
    int dir = open("/world/w-fch", O_RDONLY | O_DIRECTORY);
    LP_CHECK(dir >= 0 && fchmod(dir, 0700) == 0);
    LP_CHECK(stat("/world/w-fch", &st) == 0 && (st.st_mode & 07777) == 0700);
    LP_CHECK(fstat(dir, &st) == 0 && (st.st_mode & 07777) == 0700);
    LP_CHECK(as_user(closed_directory_body) == 0);
    LP_CHECK(fchmod(dir, 0755) == 0 && open("/world/w-fch/f", O_RDONLY) >= 0);
    close(dir);
    LP_CHECK(unlink("/world/w-fch/f") == 0 && rmdir("/world/w-fch") == 0);
    return 0;
}

static int changes_against_descriptions(void) {
    struct stat st;
    char buf[16];
    int merged = open("/etc", O_RDONLY | O_DIRECTORY);
    int lower = open("/lowpriv", O_RDONLY | O_DIRECTORY);
    LP_CHECK(merged >= 0 && lower >= 0);
    int fd = openat(merged, "w-at", O_CREAT | O_WRONLY, 0644);
    LP_CHECK(fd >= 0 && write(fd, "at\n", 3) == 3 && close(fd) == 0);
    LP_CHECK(has_bytes("/etc/w-at", "at\n") && fstatat(merged, "w-at", &st, 0) == 0);
    LP_CHECK(mkdirat(merged, "w-atd", 0755) == 0 && unlinkat(merged, "w-atd", AT_REMOVEDIR) == 0);
    LP_CHECK(symlinkat("w-at", merged, "w-atl") == 0 && readlinkat(merged, "w-atl", buf, sizeof buf) == 4);
    LP_CHECK(unlinkat(merged, "w-atl", 0) == 0 && renameat(merged, "w-at", merged, "w-at2") == 0);
    LP_CHECK(fchmodat(merged, "w-at2", 0600, 0) == 0 && fstatat(merged, "w-at2", &st, 0) == 0 && (st.st_mode & 07777) == 0600);
    LP_CHECK(unlinkat(merged, "w-at2", 0) == 0);
    /* The attributes of a merged directory by its description are those of the directory. */
    struct timespec dt[2] = {{7, 0}, {8, 0}};
    LP_CHECK(fchmod(merged, 0755) == 0 && fchown(merged, 0, 0) == 0 && futimens(merged, dt) == 0);
    LP_CHECK(fstat(merged, &st) == 0 && (st.st_mode & 07777) == 0755 && st.st_mtime == 8);
    /* Against a directory of the lower set alone. */
    fd = openat(lower, "w-new2", O_CREAT | O_WRONLY, 0644);
    LP_CHECK(fd >= 0 && close(fd) == 0 && listed("/lowpriv", "w-new2", 1));
    LP_CHECK(FAILS(openat(lower, "../bin/layer-posix", O_WRONLY), EROFS));
    LP_CHECK(unlinkat(lower, "w-new2", 0) == 0);
    close(merged);
    close(lower);
    /* A path against a descriptor of a directory below /tmp, through a link into the root: the write
     * is the layer's own. */
    LP_CHECK(mkdir("/tmp/wd", 0755) == 0 && symlink("/etc", "/tmp/wd/l") == 0);
    int td = open("/tmp/wd", O_RDONLY | O_DIRECTORY);
    LP_CHECK(td >= 0);
    fd = openat(td, "l/w-fd", O_CREAT | O_WRONLY, 0644);
    LP_CHECK(fd >= 0 && close(fd) == 0 && stat("/etc/w-fd", &st) == 0 && st.st_dev == LAYERED_DEVICE);
    LP_CHECK(unlinkat(td, "l/w-fd", 0) == 0 && FAILS(stat("/etc/w-fd", &st), ENOENT));
    close(td);
    LP_CHECK(unlink("/tmp/wd/l") == 0 && rmdir("/tmp/wd") == 0);
    /* The last file: its number, which the second boot compares with the numbers it makes. */
    fd = open("/etc/w-marker", O_CREAT | O_RDWR, 0644);
    LP_CHECK(fd >= 0 && fstat(fd, &st) == 0);
    char text[32];
    int n = snprintf(text, sizeof text, "%llx\n", (unsigned long long)st.st_ino);
    LP_CHECK(write(fd, text, (size_t)n) == n && close(fd) == 0);
    return 0;
}

/* ---- the second boot: the names the write phase left (the role "reread") ---- */

static int the_names_made_are_kept(void) {
    struct stat st;
    LP_CHECK(has_bytes("/etc/w-over", WRITE_BYTES));
    LP_CHECK(stat("/etc/w-over", &st) == 0 && (st.st_mode & 07777) == 0640 && st.st_uid == 0);
    LP_CHECK(has_bytes("/etc/w-full/g", "g\n") && has_bytes("/many/w-f", "d1f\n"));
    LP_CHECK(has_bytes("/many/w-a/f", "deep\n") && has_bytes("/plain/x", "x\n"));
    /* "sho" of the truncation and the byte the other user appended. */
    LP_CHECK(has_bytes("/etc/layer-own", "shou") && stat("/etc/layer-own", &st) == 0);
    LP_CHECK(st.st_uid == 1000 && st.st_gid == 1000 && (st.st_mode & 07777) == 0640);
    LP_CHECK(stat("/etc/w-d2", &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0755);
    LP_CHECK(listed("/etc", "w-over", 1) && listed("/etc", "w-moved", 0) && listed("/etc", "w-new", 0));
    LP_CHECK(stat("/lowpriv", &st) == 0 && (st.st_mode & 07777) == 0700);
    LP_CHECK(listed("/lowpriv", "f", 1) && listed("/lowpriv", "sub", 1) && listed("/lowpriv", "w-new2", 0));
    LP_CHECK(has_bytes("/lowpriv/f", "lower closed\n"));
    return 0;
}

static int the_names_deleted_stay_deleted(void) {
    struct stat st;
    LP_CHECK(FAILS(stat("/etc/layer-note", &st), ENOENT) && FAILS(stat("/etc/layer-lower", &st), ENOENT));
    LP_CHECK(FAILS(open("/lower/keep", O_RDONLY), ENOENT) && FAILS(open("/lower/shadowed", O_RDONLY), ENOENT));
    LP_CHECK(FAILS(open("/etc/layer-hidden", O_RDONLY), ENOENT));
    LP_CHECK(listed("/etc", "layer-note", 0) && listed("/etc", "layer-lower", 0) && listed("/etc", "w-ll", 1));
    LP_CHECK(has_bytes("/etc/w-ll", "recreated\n"));
    LP_CHECK(listed("/lower", "keep", 0) && listed("/lower", "shadowed", 0) && listed("/lower", "hidden", 0));
    LP_CHECK(listed("/lower", "ln", 1) && listed("/lower", "w-rel", 1));
    LP_CHECK(listed("/etc", ".wh.layer-lower", 0) && listed("/etc", ".wh.layer-note", 0));
    LP_CHECK(FAILS(stat("/etc/w-d1", &st), ENOENT));
    return 0;
}

static int the_directory_made_over_a_removed_one_is_opaque(void) {
    struct stat st;
    struct names l;
    LP_CHECK(stat("/plain", &st) == 0 && (st.st_mode & 07777) == 0711);
    DIR *d = opendir("/plain");
    LP_CHECK(d != NULL && collect(d, &l) == 0 && occurrences(&l, "x") == 1 && l.count == 3 && closedir(d) == 0);
    LP_CHECK(FAILS(open("/plain/a", O_RDONLY), ENOENT) && FAILS(open("/plain/c", O_RDONLY), ENOENT));
    return 0;
}

static int the_links_are_kept(void) {
    char buf[64];
    struct stat st;
    LP_CHECK(readlink("/w-dlink", buf, sizeof buf) == 4 && memcmp(buf, "/etc", 4) == 0);
    LP_CHECK(lstat("/w-dlink", &st) == 0 && S_ISLNK(st.st_mode));
    LP_CHECK(has_bytes("/w-dlink/layer-world", "for everyone\n"));
    LP_CHECK(readlink("/lower/w-rel", buf, sizeof buf) == 18 && has_bytes("/lower/w-rel", "for everyone\n"));
    LP_CHECK(has_bytes("/many/w-ll", "recreated\n"));
    struct names l;
    DIR *d = opendir("/");
    LP_CHECK(d != NULL && collect(d, &l) == 0 && type_of(&l, "w-dlink") == DT_LNK && closedir(d) == 0);
    LP_CHECK(!exists("/etc/w-link") && !exists("/etc/w-a") && !exists("/etc/w-tmp"));
    return 0;
}

static int the_numbers_go_on_and_the_owners_are_kept(void) {
    struct stat st, mark;
    char text[32];
    LP_CHECK(read_file("/etc/w-marker", text, sizeof text) > 0);
    unsigned long long old = strtoull(text, NULL, 16);
    LP_CHECK(stat("/etc/w-marker", &mark) == 0 && (unsigned long long)mark.st_ino == old);
    LP_CHECK(put_file("/etc/w-after", "after\n", 0644) == 0);
    LP_CHECK(stat("/etc/w-after", &st) == 0 && (st.st_ino >> 62) == 1 && st.st_ino > old);
    LP_CHECK(stat("/etc/w-over", &st) == 0 && (unsigned long long)st.st_ino != old && (st.st_ino >> 62) == 1);
    LP_CHECK(stat("/world/rootfile", &st) == 0 && st.st_uid == 0 && exists("/world/rootdir"));
    LP_CHECK(unlink("/etc/w-after") == 0);
    return 0;
}

/* ---- the run ---- */

static int failures;

/* One way through a link to /proc/mounts, which begins with the line of the layered root. */
static int leads_to_the_mounts(const char *path) {
    char buf[PATH_MAX], head[8] = {0};
    struct stat st;
    int fd = open(path, O_RDONLY);
    LP_CHECK(fd >= 0 && read(fd, head, 7) == 7 && !memcmp(head, "overlay", 7) && close(fd) == 0);
    LP_CHECK(stat(path, &st) == 0 && S_ISREG(st.st_mode));
    LP_CHECK(lstat(path, &st) == 0 && S_ISLNK(st.st_mode));
    LP_CHECK(access(path, R_OK) == 0 && FAILS(access(path, W_OK), EROFS));
    LP_CHECK(readlink(path, buf, sizeof buf) == 12 && !memcmp(buf, "/proc/mounts", 12));
    LP_CHECK(realpath(path, buf) != NULL && !strcmp(buf, "/proc/mounts"));
    LP_CHECK(FAILS(open(path, O_RDONLY | O_NOFOLLOW), ELOOP));
    LP_CHECK(FAILS(open(path, O_WRONLY), EROFS));
    /* No file of /proc is a program. */
    pid_t child;
    char *argv[] = {"mtab", NULL};
    LP_CHECK(posix_spawn(&child, path, NULL, NULL, argv, NULL) == EACCES);
    LP_CHECK(FAILS(chmod(path, 0644), EROFS));
    return 0;
}

/* A symbolic link into /proc is followed (stafeto#1823): /etc/mtab of the lower set, and links of
 * the layer of the user and of /tmp. */
static int links_into_proc(void) {
    char pid[32], path[PATH_MAX];
    struct stat st;
    LP_CHECK(leads_to_the_mounts("/etc/mtab") == 0);
    int etc = open("/etc", O_RDONLY | O_DIRECTORY);
    int fd = openat(etc, "mtab", O_RDONLY);
    LP_CHECK(fd >= 0 && close(fd) == 0 && close(etc) == 0);
    FILE *table = setmntent("/etc/mtab", "r");
    LP_CHECK(table != NULL && getmntent(table) != NULL);
    endmntent(table);
    LP_CHECK(symlink("/proc/mounts", "/etc/w-mounts") == 0);
    LP_CHECK(leads_to_the_mounts("/etc/w-mounts") == 0 && unlink("/etc/w-mounts") == 0);
    LP_CHECK(symlink("/proc/mounts", "/tmp/w-mounts") == 0);
    LP_CHECK(leads_to_the_mounts("/tmp/w-mounts") == 0 && unlink("/tmp/w-mounts") == 0);
    snprintf(path, sizeof path, "/proc/%d", (int)getpid());
    snprintf(pid, sizeof pid, "%s", path);
    LP_CHECK(symlink(pid, "/etc/w-pid") == 0);
    LP_CHECK(stat("/etc/w-pid", &st) == 0 && S_ISDIR(st.st_mode));
    LP_CHECK(stat("/etc/w-pid/stat", &st) == 0 && S_ISREG(st.st_mode));
    fd = open("/etc/w-pid/status", O_RDONLY);
    LP_CHECK(fd >= 0 && close(fd) == 0);
    LP_CHECK(chdir("/etc/w-pid") == 0 && getcwd(path, sizeof path) != NULL && !strcmp(path, pid));
    LP_CHECK(chdir("/") == 0 && unlink("/etc/w-pid") == 0);
    return 0;
}

static void run_check(const char *name, int (*check)(void)) {
    int code = check();
    if (code == 0) {
        printf("layer-posix: %s ok\n", name);
    } else {
        printf("layer-posix: %s FAILED\n", name);
        failures++;
    }
}

/* The directory `/.layers` of the data volume is the layer service's: the superuser of a program
 * does not see it through /data either (the data file service answers as if it were not there),
 * so no layer is written past the index of the layer service. */
static int layers_directory_is_hidden(void) {
    struct stat st;
    LP_CHECK(FAILS(stat("/data/.layers", &st), ENOENT));
    LP_CHECK(FAILS(stat("/data/.layers/00", &st), ENOENT));
    LP_CHECK(FAILS(open("/data/.layers/COMPOSITION", O_RDONLY), ENOENT));
    LP_CHECK(FAILS(mkdir("/data/.layers/x", 0755), ENOENT));
    LP_CHECK(FAILS(unlink("/data/.layers/COMPOSITION"), ENOENT));
    LP_CHECK(FAILS(rename("/data/.layers/COMPOSITION", "/data/taken"), ENOENT));
    DIR *d = opendir("/data");
    LP_CHECK(d != NULL);
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        LP_CHECK(strcmp(e->d_name, ".layers") != 0);
    }
    closedir(d);
    return 0;
}

static int first(void) {
    /* The program has no session with the layer service until its first path call. */
    if (lp_session() != 0) {
        printf("layer-posix: the program started with a session\n");
        failures++;
    }
    run_check("a file of the layer of the user is read", upper_file);
    run_check("a lower file is read", lower_file);
    run_check("the room of the root is the data volume's", the_room_of_the_root_is_the_volumes);
    run_check("pathnames of 4000 bytes on the layered root", long_paths_on_the_layered_root);
    run_check("a short relative path with a long current directory", long_cwd_with_a_short_relative_path);
    run_check("the 32nd supplementary group counts on the layered root", group_32_of_the_layered_root);
    run_check("a name of the layer shadows the lower one", shadow_and_keep);
    run_check("the names the layer deletes are gone", deleted_names);
    run_check("stat of paths and the layered device", stat_of_paths);
    run_check("access and readlink", access_and_links);
    run_check("a merged directory is listed once", merged_listing);
    run_check("a lower directory is listed", lower_listing);
    run_check("a listing goes on over empty replies", listing_over_empty_replies);
    run_check("an opaque directory lists its own names", opaque_directory);
    run_check("paths against a merged directory", paths_against_a_merged_directory);
    run_check("paths against a lower directory", paths_against_a_lower_directory);
    run_check("the pass-through names are the services' own", pass_through_names);
    run_check("a path out of a pass-through directory is the root's", dotdot_out_of_tmp);
    run_check("a link below a pass-through directory is routed through the layer", link_below_a_pass_through_directory);
    run_check("chdir and fchdir", current_directory);
    run_check("realpath", real_paths);
    run_check("a forked child shares the directory description", fork_shares_the_description);
    run_check("a spawned program keeps the directory description", spawn_shares_the_description);
    run_check("an exec keeps the directory description", exec_keeps_the_description);
    run_check("programs of the layers", programs_of_the_layers);
    run_check("a forked child binds its own identity", fork_binds_its_own_identity);
    run_check("rights of another user", rights_of_another_user);
    run_check("writes to the lower set are refused", writes_to_the_lower_set_are_refused);
    run_check("the attributes of descriptions are kept", attributes_of_descriptions);
    run_check("a lower link leads through the merged view", lower_links);
    run_check("a lock file below /var/lock is locked", locks_below_var);
    run_check("descriptions keep the device across fork and exec", device_across_fork_and_exec);
    run_check("a description of the service has no path after exec", no_path_after_exec);
    run_check("a set-ID program is given the service's session", slot_checks);
    run_check("a set-ID program keeps the genuine session and binds it", setid_keeps_the_genuine_session);
    run_check("the directory of the layers is hidden from programs", layers_directory_is_hidden);
    run_check("a link into /proc is followed", links_into_proc);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: checks passed\n");
    return 0;
}

/* ---- the opens of files of the layer into places of the data file service ---- */

#define LIMIT_PATH "/etc/w-limit"
#define HELD_CAP 128

/* Opens `path` for reading until an open is refused: how many, and errno says why. */
static int hold_all_of(const char *path, int *fds) {
    int n = 0;
    while (n < HELD_CAP && (fds[n] = open(path, O_RDONLY | O_CLOEXEC)) >= 0) n++;
    return n;
}

static int hold_all(int *fds) { return hold_all_of(LIMIT_PATH, fds); }

static void drop_all(int *fds, int n) {
    while (n > 0) close(fds[--n]);
}

static int count_opens_of(const char *path) {
    int fds[HELD_CAP];
    int n = hold_all_of(path, fds);
    drop_all(fds, n);
    return n;
}

static int count_opens(void) { return count_opens_of(LIMIT_PATH); }

static int file_is_whole(void) {
    struct stat st;
    return stat(LIMIT_PATH, &st) == 0 && st.st_size == 5;
}

/* One user at its limit: a refused open leaves the file whole, and a place given back is taken
 * again, over and over. The limit is held until the parent says to go on. */
static int at_the_limit(uid_t user, int up, int go) {
    int fds[HELD_CAP];
    char byte = 0;
    if (setgid(user) != 0 || setuid(user) != 0) return 2;
    int n = hold_all(fds);
    int refused = errno;
    if (n < 16 || n == HELD_CAP || (refused != EMFILE && refused != ENFILE)) return 3;
    if (!FAILS(open(LIMIT_PATH, O_WRONLY | O_TRUNC), refused) || !file_is_whole()) return 4;
    for (int i = 0; i < 100; i++) {
        close(fds[n - 1]);
        if ((fds[n - 1] = open(LIMIT_PATH, O_RDONLY | O_CLOEXEC)) < 0) return 5;
        if (!FAILS(open(LIMIT_PATH, O_RDONLY), refused)) return 6;
    }
    for (int i = 0; i < n; i++)
        if (!fd_has_bytes(fds[i], "whole")) return 7;
    printf("layer-posix: user %d holds %d files of the layer, errno %d at the next\n", (int)user, n, refused);
    if (write(up, &byte, 1) != 1 || read(go, &byte, 1) != 1) return 8;
    drop_all(fds, n);
    return 0;
}

static int two_users_at_their_limits(void) {
    LP_CHECK(put_file(LIMIT_PATH, "whole", 0666) == 0 && chmod(LIMIT_PATH, 0666) == 0);
    int all = count_opens();
    int up[2], go[2];
    pid_t pid[2];
    char byte = 0;
    LP_CHECK(pipe(up) == 0 && pipe(go) == 0);
    for (int i = 0; i < 2; i++) {
        pid[i] = fork();
        LP_CHECK(pid[i] >= 0);
        if (pid[i] == 0) _exit(at_the_limit(1000 + (uid_t)i, up[1], go[0]));
        /* The next user starts once this one holds its limit. */
        LP_CHECK(read(up[0], &byte, 1) == 1);
    }
    LP_CHECK(write(go[1], "gg", 2) == 2);
    LP_CHECK(wait_ok(pid[0]) == 0 && wait_ok(pid[1]) == 0);
    LP_CHECK(close(up[0]) == 0 && close(up[1]) == 0 && close(go[0]) == 0 && close(go[1]) == 0);
    LP_CHECK(count_opens() == all && file_is_whole());
    /* A full table of descriptors is found out before a file is cut. */
    struct rlimit whole, few;
    int fds[HELD_CAP], n = 0;
    LP_CHECK(getrlimit(RLIMIT_NOFILE, &whole) == 0);
    few = whole;
    few.rlim_cur = 12;
    LP_CHECK(setrlimit(RLIMIT_NOFILE, &few) == 0);
    while (n < 12 && (fds[n] = dup(0)) >= 0) n++;
    LP_CHECK(FAILS(open(LIMIT_PATH, O_WRONLY | O_TRUNC), EMFILE));
    LP_CHECK(FAILS(open(LIMIT_PATH, O_RDONLY | O_TRUNC), EMFILE));
    drop_all(fds, n);
    LP_CHECK(setrlimit(RLIMIT_NOFILE, &whole) == 0 && file_is_whole());
    return 0;
}

/* A create and a cut of a lower file, refused at the limit, make no file and cut nothing (#1864). */
static int refused_opens_make_nothing(void) {
    struct stat st;
    int fds[HELD_CAP];
    int n = hold_all(fds);
    int refused = errno;
    /* The numbers are given back before any check, so that a failure here leaves the later
     * rows their own. */
    int made = FAILS(open("/etc/w-made", O_WRONLY | O_CREAT, 0644), refused) &&
               FAILS(stat("/etc/w-made", &st), ENOENT) &&
               FAILS(open("/etc/w-made", O_WRONLY | O_CREAT | O_EXCL, 0644), refused) &&
               FAILS(stat("/etc/w-made", &st), ENOENT);
    int cut = FAILS(open("/private/lower", O_WRONLY | O_TRUNC), refused);
    drop_all(fds, n);
    LP_CHECK(n >= 16 && n < HELD_CAP && (refused == EMFILE || refused == ENFILE));
    LP_CHECK(made);
    LP_CHECK(cut && has_bytes("/private/lower", "lower private\n"));
    int fd = open("/etc/w-made", O_WRONLY | O_CREAT | O_EXCL, 0644);
    LP_CHECK(fd >= 0 && close(fd) == 0 && unlink("/etc/w-made") == 0);
    return 0;
}

static sigjmp_buf out_of_open;
static volatile sig_atomic_t jumps, forked, in_child, forks;

static void jump_out(int sig) {
    (void)sig;
    jumps++;
    siglongjmp(out_of_open, 1);
}

/* The library calls the function set here once an open has recorded its empty place. */
void stafeto_probe_place_hook(void (*hook)(void));
void stafeto_probe_answered_hook(void (*hook)(void));
void stafeto_probe_closing_hook(void (*hook)(void));
void stafeto_probe_marking_hook(void (*hook)(void));
void stafeto_probe_interrupt_data(void);
uint64_t stafeto_probe_close_records(void);
/* A `close` that stands between its number and its CLOSE, so that the exec finds the openers
 * there (#1953). */
static void slow_close(void) {
    struct timespec pause = {0, 20000000};
    nanosleep(&pause, NULL);
}

/* The other ways out of a `close` between its number and its CLOSE (#1953): each must still close
 * the write end of a pipe, which its reader sees as the end. */
static volatile sig_atomic_t closing_now, closer_pid;
static sigjmp_buf out_of_close;

static int pipe_ended(int from) {
    char byte;
    struct timespec pause = {0, 10000000};
    if (fcntl(from, F_SETFL, O_NONBLOCK) != 0) return 0;
    for (int i = 0; i < 200; i++) {
        ssize_t got = read(from, &byte, 1);
        if (got == 0) return 1;
        if (got < 0 && errno != EAGAIN) return 0;
        nanosleep(&pause, NULL);
    }
    return 0;
}

static void stay_in_close(void) {
    stafeto_probe_closing_hook(NULL);
    closing_now = 1;
    sleep(1);
}

static void *closes(void *fd) {
    return close(*(int *)fd) == 0 ? NULL : (void *)1;
}

/* The role "ended": the image an exec starts, which holds the read end alone. */
static int ended_role(char **argv) {
    if (pipe_ended(atoi(argv[2]))) return 0;
    printf("layer-posix: the pipe has a writer after the exec\n");
    return 1;
}

/* An exec while another thread is between the number and the CLOSE. */
static int exec_over_a_close(void) {
    int ends[2];
    pthread_t thread;
    char from[16];
    struct timespec pause = {0, 1000000};
    if (pipe(ends) != 0) return 2;
    snprintf(from, sizeof from, "%d", ends[0]);
    char *argv[] = {"layer-posix", "ended", from, NULL};
    stafeto_probe_closing_hook(stay_in_close);
    if (pthread_create(&thread, NULL, closes, &ends[1]) != 0) return 3;
    while (!closing_now) nanosleep(&pause, NULL);
    execve("/bin/layer-posix", argv, environ);
    return 4;
}

static void jump_out_of_close(int sig) {
    (void)sig;
    siglongjmp(out_of_close, 1);
}

static void raise_in_close(void) {
    stafeto_probe_closing_hook(NULL);
    raise(SIGUSR1);
}

/* A handler that jumps out of a `close`: the next call on a file sends its CLOSE. */
static int jump_over_a_close(void) {
    int ends[2];
    if (pipe(ends) != 0) return 2;
    if (signal(SIGUSR1, jump_out_of_close) == SIG_ERR) return 3;
    if (sigsetjmp(out_of_close, 1) == 0) {
        stafeto_probe_closing_hook(raise_in_close);
        (void)close(ends[1]);
        return 4;
    }
    return pipe_ended(ends[0]) ? 0 : 5;
}

static void fork_in_close(void) {
    stafeto_probe_closing_hook(NULL);
    closer_pid = fork();
}

/* A handler's fork inside a `close`: both processes return from it, the parent alone sends. */
static int fork_over_a_close(void) {
    int ends[2];
    if (pipe(ends) != 0) return 2;
    stafeto_probe_closing_hook(fork_in_close);
    int closed = close(ends[1]);
    if (closer_pid == 0) _exit(closed == 0 ? 0 : 6);
    if (closer_pid < 0 || closed != 0) return 3;
    if (wait_ok(closer_pid) != 0) return 4;
    return pipe_ended(ends[0]) ? 0 : 5;
}

static void raise_at_mark(void) {
    stafeto_probe_marking_hook(NULL);
    raise(SIGUSR1);
}

/* A jump at the step where a `close` marks what it sends leaves no mark behind: the next request
 * that a signal takes back is sent again. */
static int jump_at_the_mark(void) {
    int ends[2];
    struct stat st;
    if (pipe(ends) != 0) return 2;
    if (signal(SIGUSR1, jump_out_of_close) == SIG_ERR) return 3;
    if (sigsetjmp(out_of_close, 1) == 0) {
        stafeto_probe_marking_hook(raise_at_mark);
        (void)close(ends[1]);
        return 4;
    }
    stafeto_probe_interrupt_data();
    if (stat("/data", &st) != 0) {
        printf("layer-posix: a stat after the jump failed, errno %d\n", errno);
        return 6;
    }
    return pipe_ended(ends[0]) ? 0 : 5;
}

static int a_jump_at_the_mark_leaves_no_mark(void) {
    pid_t pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) _exit(jump_at_the_mark());
    LP_CHECK(wait_ok(pid) == 0);
    return 0;
}

static int closes_left_early_lose_nothing(void) {
    int (*ways[])(void) = {exec_over_a_close, jump_over_a_close, fork_over_a_close};
    for (int i = 0; i < 3; i++) {
        pid_t pid = fork();
        LP_CHECK(pid >= 0);
        if (pid == 0) _exit(ways[i]());
        int code = wait_ok(pid);
        if (code != 0) {
            printf("layer-posix: way %d out of a close answered %d\n", i, code);
            return 1;
        }
    }
    return 0;
}

/* One fork for each open under way: a handler armed for it. Signals that came during a fork would
 * otherwise fork again at the same place. */
static volatile sig_atomic_t armed;

static void fork_inside(int sig) {
    (void)sig;
    if (!armed || forks >= 20) return;
    armed = 0;
    forks++;
    pid_t pid = fork();
    if (pid == 0) in_child = 1;
    else if (pid > 0) forked++;
}

/* A process that sends SIGUSR1 to its parent until it is killed, with pauses of every length up
 * to 2 ms, so that the signals come at every place of an open. */
static pid_t signal_me(void) {
    pid_t parent = getpid(), pid = fork();
    if (pid != 0) return pid;
    for (unsigned i = 0;; i++) {
        struct timespec pause = {0, 100000 + (long)(i * 137 % 1900) * 1000};
        nanosleep(&pause, NULL);
        if (kill(parent, SIGUSR1) != 0) _exit(0);
    }
}

static int stop_signals(pid_t sender) {
    return kill(sender, SIGKILL) == 0 && waitpid(sender, NULL, 0) == sender;
}

/* A jump out of a handler leaves an open at any place: no number and no place of it stays. */
static int jumps_out_of_opens_of(const char *path) {
    /* A descriptor an earlier check left open goes first. */
    for (int fd = 3; fd < 16; fd++) close(fd);
    int all = count_opens_of(path);
    struct sigaction on = {.sa_handler = jump_out}, off = {.sa_handler = SIG_IGN};
    sigset_t one;
    sigemptyset(&one);
    sigaddset(&one, SIGUSR1);
    LP_CHECK(sigaction(SIGUSR1, &on, NULL) == 0);
    LP_CHECK(sigprocmask(SIG_BLOCK, &one, NULL) == 0);
    pid_t sender = signal_me();
    LP_CHECK(sender > 0);
    jumps = 0;
    (void)sigsetjmp(out_of_open, 1);
    /* The descriptor a jump left with the program goes with the signal blocked. */
    for (int fd = 3; fd < 16; fd++) close(fd);
    while (jumps < 100) {
        sigprocmask(SIG_UNBLOCK, &one, NULL);
        int fd = open(path, O_RDONLY);
        sigprocmask(SIG_BLOCK, &one, NULL);
        LP_CHECK(fd >= 0 && close(fd) == 0);
    }
    LP_CHECK(stop_signals(sender));
    LP_CHECK(sigaction(SIGUSR1, &off, NULL) == 0 && sigprocmask(SIG_UNBLOCK, &one, NULL) == 0);
    int now = count_opens_of(path);
    if (now != all) printf("layer-posix: %d opens of %s before the jumps, %d after\n", all, path, now);
    LP_CHECK(now == all);
    return 0;
}

static int jumps_out_of_opens(void) { return jumps_out_of_opens_of(LIMIT_PATH); }

/* The same on the data volume, whose open has no place: a description that a jump leaves behind
 * is one open less. */
static int jumps_out_of_data_opens(void) {
    LP_CHECK(put_file("/data/w-jump", "whole", 0644) == 0);
    return jumps_out_of_opens_of("/data/w-jump");
}

/* A handler that forks while an open that makes or cuts a file is under way. */
static volatile sig_atomic_t done_at_fork, done_forks;
static char fork_name[64];
static int fork_cut;

static void fork_at_open(int sig) {
    (void)sig;
    if (!armed || (forks >= 20 && done_forks > 0)) return;
    armed = 0;
    int saved = errno;
    struct stat st;
    /* Whether the service had done the open's work by now. */
    done_at_fork = stat(fork_name, &st) == 0 && (!fork_cut || st.st_size == 0);
    forks++;
    done_forks += done_at_fork;
    pid_t pid = fork();
    if (pid == 0) in_child = 1;
    else if (pid > 0) forked++;
    errno = saved;
}

/* A fork at a sure place, after the service did the open's work: the handlers are held there,
 * so the sleep leaves a signal of the sender waiting and its handler runs once the number is
 * published. Without this the signals land where they will: on a slow machine each may come
 * before the service has the request. */
static void wait_answered(void) {
    stafeto_probe_answered_hook(NULL);
    armed = 1;
    struct timespec pause = {0, 10000000};
    nanosleep(&pause, NULL);
}

/* Both halves of what the rows of a create and a cut ask, with the numbers when one fails. */
static int enough_forks(int rounds) {
    if (forks >= 20 && done_forks > 0) return 1;
    printf("layer-posix: %d forks, %d of them after the work, in %d rounds\n", (int)forks,
           (int)done_forks, rounds);
    return 0;
}

/* The exit code of the child that ends next, as `wait_ok` gives it. */
static int wait_any(void) {
    int status = 0;
    if (waitpid(-1, &status, 0) < 0) return -1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 128 + (WTERMSIG(status) & 0x7f);
}

/* A fork in a handler never makes the child carry out a finished open again: a child forked after
 * the file was made gets a descriptor of it, and no EEXIST for its own file. */
static int fork_inside_creates_in(const char *dir) {
    struct sigaction on = {.sa_handler = fork_at_open, .sa_flags = SA_RESTART}, off = {.sa_handler = SIG_IGN};
    forks = forked = in_child = armed = fork_cut = done_forks = 0;
    LP_CHECK(sigaction(SIGUSR1, &on, NULL) == 0);
    pid_t sender = signal_me();
    LP_CHECK(sender > 0);
    int bad = 0, rounds = 0;
    for (int i = 0; (forks < 20 || done_forks == 0) && i < 3000 && bad == 0; i++) {
        rounds = i + 1;
        snprintf(fork_name, sizeof fork_name, "%s/w-forked-%d", dir, i);
        int before = forked;
        if (forks >= 20)
            stafeto_probe_answered_hook(wait_answered);
        else
            armed = 1;
        int fd = open(fork_name, O_WRONLY | O_CREAT | O_EXCL, 0644);
        int refused = errno;
        armed = 0;
        stafeto_probe_answered_hook(NULL);
        /* A child forked before the service had the request starts the open itself, and one of
         * the two then finds the file of the other. */
        int second = fd < 0 && refused == EEXIST && !done_at_fork && (in_child || forked != before);
        if (in_child) _exit(fd >= 0 || second ? 0 : 1);
        if (fd >= 0) close(fd);
        else if (!second) bad = refused;
        for (; before < forked; before++)
            if (wait_any() != 0) bad = -1;
        unlink(fork_name);
    }
    LP_CHECK(stop_signals(sender));
    LP_CHECK(sigaction(SIGUSR1, &off, NULL) == 0);
    if (bad != 0) printf("layer-posix: a create beside a fork in %s: %d\n", dir, bad);
    LP_CHECK(bad == 0);
    /* The rows ask about forks after the service had done the work: some must have been. */
    LP_CHECK(enough_forks(rounds));
    return 0;
}

/* A child forked after the cut never cuts again: what the parent wrote at once stays. */
static int fork_inside_cuts_of(const char *path) {
    struct sigaction on = {.sa_handler = fork_at_open, .sa_flags = SA_RESTART}, off = {.sa_handler = SIG_IGN};
    forks = forked = in_child = armed = done_forks = 0;
    fork_cut = 1;
    snprintf(fork_name, sizeof fork_name, "%s", path);
    LP_CHECK(sigaction(SIGUSR1, &on, NULL) == 0);
    pid_t sender = signal_me();
    LP_CHECK(sender > 0);
    int bad = 0, rounds = 0;
    for (int i = 0; (forks < 20 || done_forks == 0) && i < 3000 && bad == 0; i++) {
        rounds = i + 1;
        if (put_file(path, "old bytes\n", 0644) != 0) bad = 1;
        int before = forked;
        if (forks >= 20)
            stafeto_probe_answered_hook(wait_answered);
        else
            armed = 1;
        int fd = open(path, O_WRONLY | O_TRUNC);
        armed = 0;
        stafeto_probe_answered_hook(NULL);
        if (in_child) _exit(fd < 0 ? 1 : done_at_fork ? 0 : 3);
        if (fd < 0 || pwrite(fd, "new", 3, 0) != 3 || close(fd) != 0) bad = 2;
        for (; before < forked; before++) {
            int code = wait_any();
            if (code != 0 && code != 3) bad = 3;
            if (code == 0 && !has_bytes(path, "new")) bad = 4;
        }
    }
    LP_CHECK(stop_signals(sender));
    LP_CHECK(sigaction(SIGUSR1, &off, NULL) == 0);
    if (bad != 0) printf("layer-posix: a cut beside a fork of %s: %d\n", path, bad);

    LP_CHECK(bad == 0);
    LP_CHECK(enough_forks(rounds));
    return 0;
}

static int fork_inside_creates(void) { return fork_inside_creates_in("/etc"); }
static int fork_inside_cuts(void) { return fork_inside_cuts_of("/etc/w-cut"); }
static int fork_inside_data_creates(void) { return fork_inside_creates_in("/data"); }
static int fork_inside_data_cuts(void) { return fork_inside_cuts_of("/data/w-cut"); }

/* An openat against a directory of the layer of a file of the lower set, with a cut. */
static int openat_cuts_a_lower_file(void) {
    struct stat st;
    int dir = open("/private", O_RDONLY | O_DIRECTORY);
    LP_CHECK(dir >= 0);
    int fd = openat(dir, "lower", O_WRONLY | O_TRUNC);
    LP_CHECK(fd >= 0 && fstat(fd, &st) == 0 && st.st_size == 0 && close(fd) == 0);
    LP_CHECK(close(dir) == 0 && has_bytes("/private/lower", ""));
    return 0;
}

#define MANY_PROCESSES 4

/* The data file service of this run lets the binding of the place of the first open of this name
 * go: the client binds again and the open goes on. */
static int lapsed_binding(void) {
    LP_CHECK(put_file("/etc/w-lapse", "whole", 0644) == 0);
    int fd = open("/etc/w-lapse", O_RDONLY);
    LP_CHECK(fd >= 0 && fd_has_bytes(fd, "whole") && close(fd) == 0);
    return 0;
}

/* One of several processes of one user: it opens to its limit, gives back and opens again, beside
 * the others, whose files count for the same user. */
static int one_of_many(uid_t user) {
    int fds[HELD_CAP];
    if (setgid(user) != 0 || setuid(user) != 0) return 2;
    for (int round = 0; round < 20; round++) {
        int n = hold_all(fds);
        int refused = errno;
        if (n == HELD_CAP || (refused != EMFILE && refused != ENFILE)) return 3;
        if (!file_is_whole()) return 4;
        drop_all(fds, n);
    }
    return 0;
}

static int many_processes_of_one_user(void) {
    LP_CHECK(put_file(LIMIT_PATH, "whole", 0666) == 0 && chmod(LIMIT_PATH, 0666) == 0);
    int all = count_opens();
    pid_t pid[MANY_PROCESSES];
    for (int i = 0; i < MANY_PROCESSES; i++) {
        pid[i] = fork();
        LP_CHECK(pid[i] >= 0);
        if (pid[i] == 0) _exit(one_of_many(1000));
    }
    for (int i = 0; i < MANY_PROCESSES; i++) LP_CHECK(wait_ok(pid[i]) == 0);
    LP_CHECK(count_opens() == all && file_is_whole());
    return 0;
}

/* A handler forks inside an open: the parent's open and the child's both end with a descriptor of
 * the file. */
static void raise_once(void) {
    stafeto_probe_place_hook(NULL);
    raise(SIGUSR1);
}

static int fork_inside_opens(void) {
    struct sigaction on = {.sa_handler = fork_inside, .sa_flags = SA_RESTART}, off = {.sa_handler = SIG_IGN};
    LP_CHECK(sigaction(SIGUSR1, &on, NULL) == 0);
    forks = forked = in_child = 0;
    pid_t sender = signal_me();
    LP_CHECK(sender > 0);
    for (int i = 0; forks < 20 && i < 3000; i++) {
        char got[4];
        armed = 1;
        int fd = open(LIMIT_PATH, O_RDONLY);
        armed = 0;
        int child_of_the_open = in_child;
        /* The two processes may share the description: the read is at a position of its own. It
         * starts after the first byte, so that it takes a message: a fork inside a fill of the
         * data cache is no part of this row. */
        int ok = fd >= 0 && pread(fd, got, 4, 1) == 4 && memcmp(got, "hole", 4) == 0;
        ok = ok && close(fd) == 0;
        /* A child made after the open returned was made inside the read or the close, which this
         * row does not ask about. */
        if (in_child) _exit(!child_of_the_open || ok ? 0 : 1);
        LP_CHECK(ok);
    }
    LP_CHECK(forks >= 20);
    LP_CHECK(stop_signals(sender));
    /* One fork at a sure place: the handler runs with the place recorded and the file not yet
     * asked for, so the child's open has no number and begins again. */
    forks = 0;
    armed = 1;
    stafeto_probe_place_hook(raise_once);
    int fd = open(LIMIT_PATH, O_RDONLY);
    stafeto_probe_place_hook(NULL);
    armed = 0;
    if (in_child) _exit(fd >= 0 ? 0 : 1);
    LP_CHECK(fd >= 0 && close(fd) == 0);
    LP_CHECK(sigaction(SIGUSR1, &off, NULL) == 0);
    for (int i = 0; i < forked; i++) {
        int status = 0;
        LP_CHECK(waitpid(-1, &status, 0) > 0);
        LP_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    return 0;
}

static volatile int opening;

static void *open_for_ever(void *arg) {
    (void)arg;
    for (;;) {
        int fd = open(LIMIT_PATH, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) close(fd);
        opening++;
    }
}

/* Three threads that open at once: an exec finds places held by more of them, and a busier service
 * leaves more of their requests untaken, where the thread can be stopped. */
static int start_openers(void) {
    for (int i = 0; i < 3; i++) {
        pthread_t thread;
        if (pthread_create(&thread, NULL, open_for_ever, NULL) != 0) return -1;
    }
    return 0;
}

static volatile int place_held;

static void hold_here(void) {
    place_held = 1;
    for (;;) pause();
}

static void *open_once(void *arg) {
    (void)arg;
    int fd = open(LIMIT_PATH, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) close(fd);
    return NULL;
}

/* A thread stopped with its place recorded: sure to be there when the exec comes. */
static int hold_a_place(void) {
    pthread_t thread;
    stafeto_probe_place_hook(hold_here);
    if (pthread_create(&thread, NULL, open_once, NULL) != 0) return -1;
    while (!place_held) sched_yield();
    stafeto_probe_place_hook(NULL);
    return 0;
}

/* The role "places": the image an exec starts holds as many files as the role was told. */
static int places_role(char **argv) {
    int all = count_opens(), why = errno;
    if (all != atoi(argv[2])) {
        printf("layer-posix: %d opens after the exec, %s before\n", all, argv[2]);
        /* Whether the place comes back late or is lost. */
        printf("layer-posix: uid %d, errno %d after the last open\n", (int)getuid(), why);
        sleep(1);
        printf("layer-posix: %d opens one second later\n", count_opens());
        return 1;
    }
    return 0;
}

/* An exec while another thread opens gives the new image no place of it, and a spawn meanwhile
 * gives the child neither a number nor a place. */
static int exec_and_spawn_during_opens(void) {
    char want[16];
    int all = count_opens();
    snprintf(want, sizeof want, "%d", all);
    char *argv[] = {"layer-posix", "places", want, NULL};
    pid_t held = fork();
    LP_CHECK(held >= 0);
    if (held == 0) {
        if (hold_a_place() != 0) _exit(2);
        execve("/bin/layer-posix", argv, environ);
        _exit(3);
    }
    LP_CHECK(wait_ok(held) == 0);
    for (int i = 0; i < 40; i++) {
        pid_t pid = fork();
        LP_CHECK(pid >= 0);
        if (pid == 0) {
            struct timespec pause = {0, 1000000 + i * 97000};
            stafeto_probe_closing_hook(slow_close);
            if (start_openers() != 0) _exit(2);
            nanosleep(&pause, NULL);
            execve("/bin/layer-posix", argv, environ);
            _exit(3);
        }
        LP_CHECK(wait_ok(pid) == 0);
    }
    pid_t opener = fork();
    LP_CHECK(opener >= 0);
    if (opener == 0) {
        char *spawned[] = {"layer-posix", "places", want, NULL};
        if (start_openers() != 0) _exit(2);
        for (int i = 0; i < 10; i++) {
            pid_t child;
            if (posix_spawn(&child, "/bin/layer-posix", NULL, NULL, spawned, environ) != 0) _exit(3);
            if (wait_ok(child) != 0) _exit(4);
        }
        _exit(opening > 0 ? 0 : 5);
    }
    LP_CHECK(wait_ok(opener) == 0);
    LP_CHECK(count_opens() == all);
    return 0;
}

static void *change_user(void *arg) {
    volatile int *stop = arg;
    while (!*stop)
        if (seteuid(1000) != 0 || seteuid(0) != 0) return (void *)1;
    return NULL;
}

/* A change of the user between the place and the file: the session's identity is asked again, and
 * the open goes on. */
static int seteuid_during_opens(void) {
    pid_t pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        static volatile int stop;
        pthread_t thread;
        void *bad = NULL;
        if (pthread_create(&thread, NULL, change_user, (void *)&stop) != 0) _exit(2);
        for (int i = 0; i < 300; i++) {
            int fd = open(LIMIT_PATH, O_RDONLY);
            if (fd < 0) {
                printf("layer-posix: open %d beside seteuid failed, errno %d\n", i, errno);
                _exit(3);
            }
            if (!fd_has_bytes(fd, "whole") || close(fd) != 0) _exit(4);
        }
        stop = 1;
        _exit(pthread_join(thread, &bad) == 0 && bad == NULL ? 0 : 5);
    }
    LP_CHECK(wait_ok(pid) == 0);
    return 0;
}

/* A program that has closed nothing by a jump or a lost thread has no record of a CLOSE, with
 * an owner or without one (#1953). */
static int no_close_record_at_start(void) {
    uint64_t records = stafeto_probe_close_records();
    if (records != 0) {
        printf("layer-posix: %llu records with no owner, %llu places taken\n",
               (unsigned long long)(records >> 32), (unsigned long long)(records & 0xffffffffULL));
        return 1;
    }
    return 0;
}

static int write_first(void) {
    if (lp_session() != 0) {
        printf("layer-posix: the program started with a session\n");
        failures++;
    }
    run_check("a program starts with no record of a CLOSE", no_close_record_at_start);
    run_check("a file is created and written", created_file);
    run_check("a file of the layer is rewritten", rewritten_file);
    run_check("a refused slash changes nothing", refused_slashes_change_nothing);
    run_check("directories are made and removed", directories);
    run_check("names are deleted from the layer and from the lower set", deletions);
    run_check("directories are removed and made again opaque", removed_directories);
    run_check("an opaque directory removed or moved stays removed", opaque_directory_stays_removed);
    run_check("names are renamed inside the layer", renames);
    run_check("symbolic links of the layer", symbolic_links);
    run_check("hard links, reserved names and long paths", reserved_names_and_limits);
    run_check("the rights of another user on the layer", rights_of_another_user_on_the_layer);
    run_check("a sticky directory is kept", a_sticky_directory_is_kept);
    run_check("a program of the lower set is not written", the_lower_set_is_not_written);
    run_check("changes against descriptions", changes_against_descriptions);
    run_check("the mode of a directory of the layer by its description", mode_by_description_of_a_directory_of_the_layer);
    run_check("two users hold files of the layer up to their limits", two_users_at_their_limits);
    run_check("a create or a cut refused at a limit makes no file", refused_opens_make_nothing);
    run_check("a jump out of an open loses no number and no place", jumps_out_of_opens);
    run_check("a fork inside an open opens in both processes", fork_inside_opens);
    run_check("an exec or a spawn during an open takes no place of it", exec_and_spawn_during_opens);
    run_check("a close left by an exec, a jump or a fork loses no description", closes_left_early_lose_nothing);
    run_check("a jump at the mark of a close leaves no mark behind", a_jump_at_the_mark_leaves_no_mark);
    run_check("an open goes on through a change of the user", seteuid_during_opens);
    run_check("a fork inside a create makes no second open of it", fork_inside_creates);
    run_check("a fork inside a cut cuts once", fork_inside_cuts);
    run_check("a jump out of an open of the data volume loses no description", jumps_out_of_data_opens);
    run_check("a fork inside a create on the data volume makes no second open of it", fork_inside_data_creates);
    run_check("a fork inside a cut on the data volume cuts once", fork_inside_data_cuts);
    run_check("an openat against a directory of the layer cuts a lower file", openat_cuts_a_lower_file);
    run_check("many processes of one user open up to their share", many_processes_of_one_user);
    run_check("an open goes on through a lapsed binding", lapsed_binding);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: write checks passed\n");
    return 0;
}

/* ---- the growth phase (the role "growth"): another program's calls while a file grows by a gap
 * (stafeto#1671) ---- */

#ifndef GROWTH_BYTES
#define GROWTH_BYTES (1024UL * 1024UL * 1024UL)
#endif
/* A call of another program that waits for the growth takes as long as the growth: each takes
 * less than this part of it. */
#define GROWTH_WAIT_PART 8

static long now_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* The user that grows the file: it ends 0 when the file has the size and zeros at its end. */
static int grower(void) {
    if (setgid(1000) != 0 || setuid(1000) != 0) return 2;
    int fd = open("/grow/big", O_RDWR | O_CREAT | O_EXCL, 0644);
    if (fd < 0) return 3;
    long began = now_ms();
    if (ftruncate(fd, (off_t)GROWTH_BYTES) != 0) {
        printf("layer-posix: growth: ftruncate failed, errno %d\n", errno);
        return 4;
    }
    printf("layer-posix: growth: ftruncate to %lu bytes took %ld ms\n", GROWTH_BYTES, now_ms() - began);
    struct stat st;
    char tail[16], zero[16] = {0};
    if (fstat(fd, &st) != 0 || st.st_size != (off_t)GROWTH_BYTES) return 5;
    if (pread(fd, tail, 16, (off_t)GROWTH_BYTES - 16) != 16 || memcmp(tail, zero, 16) != 0) return 6;
    close(fd);
    return 0;
}

/* One small change on the volume behind `path`: a file made, written, read back and removed. */
static int small_call(const char *path) {
    char byte = 'x';
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0644);
    if (fd < 0) return -1;
    int bad = write(fd, &byte, 1) != 1 || pread(fd, &byte, 1, 0) != 1 || byte != 'x';
    close(fd);
    return unlink(path) != 0 || bad ? -1 : 0;
}

/* The rounds in which the name of the growing file changes (stafeto#1702): it is renamed, a program opens
 * it with O_TRUNC, which waits for the growth and is killed, and it is unlinked. Every change of a name
 * and every open of the layered root goes through one thread each, and none may wait with them. */
#define ROUND_RENAME 2
#define ROUND_TRUNCATE 4
#define ROUND_KILL 16
#define ROUND_UNLINK 18

static int growth_beside_other_programs(void) {
    struct rlimit unlimited = {RLIM_INFINITY, RLIM_INFINITY};
    LP_CHECK(setrlimit(RLIMIT_FSIZE, &unlimited) == 0);
    LP_CHECK(mkdir("/data/grow", 0777) == 0 && chmod("/data/grow", 0777) == 0);
    /* The file that grows is one of the layered root: a STAT of it, which the layer service sends
     * from the one thread that serves every program's, has to answer while it grows. */
    LP_CHECK(mkdir("/grow", 0777) == 0 && chmod("/grow", 0777) == 0);
    /* The same calls with nothing growing: the first of them also makes what a first call makes. */
    long quiet_data = 0, quiet_root = 0;
    for (int i = 0; i < 20; i++) {
        long at = now_ms();
        LP_CHECK(small_call("/data/grow/beside") == 0);
        long between = now_ms();
        LP_CHECK(small_call("/etc/growth-beside") == 0);
        if (i != 0 && between - at > quiet_data) quiet_data = between - at;
        if (i != 0 && now_ms() - between > quiet_root) quiet_root = now_ms() - between;
    }
    printf("layer-posix: growth: with nothing growing, longest call on /data %ld ms, on the layered root %ld ms\n",
           quiet_data, quiet_root);
    pid_t pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) _exit(grower());
    long data = 0, root = 0, stats = 0, rounds = 0;
    long began = now_ms();
    int status = 0, changes = 0;
    const char *name = "/grow/big";
    pid_t cutter = -1;
    for (;;) {
        struct stat st;
        long asked = now_ms();
        if (stat(name, &st) == 0) {
            LP_CHECK(st.st_size == 0 || st.st_size == (off_t)GROWTH_BYTES);
        }
        long at = now_ms();
        if (at - asked > stats) stats = at - asked;
        LP_CHECK(small_call("/data/grow/beside") == 0);
        long between = now_ms();
        LP_CHECK(small_call("/etc/growth-beside") == 0);
        if (rounds == ROUND_RENAME) {
            LP_CHECK(rename("/grow/big", "/etc/grown") == 0);
            LP_CHECK(stat("/grow/big", &st) == -1 && errno == ENOENT);
            name = "/etc/grown";
            changes++;
        } else if (rounds == ROUND_TRUNCATE) {
            cutter = fork();
            LP_CHECK(cutter >= 0);
            if (cutter == 0) _exit(open(name, O_WRONLY | O_TRUNC) >= 0 ? 0 : 1);
        } else if (rounds == ROUND_KILL) {
            int end;
            LP_CHECK(kill(cutter, SIGKILL) == 0 && waitpid(cutter, &end, 0) == cutter);
            LP_CHECK(WIFSIGNALED(end));
            changes++;
        } else if (rounds == ROUND_UNLINK) {
            LP_CHECK(unlink(name) == 0);
            LP_CHECK(stat(name, &st) == -1 && errno == ENOENT);
            changes++;
        }
        long after = now_ms();
        if (between - at > data) data = between - at;
        if (after - between > root) root = after - between;
        rounds++;
        pid_t done = waitpid(pid, &status, WNOHANG);
        LP_CHECK(done >= 0);
        if (done == pid) break;
        struct timespec pause = {0, 10 * 1000 * 1000};
        nanosleep(&pause, NULL);
    }
    long took = now_ms() - began;
    printf("layer-posix: growth: %ld rounds in %ld ms, longest call on /data %ld ms, on the layered root %ld ms\n",
           rounds, took, data, root);
    printf("layer-posix: growth: longest stat of the growing file %ld ms\n", stats);
    LP_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    printf("layer-posix: growth: %d of 3 changes of its name while it grew\n", changes);
    LP_CHECK(rounds > 1);
    LP_CHECK(data * GROWTH_WAIT_PART < took && root * GROWTH_WAIT_PART < took &&
             stats * GROWTH_WAIT_PART < took);
    LP_CHECK(changes == 3);
    return 0;
}

static int growth_first(void) {
    run_check("another program's calls run while a file grows", growth_beside_other_programs);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: growth checks passed\n");
    return 0;
}

static int reread_first(void) {
    run_check("the names made are kept", the_names_made_are_kept);
    run_check("the names deleted stay deleted", the_names_deleted_stay_deleted);
    run_check("a directory made over a removed one is opaque", the_directory_made_over_a_removed_one_is_opaque);
    run_check("the links are kept", the_links_are_kept);
    run_check("the numbers go on and the owners are kept", the_numbers_go_on_and_the_owners_are_kept);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: reread checks passed\n");
    return 0;
}

/* ---- the copy phase: a lower file is copied up when it is written (the roles "copy" and
 * "copyreread") ----
 *
 * The lower set of this image has the directory /copyup (xtask layer_posix::copy_lower_files). The
 * layer service answers a write of a file of it COPYING, a worker thread copies the file, and the
 * program's layer waits and asks again: the program sees an open (or a chmod) that takes the time
 * of the copy and then works. The number and the device of the file stay those of the lower file, and
 * so do its owner, mode and times. The lines "layer-posix: marker <name>" tell the xtask where a
 * read open and two writers lie among the lines of the layer service, which counts its copies. */

#define BIG_BYTES (16UL << 20)
#define TWO_BYTES (3UL << 20)
#define BIG_BYTE(i) ((unsigned char)(((i) * 7 + ((i) >> 12)) | 1))

/* The numbers the copy phase saw after the copies, which the second boot compares. */
#define NUMBERED 8
static const char *numbered_paths[NUMBERED] = {
    "/copyup/append", "/copyup/attrs",  "/copyup/trunc", "/copyup/chmod",
    "/copyup/chown",  "/copyup/utime",  "/copyup/dir",   "/copyup/link",
};

static int same_attributes(const struct stat *a, const struct stat *b) {
    return a->st_mode == b->st_mode && a->st_uid == b->st_uid && a->st_gid == b->st_gid &&
           a->st_ino == b->st_ino && a->st_dev == b->st_dev;
}

static int same_times(const struct stat *a, const struct stat *b) {
    return a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec;
}

static int copy_of_a_written_file(void) {
    struct stat before, after;
    LP_CHECK(stat("/copyup/append", &before) == 0 && before.st_dev == LAYERED_DEVICE);
    LP_CHECK(has_bytes("/copyup/append", "lower line\n"));
    int fd = open("/copyup/append", O_WRONLY | O_APPEND);
    LP_CHECK(fd >= 0 && write(fd, "added\n", 6) == 6 && close(fd) == 0);
    LP_CHECK(has_bytes("/copyup/append", "lower line\nadded\n"));
    LP_CHECK(stat("/copyup/append", &after) == 0 && after.st_size == 17);
    LP_CHECK(same_attributes(&before, &after));
    /* The copy is the layer's file now: the next write needs no copy and the number is the same. */
    fd = open("/copyup/append", O_RDWR);
    LP_CHECK(fd >= 0 && fstat(fd, &after) == 0 && after.st_ino == before.st_ino && close(fd) == 0);
    return 0;
}

static int the_copy_keeps_the_attributes(void) {
    struct stat before, after;
    LP_CHECK(stat("/copyup/attrs", &before) == 0);
    LP_CHECK((before.st_mode & 07777) == 0751 && before.st_uid == 1001 && before.st_gid == 102);
    /* The change of nothing that has to copy the file all the same. */
    LP_CHECK(chown("/copyup/attrs", (uid_t)-1, (gid_t)-1) == 0);
    LP_CHECK(stat("/copyup/attrs", &after) == 0);
    LP_CHECK(same_attributes(&before, &after) && same_times(&before, &after));
    LP_CHECK(after.st_size == before.st_size && has_bytes("/copyup/attrs", "attrs bytes\n"));
    return 0;
}

static int a_cut_open_makes_an_empty_copy(void) {
    struct stat before, after;
    LP_CHECK(stat("/copyup/trunc", &before) == 0 && before.st_size == 10);
    LP_CHECK((before.st_mode & 07777) == 0600 && before.st_uid == 1000 && before.st_gid == 100);
    int fd = open("/copyup/trunc", O_WRONLY | O_TRUNC);
    LP_CHECK(fd >= 0 && close(fd) == 0);
    LP_CHECK(stat("/copyup/trunc", &after) == 0 && after.st_size == 0);
    LP_CHECK(same_attributes(&before, &after));
    LP_CHECK(has_bytes("/copyup/trunc", ""));
    fd = open("/copyup/trunc", O_WRONLY);
    LP_CHECK(fd >= 0 && write(fd, "new\n", 4) == 4 && close(fd) == 0);
    LP_CHECK(has_bytes("/copyup/trunc", "new\n"));
    return 0;
}

static int changes_of_a_lower_file(void) {
    struct stat before, after;
    struct timespec times[2] = {{5, 0}, {6, 0}};
    LP_CHECK(stat("/copyup/chmod", &before) == 0);
    LP_CHECK(chmod("/copyup/chmod", 0600) == 0);
    LP_CHECK(stat("/copyup/chmod", &after) == 0 && (after.st_mode & 07777) == 0600);
    LP_CHECK(after.st_ino == before.st_ino && after.st_uid == before.st_uid);
    LP_CHECK(has_bytes("/copyup/chmod", "chmod me\n"));
    LP_CHECK(stat("/copyup/chown", &before) == 0 && chown("/copyup/chown", 1002, 103) == 0);
    LP_CHECK(stat("/copyup/chown", &after) == 0 && after.st_uid == 1002 && after.st_gid == 103);
    LP_CHECK(after.st_ino == before.st_ino && (after.st_mode & 07777) == (before.st_mode & 07777));
    LP_CHECK(has_bytes("/copyup/chown", "chown me\n"));
    LP_CHECK(stat("/copyup/utime", &before) == 0 && utimensat(AT_FDCWD, "/copyup/utime", times, 0) == 0);
    LP_CHECK(stat("/copyup/utime", &after) == 0 && after.st_atim.tv_sec == 5 && after.st_mtim.tv_sec == 6);
    LP_CHECK(after.st_ino == before.st_ino && has_bytes("/copyup/utime", "utime\n"));
    LP_CHECK(stat("/copyup/trunc2", &before) == 0 && truncate("/copyup/trunc2", 4) == 0);
    LP_CHECK(stat("/copyup/trunc2", &after) == 0 && after.st_size == 4 && after.st_ino == before.st_ino);
    LP_CHECK(has_bytes("/copyup/trunc2", "trun"));
    return 0;
}

static int changes_of_a_lower_directory(void) {
    struct stat before, after;
    struct timespec times[2] = {{7, 0}, {8, 0}};
    LP_CHECK(stat("/copyup/dir", &before) == 0 && S_ISDIR(before.st_mode));
    LP_CHECK((before.st_mode & 07777) == 0750 && before.st_uid == 1000 && before.st_gid == 100);
    LP_CHECK(chmod("/copyup/dir", 0700) == 0);
    LP_CHECK(stat("/copyup/dir", &after) == 0 && (after.st_mode & 07777) == 0700);
    LP_CHECK(after.st_ino == before.st_ino && after.st_dev == before.st_dev);
    LP_CHECK(chown("/copyup/dir", 1003, 104) == 0 && utimensat(AT_FDCWD, "/copyup/dir", times, 0) == 0);
    LP_CHECK(stat("/copyup/dir", &after) == 0 && after.st_uid == 1003 && after.st_gid == 104);
    LP_CHECK(after.st_ino == before.st_ino && after.st_mtim.tv_sec == 8);
    /* No content moved: the lower names still show through the directory of the layer. */
    DIR *d = opendir("/copyup/dir");
    LP_CHECK(d != NULL);
    struct names n;
    LP_CHECK(collect(d, &n) == 0);
    closedir(d);
    int seen = 0;
    for (int i = 0; i < n.count; i++) {
        if (strcmp(n.name[i], "in") == 0) seen++;
    }
    LP_CHECK(seen == 1 && has_bytes("/copyup/dir/in", "inside\n"));
    return 0;
}

static int lchown_of_a_lower_link(void) {
    struct stat before, after;
    char text[16];
    LP_CHECK(lstat("/copyup/link", &before) == 0 && S_ISLNK(before.st_mode));
    LP_CHECK(lchown("/copyup/link", 1005, 106) == 0);
    LP_CHECK(lstat("/copyup/link", &after) == 0 && S_ISLNK(after.st_mode));
    LP_CHECK(after.st_uid == 1005 && after.st_gid == 106 && after.st_ino == before.st_ino);
    LP_CHECK(readlink("/copyup/link", text, sizeof text) == 6 && memcmp(text, "append", 6) == 0);
    return 0;
}

static int a_lower_program_is_never_copied_and_still_runs(void) {
    struct stat st;
    LP_CHECK(FAILS(open("/bin/layer-posix", O_WRONLY | O_APPEND), EROFS));
    LP_CHECK(FAILS(open("/bin/layer-posix", O_WRONLY | O_TRUNC), EROFS));
    LP_CHECK(FAILS(chmod("/bin/layer-posix", 0644), EROFS));
    LP_CHECK(FAILS(chown("/bin/layer-posix", 1, 1), EROFS));
    LP_CHECK(FAILS(truncate("/bin/layer-posix", 0), EROFS));
    /* A rename of it is EROFS too (an EXDEV would make `mv` copy it and unlink it). */
    LP_CHECK(FAILS(rename("/bin/layer-posix", "/bin/layer-posix-moved"), EROFS));
    LP_CHECK(FAILS(stat("/bin/layer-posix-moved", &st), ENOENT));
    LP_CHECK(stat("/bin/layer-posix", &st) == 0 && st.st_dev == LAYERED_DEVICE && st.st_size > 4096);
    LP_CHECK((st.st_mode & 07777) == 0755);
    pid_t pid = 0;
    char *argv[] = {"layer-posix", "exit0", NULL};
    LP_CHECK(posix_spawn(&pid, "/bin/layer-posix", NULL, NULL, argv, environ) == 0);
    LP_CHECK(wait_ok(pid) == 0);
    return 0;
}

static int a_read_open_copies_nothing(void) {
    struct stat st;
    char buf[32];
    printf("layer-posix: marker read-begin\n");
    int fd = open("/copyup/read", O_RDONLY);
    LP_CHECK(fd >= 0 && read(fd, buf, sizeof buf) == 10 && memcmp(buf, "read only\n", 10) == 0);
    LP_CHECK(close(fd) == 0);
    LP_CHECK(stat("/copyup/read", &st) == 0 && access("/copyup/read", R_OK) == 0);
    LP_CHECK(has_bytes("/copyup/read", "read only\n") && lstat("/copyup/link", &st) == 0);
    DIR *d = opendir("/copyup");
    LP_CHECK(d != NULL);
    struct names n;
    LP_CHECK(collect(d, &n) == 0 && n.count >= 10);
    closedir(d);
    printf("layer-posix: marker read-end\n");
    return 0;
}

/* User 1000 has no write right on /copyup/read (0644 of root): the open, the truncate and the chmod
 * are refused by the rights of the lower attributes, before a byte is copied. */
static int user_without_write_rights_body(void) {
    if (!FAILS(open("/copyup/read", O_WRONLY), EACCES)) return 2;
    if (!FAILS(open("/copyup/read", O_RDWR | O_TRUNC), EACCES)) return 3;
    if (!FAILS(truncate("/copyup/read", 0), EACCES)) return 4;
    if (!FAILS(chmod("/copyup/read", 0666), EPERM)) return 5;
    return 0;
}

static int a_user_without_write_rights_copies_nothing(void) {
    struct stat st;
    printf("layer-posix: marker deny-begin\n");
    LP_CHECK(as_user(user_without_write_rights_body) == 0);
    printf("layer-posix: marker deny-end\n");
    LP_CHECK(stat("/copyup/read", &st) == 0 && (st.st_mode & 07777) == 0644 && st.st_size == 10);
    return 0;
}

static int two_writers_of_one_file_make_one_copy(void) {
    int gate[2];
    LP_CHECK(pipe(gate) == 0);
    printf("layer-posix: marker two-begin\n");
    pid_t pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        char go;
        if (read(gate[0], &go, 1) != 1) _exit(1);
        int fd = open("/copyup/two", O_WRONLY | O_APPEND);
        if (fd < 0 || write(fd, "child\n", 6) != 6 || close(fd) != 0) _exit(2);
        _exit(0);
    }
    LP_CHECK(write(gate[1], "g", 1) == 1);
    int fd = open("/copyup/two", O_WRONLY | O_APPEND);
    LP_CHECK(fd >= 0 && write(fd, "parent\n", 7) == 7 && close(fd) == 0);
    LP_CHECK(wait_ok(pid) == 0);
    printf("layer-posix: marker two-end\n");
    close(gate[0]);
    close(gate[1]);
    /* Both lines are there, whole, after the 3 MiB of the lower file. */
    struct stat st;
    LP_CHECK(stat("/copyup/two", &st) == 0 && st.st_size == (off_t)(TWO_BYTES + 13));
    char tail[16];
    fd = open("/copyup/two", O_RDONLY);
    LP_CHECK(fd >= 0 && pread(fd, tail, 13, (off_t)TWO_BYTES) == 13 && close(fd) == 0);
    tail[13] = 0;
    LP_CHECK(strcmp(tail, "child\nparent\n") == 0 || strcmp(tail, "parent\nchild\n") == 0);
    return 0;
}

/* A file and a link of the lower set are copied up and renamed: the old name is gone, the new one
 * has the number, owner, mode and bytes of the old, a directory and a program are EXDEV. */
static int lower_names_are_renamed(void) {
    struct stat before, after, lbefore;
    char text[16];
    LP_CHECK(stat("/copyup/rn-file", &before) == 0 && has_bytes("/copyup/rn-file", "rename me\n"));
    LP_CHECK((before.st_mode & 07777) == 0640 && before.st_uid == 1000 && before.st_gid == 100);
    LP_CHECK(lstat("/copyup/rn-link", &lbefore) == 0 && S_ISLNK(lbefore.st_mode));
    LP_CHECK(rename("/copyup/rn-file", "/copyup/rn-file2") == 0);
    LP_CHECK(FAILS(stat("/copyup/rn-file", &after), ENOENT));
    LP_CHECK(FAILS(open("/copyup/rn-file", O_RDONLY), ENOENT));
    LP_CHECK(stat("/copyup/rn-file2", &after) == 0 && same_attributes(&before, &after));
    LP_CHECK(same_times(&before, &after) && has_bytes("/copyup/rn-file2", "rename me\n"));
    LP_CHECK(listed("/copyup", "rn-file", 0) && listed("/copyup", "rn-file2", 1));
    /* The link goes the same way. */
    LP_CHECK(rename("/copyup/rn-link", "/copyup/rn-link2") == 0);
    LP_CHECK(FAILS(lstat("/copyup/rn-link", &after), ENOENT));
    LP_CHECK(lstat("/copyup/rn-link2", &after) == 0 && S_ISLNK(after.st_mode) && after.st_ino == lbefore.st_ino);
    LP_CHECK(readlink("/copyup/rn-link2", text, sizeof text) == 7 && memcmp(text, "rn-file", 7) == 0);
    LP_CHECK(listed("/copyup", "rn-link", 0) && listed("/copyup", "rn-link2", 1));
    /* Out of the lower directory into the layer's, over a name the layer deleted. */
    LP_CHECK(rename("/copyup/rn-move", "/etc/layer-hidden") == 0 && has_bytes("/etc/layer-hidden", "move me\n"));
    LP_CHECK(FAILS(stat("/copyup/rn-move", &after), ENOENT));
    /* A lower directory is EXDEV and a lower program is EROFS (it is never copied, and `mv` must not
     * copy and unlink it), and nothing changes for them. */
    LP_CHECK(FAILS(rename("/copyup/dir", "/copyup/dir-renamed"), EXDEV));
    LP_CHECK(FAILS(rename("/bin/layer-posix", "/bin/layer-posix-renamed"), EROFS));
    LP_CHECK(stat("/copyup/dir", &after) == 0 && stat("/bin/layer-posix", &after) == 0);
    LP_CHECK(FAILS(stat("/bin/layer-posix-renamed", &after), ENOENT));
    return 0;
}

static volatile sig_atomic_t alarmed;
static void on_alarm(int sig) {
    (void)sig;
    alarmed++;
}

/* The first byte of the file and a byte after its middle are the lower file's. */
static int is_the_big_file(const char *path) {
    unsigned char b[6];
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size != (off_t)BIG_BYTES) return 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    /* The four bytes the probe wrote at the start, then the lower file's bytes. */
    int ok = pread(fd, b, 6, 0) == 6 && memcmp(b, "HEAD", 4) == 0 && b[4] == BIG_BYTE(4) &&
             b[5] == BIG_BYTE(5) &&
             pread(fd, b, 1, (off_t)(BIG_BYTES / 2 + 5)) == 1 && b[0] == BIG_BYTE(BIG_BYTES / 2 + 5) &&
             pread(fd, b, 1, (off_t)(BIG_BYTES - 1)) == 1 && b[0] == BIG_BYTE(BIG_BYTES - 1);
    close(fd);
    return ok;
}

/* A signal during the wait for the copy of 16 MiB (the copy takes the time of the disk, the timer
 * fires at 200 ms): without SA_RESTART the open ends with EINTR and the copy goes on in the layer
 * service (the open asked again takes the copy that is there); with SA_RESTART the open goes on and
 * returns the descriptor. */
static int a_signal_during_the_wait(const char *path, int restart) {
    struct sigaction sa;
    struct sigevent ev;
    struct itimerspec timer = {{0, 0}, {0, 200000000}};
    struct itimerspec off = {{0, 0}, {0, 0}};
    timer_t clock_timer;
    memset(&sa, 0, sizeof sa);
    memset(&ev, 0, sizeof ev);
    ev.sigev_notify = SIGEV_SIGNAL;
    ev.sigev_signo = SIGALRM;
    sa.sa_handler = on_alarm;
    sa.sa_flags = restart ? SA_RESTART : 0;
    sigemptyset(&sa.sa_mask);
    LP_CHECK(sigaction(SIGALRM, &sa, NULL) == 0);
    alarmed = 0;
    LP_CHECK(timer_create(CLOCK_MONOTONIC, &ev, &clock_timer) == 0);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    LP_CHECK(timer_settime(clock_timer, 0, &timer, NULL) == 0);
    int fd = open(path, O_WRONLY);
    int err = errno;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    printf("layer-posix: the open of the file of 16 MiB took %ld ms\n", (long)((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000));
    timer_settime(clock_timer, 0, &off, NULL);
    timer_delete(clock_timer);
    if (restart) {
        if (fd < 0) printf("layer-posix: the open ended with errno %d\n", err);
        LP_CHECK(fd >= 0 && alarmed >= 1);
    } else {
        if (fd >= 0 || err != EINTR) printf("layer-posix: the open gave %d, errno %d\n", fd, err);
        LP_CHECK(fd == -1 && err == EINTR && alarmed == 1);
        fd = open(path, O_WRONLY);
        LP_CHECK(fd >= 0);
    }
    /* The file is written at its start only: its size is past the limit of a program's writes
     * (SIGXFSZ for a write that grows it). The write is read back by `is_the_big_file`. */
    LP_CHECK(pwrite(fd, "HEAD", 4, 0) == 4);
    LP_CHECK(close(fd) == 0);
    LP_CHECK(is_the_big_file(path));
    return 0;
}

static int signal_without_restart(void) {
    return a_signal_during_the_wait("/copyup/big1", 0);
}

static int signal_with_restart(void) {
    return a_signal_during_the_wait("/copyup/big2", 1);
}

/* The numbers of the copies go to a file of the layer for the second boot. */
/* The copy waits of this process that ended by the timer, one line each (ticket, the time the expiry
 * was taken and the deadline), for the host to find the telling of the service for the same wait. */
static void print_timer_endings(void) {
    unsigned long long ticket, armed, fired;
    if (lp_told_late()) printf("layer-posix: held waits told late %u\n", lp_told_late());
    for (unsigned i = 0; i < 8; i++) {
        if (!lp_timer_end(i, &ticket, &armed, &fired)) break;
        printf("layer-posix: a wait for a copy ended by the timer: ticket %llu at %llu ms, armed for %llu ms\n",
               ticket, fired, armed);
    }
    fflush(stdout);
}

static int the_numbers_are_kept(void) {
    char text[NUMBERED * 48];
    size_t at = 0;
    for (int i = 0; i < NUMBERED; i++) {
        struct stat st;
        LP_CHECK(lstat(numbered_paths[i], &st) == 0 && st.st_dev == LAYERED_DEVICE);
        at += (size_t)snprintf(text + at, sizeof text - at, "%s %llx\n", numbered_paths[i], (unsigned long long)st.st_ino);
    }
    int fd = open("/etc/copy-numbers", O_CREAT | O_WRONLY | O_EXCL, 0644);
    LP_CHECK(fd >= 0 && write(fd, text, at) == (ssize_t)at && close(fd) == 0);
    return 0;
}

static int copy_first(void) {
    if (lp_session() != 0) {
        printf("layer-posix: the program started with a session\n");
        failures++;
    }
    run_check("a lower file that is written is copied up", copy_of_a_written_file);
    run_check("the copy keeps the owner, the mode, the times and the number", the_copy_keeps_the_attributes);
    run_check("a cut open makes an empty copy with the lower attributes", a_cut_open_makes_an_empty_copy);
    run_check("chmod, chown, utimensat and truncate of a lower file copy it up", changes_of_a_lower_file);
    run_check("chmod, chown and utimensat of a lower directory keep its number", changes_of_a_lower_directory);
    run_check("lchown of a lower link copies the link", lchown_of_a_lower_link);
    run_check("a lower program is never copied up and still runs", a_lower_program_is_never_copied_and_still_runs);
    run_check("a read open copies nothing", a_read_open_copies_nothing);
    run_check("a user without write rights is refused and nothing is copied", a_user_without_write_rights_copies_nothing);
    run_check("two writers of one file make one copy", two_writers_of_one_file_make_one_copy);
    run_check("a signal during the wait of a copy is EINTR without SA_RESTART", signal_without_restart);
    run_check("a signal during the wait of a copy goes on with SA_RESTART", signal_with_restart);
    run_check("the numbers of the copies are kept", the_numbers_are_kept);
    run_check("a lower file and a lower link are renamed after their copy with a mark on the old name", lower_names_are_renamed);
    /* The recheck of the waiters hides a lost notification: every wait for a copy that the service
     * held ended by its notification. */
    {
        unsigned notified = lp_wait_ends(0, 0), timed = lp_wait_ends(0, 1);
        printf("layer-posix: held waits for a copy ended by the notification %u, by the timer %u\n", notified, timed);
        if (lp_told_late()) printf("layer-posix: held waits told late %u\n", lp_told_late());
        /* The host judges each ending by the timer against the telling of the service for the same
         * ticket (a stall of the host may delay the service's step past the 250 ms of the timer):
         * the lines give it the ticket and the time of each. */
        for (unsigned i = 0; i < timed && i < 8; i++) {
            unsigned long long ticket, armed, fired;
            if (lp_timer_end(i, &ticket, &armed, &fired))
                printf("layer-posix: a wait for a copy ended by the timer: ticket %llu at %llu ms, armed for %llu ms\n",
                       ticket, fired, armed);
        }
    }
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: copy checks passed\n");
    return 0;
}

/* The second boot: the copies are the layer's, with the numbers they had, and what they hold. */
static int the_copies_are_kept(void) {
    char text[NUMBERED * 48 + 1];
    long n = read_file("/etc/copy-numbers", text, sizeof text);
    LP_CHECK(n > 0);
    char *line = text;
    for (int i = 0; i < NUMBERED; i++) {
        char *end = strchr(line, '\n');
        LP_CHECK(end != NULL);
        *end = 0;
        char *space = strrchr(line, ' ');
        LP_CHECK(space != NULL);
        *space = 0;
        LP_CHECK(strcmp(line, numbered_paths[i]) == 0);
        unsigned long long ino = strtoull(space + 1, NULL, 16);
        struct stat st;
        LP_CHECK(lstat(line, &st) == 0 && st.st_dev == LAYERED_DEVICE);
        if ((unsigned long long)st.st_ino != ino) printf("layer-posix: %s has number %llx, was %llx\n", line, (unsigned long long)st.st_ino, ino);
        LP_CHECK((unsigned long long)st.st_ino == ino);
        line = end + 1;
    }
    struct stat st;
    LP_CHECK(has_bytes("/copyup/append", "lower line\nadded\n") && has_bytes("/copyup/trunc", "new\n"));
    LP_CHECK(has_bytes("/copyup/chmod", "chmod me\n") && has_bytes("/copyup/trunc2", "trun"));
    LP_CHECK(stat("/copyup/attrs", &st) == 0 && (st.st_mode & 07777) == 0751 && st.st_uid == 1001);
    LP_CHECK(stat("/copyup/chmod", &st) == 0 && (st.st_mode & 07777) == 0600);
    LP_CHECK(stat("/copyup/dir", &st) == 0 && (st.st_mode & 07777) == 0700 && st.st_uid == 1003);
    LP_CHECK(lstat("/copyup/link", &st) == 0 && st.st_uid == 1005 && S_ISLNK(st.st_mode));
    LP_CHECK(is_the_big_file("/copyup/big1") && is_the_big_file("/copyup/big2"));
    /* The directory of the layer shows its lower name still. */
    LP_CHECK(has_bytes("/copyup/dir/in", "inside\n"));
    /* The renamed lower names are renamed still, with the old names marked deleted. */
    char link[16];
    LP_CHECK(FAILS(stat("/copyup/rn-file", &st), ENOENT) && has_bytes("/copyup/rn-file2", "rename me\n"));
    LP_CHECK(FAILS(lstat("/copyup/rn-link", &st), ENOENT) && lstat("/copyup/rn-link2", &st) == 0);
    LP_CHECK(readlink("/copyup/rn-link2", link, sizeof link) == 7);
    LP_CHECK(FAILS(stat("/copyup/rn-move", &st), ENOENT) && has_bytes("/etc/layer-hidden", "move me\n"));
    LP_CHECK(listed("/copyup", "rn-file", 0) && listed("/copyup", "rn-file2", 1) && listed("/copyup", "rn-link", 0));
    /* A file that is already the layer's is written without a copy. */
    int fd = open("/copyup/append", O_WRONLY | O_APPEND);
    LP_CHECK(fd >= 0 && write(fd, "again\n", 6) == 6 && close(fd) == 0);
    LP_CHECK(has_bytes("/copyup/append", "lower line\nadded\nagain\n"));
    return 0;
}

static int copyreread_first(void) {
    run_check("the copies are the layer's with the numbers they had", the_copies_are_kept);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: copy reread checks passed\n");
    return 0;
}

/* ---- the race phase: names that change while a copy goes on (the role "copyrace"), a volume too
 * small for a copy (the roles "copyfull" and "copyfullreread"), and the cut of the power in the
 * middle of a copy (the roles "cut" and "cutverify", `cargo xtask layer-cut copy`) ---- */

#define RACE_BYTES (3UL << 20)
#define SMALL_BYTES (1UL << 20)
#define FULL_BYTES (20UL << 20)
#define CUT_BYTES (200UL << 10)
#define FILES_MORE 14

/* Whether the file at `path` is `len` bytes of the pattern, after `skip` bytes at the start that the
 * probe wrote itself. */
static int has_pattern(const char *path, size_t len, size_t skip) {
    static unsigned char buf[65536];
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size != (off_t)len) return 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    size_t at = 0;
    int ok = 1;
    while (ok && at < len) {
        ssize_t got = read(fd, buf, sizeof buf);
        if (got <= 0) {
            ok = 0;
            break;
        }
        for (ssize_t i = 0; i < got; i++) {
            if ((size_t)(at + (size_t)i) >= skip && buf[i] != BIG_BYTE(at + (size_t)i)) {
                ok = 0;
                break;
            }
        }
        at += (size_t)got;
    }
    close(fd);
    return ok && at == len;
}

/* A child that renames `from` to `to` and ends with 0 when it did, 1 for ENOENT, 2 otherwise. */
static pid_t rename_child(const char *from, const char *to, unsigned delay_ms) {
    pid_t pid = fork();
    if (pid != 0) return pid;
    if (delay_ms != 0) {
        struct timespec nap = {0, (long)delay_ms * 1000000L};
        nanosleep(&nap, NULL);
    }
    if (rename(from, to) == 0) _exit(0);
    _exit(errno == ENOENT ? 1 : 2);
}

static void nap_ms(long ms) {
    struct timespec nap = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&nap, NULL);
}

static long mono_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long)(now.tv_sec * 1000 + now.tv_nsec / 1000000);
}

/* A child that renames `from` to `to`, tells the parent through `fds` the time it begins (a long
 * word) and the time the rename returned, and ends as `rename_child` does. The parent acts between
 * the two times, so the copy that the rename waits for is running when it does: the rename that
 * returned before the parent acted would show the race was missed. */
static pid_t timed_rename_child(const char *from, const char *to, int fds[2]) {
    if (pipe(fds) != 0) return -1;
    pid_t pid = fork();
    if (pid != 0) return pid;
    long begin = mono_ms();
    if (write(fds[1], &begin, sizeof begin) != (ssize_t)sizeof begin) _exit(3);
    int done = rename(from, to);
    int err = errno;
    long end = mono_ms();
    if (write(fds[1], &end, sizeof end) != (ssize_t)sizeof end) _exit(3);
    if (done == 0) _exit(0);
    _exit(err == ENOENT ? 1 : 2);
}

/* Waits until the child has begun its rename (the request is at the service a moment later), then
 * runs `act`; true when the rename was still waiting for its copy as `act` ended. */
static int act_during_the_wait(int fds[2], int (*act)(void), int *acted) {
    long begin = 0, end = 0;
    if (read(fds[0], &begin, sizeof begin) != (ssize_t)sizeof begin) return 0;
    nap_ms(30);
    *acted = act();
    long at = mono_ms();
    if (read(fds[0], &end, sizeof end) != (ssize_t)sizeof end) return 0;
    printf("layer-posix: the rename began at %ld ms, the change was made at %ld, the rename returned at %ld\n", begin, at, end);
    return end > at;
}

static int unlink_rc_a(void) {
    return unlink("/race/rc-a") == 0;
}

static int a_name_deleted_during_the_copy_of_a_rename_stays_deleted(void) {
    struct stat st;
    int fds[2], acted = 0;
    pid_t child = timed_rename_child("/race/rc-a", "/race/rc-a2", fds);
    LP_CHECK(child > 0);
    int waiting = act_during_the_wait(fds, unlink_rc_a, &acted);
    /* The rename that waited for the copy asks again and finds no name. */
    int code = wait_ok(child);
    LP_CHECK(acted && waiting);
    LP_CHECK(code == 1);
    LP_CHECK(FAILS(stat("/race/rc-a", &st), ENOENT) && FAILS(stat("/race/rc-a2", &st), ENOENT));
    LP_CHECK(listed("/race", "rc-a", 0) && listed("/race", "rc-a2", 0));
    return 0;
}

static int unlink_and_make_rc_b(void) {
    return unlink("/race/rc-b") == 0 && put_file("/race/rc-b", "mine\n", 0644) == 0;
}

static int a_name_made_during_the_copy_of_a_rename_is_the_one_that_moves(void) {
    struct stat st;
    int fds[2], acted = 0;
    pid_t child = timed_rename_child("/race/rc-b", "/race/rc-b2", fds);
    LP_CHECK(child > 0);
    int waiting = act_during_the_wait(fds, unlink_and_make_rc_b, &acted);
    int code = wait_ok(child);
    LP_CHECK(acted && waiting);
    LP_CHECK(code == 0);
    LP_CHECK(has_bytes("/race/rc-b2", "mine\n") && FAILS(stat("/race/rc-b", &st), ENOENT));
    LP_CHECK(listed("/race", "rc-b", 0) && listed("/race", "rc-b2", 1));
    return 0;
}

static int two_renames_of_one_file_make_one_move(void) {
    struct stat st;
    pid_t one = rename_child("/race/rc-c", "/race/rc-c1", 0);
    pid_t two = rename_child("/race/rc-c", "/race/rc-c2", 0);
    LP_CHECK(one > 0 && two > 0);
    int a = wait_ok(one), b = wait_ok(two);
    LP_CHECK((a == 0 && b == 1) || (a == 1 && b == 0));
    int first = stat("/race/rc-c1", &st) == 0, second = stat("/race/rc-c2", &st) == 0;
    LP_CHECK(first + second == 1);
    LP_CHECK(has_pattern(first ? "/race/rc-c1" : "/race/rc-c2", RACE_BYTES, 0));
    LP_CHECK(FAILS(stat("/race/rc-c", &st), ENOENT) && listed("/race", "rc-c", 0));
    return 0;
}

struct more_task {
    char path[32];
    int result;
    int step;
    int err;
    long began;
    long ended;
};

static void *more_writer(void *arg) {
    struct more_task *task = arg;
    task->began = mono_ms();
    task->result = 1;
    int fd = open(task->path, O_WRONLY);
    if (fd < 0) {
        task->step = 1;
    } else if (pwrite(fd, "HEAD", 4, 0) != 4) {
        task->step = 2;
    } else if (close(fd) != 0) {
        task->step = 3;
    } else {
        task->result = 0;
    }
    task->err = task->result ? errno : 0;
    task->ended = mono_ms();
    return NULL;
}

/* Fourteen threads open fourteen files for writing at once: twelve copies fit the table, the others
 * are told STARTING and ask again until a place is free. */
static int more_files_than_places_for_copies_are_all_copied(void) {
    static struct more_task tasks[FILES_MORE];
    pthread_t threads[FILES_MORE];
    pthread_attr_t attr;
    LP_CHECK(pthread_attr_init(&attr) == 0 && pthread_attr_setstacksize(&attr, 64 * 1024) == 0);
    for (int i = 0; i < FILES_MORE; i++) {
        snprintf(tasks[i].path, sizeof tasks[i].path, "/race/f%02d", i);
        tasks[i].result = -1;
        int made = pthread_create(&threads[i], &attr, more_writer, &tasks[i]);
        if (made != 0) printf("layer-posix: pthread_create of thread %d of %d gives %d\n", i, FILES_MORE, made);
        LP_CHECK(made == 0);
    }
    int bad = 0;
    for (int i = 0; i < FILES_MORE; i++) {
        LP_CHECK(pthread_join(threads[i], NULL) == 0);
        if (tasks[i].result != 0) {
            bad++;
            printf("layer-posix: %s failed at step %d (1 open, 2 pwrite, 3 close) with errno %d after %ld ms\n", tasks[i].path, tasks[i].step, tasks[i].err, tasks[i].ended - tasks[i].began);
        }
    }
    LP_CHECK(bad == 0);
    for (int i = 0; i < FILES_MORE; i++) {
        if (!has_pattern(tasks[i].path, SMALL_BYTES, 4)) printf("layer-posix: %s is not the lower file\n", tasks[i].path);
        LP_CHECK(has_pattern(tasks[i].path, SMALL_BYTES, 4));
    }
    return 0;
}

static int race_first(void) {
    if (lp_session() != 0) {
        printf("layer-posix: the program started with a session\n");
        failures++;
    }
    run_check("a name deleted during the copy of a rename stays deleted", a_name_deleted_during_the_copy_of_a_rename_stays_deleted);
    run_check("a name made during the copy of a rename is the one that moves", a_name_made_during_the_copy_of_a_rename_is_the_one_that_moves);
    run_check("two renames of one file make one move", two_renames_of_one_file_make_one_move);
    run_check("more files than places for copies are all copied", more_files_than_places_for_copies_are_all_copied);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: copy race checks passed\n");
    return 0;
}

/* ---- the full table of copies (the role "copyplace", `cargo xtask layer-posix copyfull`): fourteen
 * processes make the first write to a file of their own at once. The table holds twelve copies, so
 * two requests find it full and wait for a place (the event COPY PLACE); the layer service of the
 * probe ends each copy 7 s late (`probe-slow-copy`), so a place frees after longer than the window of
 * 6.2 s that an answer STARTING would give. ---- */

#define PLACE_FILES 14
#define PLACE_BYTES (1UL << 20)

struct place_result {
    int ok;
    int err;
    long ms;
    unsigned notified, timed; /* the waits for a copy that the service held: by its notification, by the recheck */
};

/* The first write to the file `i` of /place: whether it was done, its errno, the milliseconds it took. */
static void place_write(int i, struct place_result *r) {
    char path[32];
    struct timespec t0, t1;
    snprintf(path, sizeof path, "/place/p%02d", i);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int fd = open(path, O_WRONLY);
    r->ok = fd >= 0 && pwrite(fd, "HEAD", 4, 0) == 4 && close(fd) == 0;
    r->err = r->ok ? 0 : errno;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    r->ms = (t1.tv_sec - t0.tv_sec) * 1000L + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
}

struct place_thread {
    int index;
    struct place_result result;
};

static void *place_thread_main(void *arg) {
    struct place_thread *t = arg;
    place_write(t->index, &t->result);
    return NULL;
}

/* Twelve children and the two threads of this process (one session, as the guest has room for
 * thirteen children only) write at once. */
#define PLACE_KIDS 12

static int fourteen_writers_make_the_first_write_to_their_own_file_at_once(void) {
    int res[PLACE_KIDS][2];
    pid_t kids[PLACE_KIDS];
    for (int i = 0; i < PLACE_KIDS; i++) {
        LP_CHECK(pipe(res[i]) == 0);
        kids[i] = fork();
        LP_CHECK(kids[i] >= 0);
        if (kids[i] == 0) {
            struct place_result r = {0, 0, 0, 0, 0};
            place_write(i, &r);
            r.notified = lp_wait_ends(0, 0);
            r.timed = lp_wait_ends(0, 1);
            print_timer_endings();
            if (write(res[i][1], &r, sizeof r) != (ssize_t)sizeof r) _exit(3);
            _exit(0);
        }
    }
    static struct place_thread threads_data[PLACE_FILES - PLACE_KIDS];
    pthread_t threads[PLACE_FILES - PLACE_KIDS];
    pthread_attr_t attr;
    LP_CHECK(pthread_attr_init(&attr) == 0 && pthread_attr_setstacksize(&attr, 64 * 1024) == 0);
    for (int i = PLACE_KIDS; i < PLACE_FILES; i++) {
        threads_data[i - PLACE_KIDS].index = i;
        LP_CHECK(pthread_create(&threads[i - PLACE_KIDS], &attr, place_thread_main, &threads_data[i - PLACE_KIDS]) == 0);
    }
    int failed = 0, eio = 0, other = 0;
    long longest = 0, shortest = -1;
    unsigned notified = 0, timed = 0;
    for (int i = 0; i < PLACE_FILES; i++) {
        struct place_result r;
        if (i < PLACE_KIDS) {
            LP_CHECK(read(res[i][0], &r, sizeof r) == (ssize_t)sizeof r);
            LP_CHECK(wait_ok(kids[i]) == 0);
        } else {
            LP_CHECK(pthread_join(threads[i - PLACE_KIDS], NULL) == 0);
            r = threads_data[i - PLACE_KIDS].result;
            r.notified = r.timed = 0;
        }
        notified += r.notified;
        timed += r.timed;
        if (!r.ok) {
            failed++;
            if (r.err == EIO) eio++; else other++;
        }
        if (r.ms > longest) longest = r.ms;
        if (shortest < 0 || r.ms < shortest) shortest = r.ms;
    }
    /* The two threads of this process count in its own table of waits. */
    notified += lp_wait_ends(0, 0);
    timed += lp_wait_ends(0, 1);
    print_timer_endings();
    /* The service prints its line of the waiters it told at the first request that comes half a
     * second after the last change. */
    nanosleep(&(struct timespec){0, 700000000}, NULL);
    struct stat settle;
    (void)stat("/place", &settle);
    printf("layer-posix: copyplace: %d writes, %d failed (%d EIO, %d other), longest wait %ld ms, shortest %ld ms, waits ended by the notification %u, by the timer %u\n",
           PLACE_FILES, failed, eio, other, longest, shortest, notified, timed);
    LP_CHECK(failed == 0);
    for (int i = 0; i < PLACE_FILES; i++) {
        char path[32];
        snprintf(path, sizeof path, "/place/p%02d", i);
        if (!has_pattern(path, PLACE_BYTES, 4)) printf("layer-posix: %s is not the lower file\n", path);
        LP_CHECK(has_pattern(path, PLACE_BYTES, 4));
    }
    return 0;
}

static int place_first(void) {
    if (lp_session() != 0) {
        printf("layer-posix: the program started with a session\n");
        failures++;
    }
    run_check("fourteen writers make the first write to their own file at once", fourteen_writers_make_the_first_write_to_their_own_file_at_once);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: copy place checks passed\n");
    return 0;
}

/* The volume holds 16 MiB and the lower file 20 MiB: the copy runs out of space. Every waiter is told
 * ENOSPC, the lower file reads on, and nothing is left of the copy. */
static int a_copy_without_space_is_enospc_for_every_waiter(void) {
    pid_t child = fork();
    LP_CHECK(child >= 0);
    if (child == 0) {
        int fd = open("/full/big", O_WRONLY);
        _exit(fd == -1 && errno == ENOSPC ? 0 : 1);
    }
    int fd = open("/full/big", O_WRONLY);
    int err = errno;
    if (fd >= 0 || err != ENOSPC) printf("layer-posix: the open gave %d, errno %d\n", fd, err);
    LP_CHECK(fd == -1 && err == ENOSPC);
    LP_CHECK(wait_ok(child) == 0);
    /* A rename waits for the same copy and gets the same answer. */
    LP_CHECK(FAILS(rename("/full/big", "/full/big2"), ENOSPC));
    return 0;
}

static int the_lower_file_is_whole_after_a_copy_without_space(void) {
    struct stat st;
    LP_CHECK(stat("/full/big", &st) == 0 && st.st_size == (off_t)FULL_BYTES);
    LP_CHECK(has_pattern("/full/big", FULL_BYTES, 0));
    LP_CHECK(FAILS(stat("/full/big2", &st), ENOENT) && listed("/full", "big", 1) && listed("/full", "big2", 0));
    /* The reaper removes what the copy left in work/: a file of 64 KiB can be made on the volume
     * again (the statvfs of the data file service lags behind the removal, so the space is tried). */
    static char block[65536];
    int made = 0;
    for (long waited = 0; waited < 30000 && !made; waited += 100) {
        int fd = open("/data/space-probe", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd >= 0) {
            made = write(fd, block, sizeof block) == (ssize_t)sizeof block && fsync(fd) == 0;
            close(fd);
            unlink("/data/space-probe");
        }
        if (!made) nap_ms(100);
    }
    LP_CHECK(made);
    return 0;
}

static int full_first(void) {
    run_check("a copy without space is ENOSPC for every waiter and for a rename", a_copy_without_space_is_enospc_for_every_waiter);
    run_check("the lower file is whole after a copy without space", the_lower_file_is_whole_after_a_copy_without_space);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: copy full checks passed\n");
    return 0;
}

static int the_lower_file_is_whole_and_the_copy_is_tried_again(void) {
    struct stat st;
    LP_CHECK(stat("/full/big", &st) == 0 && has_pattern("/full/big", FULL_BYTES, 0));
    LP_CHECK(FAILS(open("/full/big", O_WRONLY), ENOSPC));
    LP_CHECK(has_pattern("/full/big", FULL_BYTES, 0));
    return 0;
}

static int fullreread_first(void) {
    run_check("the lower file is whole and the copy is tried again", the_lower_file_is_whole_and_the_copy_is_tried_again);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: copy full reread checks passed\n");
    return 0;
}

/* The cut: a copy up (open for writing) of /cutup/a and the rename of /cutup/b. The service built
 * for `layer-cut` stops at its point and the host kills the machine; the probe after it finds the
 * names as one of the two states a cut allows. */
static int cut_first(void) {
    struct stat st;
    if (put_file("/cutup/seed", "seed\n", 0644) != 0 || stat("/cutup/seed", &st) != 0) {
        printf("layer-posix: the seed was not made\n");
        return 20;
    }
    printf("layer-posix: cut begins\n");
    fflush(stdout);
    int fd = open("/cutup/a", O_WRONLY);
    if (fd < 0 || close(fd) != 0) {
        printf("layer-posix: the open of /cutup/a ended with errno %d\n", errno);
        return 20;
    }
    printf("layer-posix: cut copy up done\n");
    fflush(stdout);
    if (rename("/cutup/b", "/cutup/b2") != 0) {
        printf("layer-posix: the rename of /cutup/b ended with errno %d\n", errno);
        return 20;
    }
    printf("layer-posix: cut rename done\n");
    return 0;
}

static int cut_attributes(const char *path, mode_t mode, uid_t uid, gid_t gid) {
    struct stat st;
    return stat(path, &st) == 0 && (st.st_mode & 07777) == mode && st.st_uid == uid && st.st_gid == gid &&
           st.st_dev == LAYERED_DEVICE;
}

static int the_copied_file_is_whole_with_the_lower_attributes(void) {
    LP_CHECK(has_bytes("/cutup/seed", "seed\n"));
    LP_CHECK(has_pattern("/cutup/a", CUT_BYTES, 0));
    LP_CHECK(cut_attributes("/cutup/a", 0640, 1000, 100));
    LP_CHECK(listed("/cutup", "a", 1));
    return 0;
}

static int the_renamed_file_has_the_old_name_or_the_new_never_both_and_never_torn(void) {
    struct stat st;
    int old = stat("/cutup/b", &st) == 0;
    int moved = stat("/cutup/b2", &st) == 0;
    printf("layer-posix: cut found the old name %d, the new name %d\n", old, moved);
    LP_CHECK(old + moved == 1);
    const char *path = old ? "/cutup/b" : "/cutup/b2";
    LP_CHECK(has_pattern(path, CUT_BYTES, 0));
    LP_CHECK(cut_attributes(path, 0600, 1001, 101));
    LP_CHECK(listed("/cutup", "b", old) && listed("/cutup", "b2", moved));
    return 0;
}

static int the_rename_that_was_cut_goes_through_when_it_is_asked_again(void) {
    struct stat st;
    if (stat("/cutup/b", &st) == 0) {
        LP_CHECK(rename("/cutup/b", "/cutup/b2") == 0);
    } else {
        LP_CHECK(FAILS(rename("/cutup/b", "/cutup/b2"), ENOENT));
    }
    LP_CHECK(FAILS(stat("/cutup/b", &st), ENOENT) && has_pattern("/cutup/b2", CUT_BYTES, 0));
    LP_CHECK(cut_attributes("/cutup/b2", 0600, 1001, 101));
    LP_CHECK(listed("/cutup", "b", 0) && listed("/cutup", "b2", 1));
    int fd = open("/cutup/a", O_WRONLY);
    LP_CHECK(fd >= 0 && close(fd) == 0 && has_pattern("/cutup/a", CUT_BYTES, 0));
    return 0;
}

static int cutverify_first(void) {
    run_check("the copied file is whole with the lower attributes", the_copied_file_is_whole_with_the_lower_attributes);
    run_check("the renamed file has the old name or the new, never both and never torn", the_renamed_file_has_the_old_name_or_the_new_never_both_and_never_torn);
    run_check("the rename that was cut goes through when it is asked again", the_rename_that_was_cut_goes_through_when_it_is_asked_again);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: cut verify checks passed\n");
    return 0;
}

/* O_SYNC on the layered root (#1867): four files of the layer of the user take a write that must
 * be on the disk when it returns. The descriptors stay open, the host kills the machine on the line
 * `sync cut now`, and the next boot reads the files. */
static int synced_write(int fd) {
    return fd >= 0 && write(fd, "synced\n", 7) == 7;
}

static int sync_first(void) {
    if (put_file("/cutsync/upper", "before\n", 0644) != 0 ||
        put_file("/cutsync/set", "before\n", 0644) != 0) {
        printf("layer-posix: the files of the sync were not made\n");
        return 20;
    }
    int set = open("/cutsync/set", O_WRONLY);
    if (set < 0 || fcntl(set, F_SETFL, O_SYNC) != 0 || (fcntl(set, F_GETFL) & O_SYNC) != O_SYNC ||
        !synced_write(set) ||
        !synced_write(open("/cutsync/new", O_WRONLY | O_CREAT | O_EXCL | O_SYNC, 0644)) ||
        !synced_write(open("/cutsync/lower", O_WRONLY | O_SYNC)) ||
        !synced_write(open("/cutsync/upper", O_WRONLY | O_SYNC))) {
        printf("layer-posix: a synced write ended with errno %d\n", errno);
        return 20;
    }
    printf("layer-posix: sync cut now\n");
    fflush(stdout);
    for (;;) pause();
}

static int a_new_file_opened_with_o_sync_is_on_the_disk(void) {
    LP_CHECK(has_bytes("/cutsync/new", "synced\n"));
    return 0;
}

static int a_lower_file_opened_with_o_sync_is_on_the_disk(void) {
    LP_CHECK(has_bytes("/cutsync/lower", "synced\n"));
    return 0;
}

static int an_upper_file_opened_with_o_sync_is_on_the_disk(void) {
    LP_CHECK(has_bytes("/cutsync/upper", "synced\n"));
    return 0;
}

static int a_file_given_o_sync_by_fcntl_is_on_the_disk(void) {
    LP_CHECK(has_bytes("/cutsync/set", "synced\n"));
    return 0;
}

static int syncverify_first(void) {
    run_check("a new file opened with O_SYNC is on the disk", a_new_file_opened_with_o_sync_is_on_the_disk);
    run_check("a lower file opened with O_SYNC is on the disk", a_lower_file_opened_with_o_sync_is_on_the_disk);
    run_check("an upper file opened with O_SYNC is on the disk", an_upper_file_opened_with_o_sync_is_on_the_disk);
    run_check("a file given O_SYNC by fcntl is on the disk", a_file_given_o_sync_by_fcntl_is_on_the_disk);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: sync verify checks passed\n");
    return 0;
}

/* The program init starts has no code in its map to copy, so it cannot fork (the layer answers
 * ENOSYS); a program the loader starts can. The first role is therefore a launcher: it starts the
 * program from /bin with posix_spawn and passes on how it ended. */
/* ---- the scripts of a layer of the user (the roles "script" and "script-run") ----
 *
 * A name of a layer of the user is no program (EACCES), but a script that starts with `#!` runs
 * through its interpreter: execve and posix_spawn read the line through the layered root, check the
 * right to execute the file, and run the interpreter with its argument, the path of the script and
 * the arguments of the call. The interpreter here is this program (a program of the lower set) in
 * the role "script-run", which checks its own arguments. The path of the interpreter goes through the
 * same check as any program's: a name the layer deletes is ENOENT, a name of the layer is EACCES. */

#define SCRIPT_BODY "#!/bin/layer-posix script-run\nthe rest of the script is not read\n"

/* The role of the interpreter: argv is the interpreter's name, its argument, the path of the script
 * and the arguments the caller gave. */
static int script_run(int argc, char **argv) {
    if (argc != 5) return 31;
    if (strcmp(argv[0], "/bin/layer-posix") != 0) return 32;
    if (strcmp(argv[1], "script-run") != 0) return 33;
    if (strcmp(argv[2], "/scripts/hello") != 0) return 34;
    if (strcmp(argv[3], "one") != 0 || strcmp(argv[4], "two") != 0) return 35;
    return 0;
}

/* Makes the file `path` of the layer with `text` and the mode `mode`. */
static int make_script(const char *path, const char *text, mode_t mode) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode);
    if (fd < 0) return -1;
    size_t length = strlen(text);
    if (write(fd, text, length) != (ssize_t)length) {
        close(fd);
        return -1;
    }
    if (close(fd) != 0 || chmod(path, mode) != 0) return -1;
    return 0;
}

static int a_script_of_the_layer_runs_through_its_interpreter(void) {
    LP_CHECK(mkdir("/scripts", 0755) == 0);
    LP_CHECK(make_script("/scripts/hello", SCRIPT_BODY, 0755) == 0);
    char *argv[] = {"hello", "one", "two", NULL};
    pid_t pid = 0;
    LP_CHECK(posix_spawn(&pid, "/scripts/hello", NULL, NULL, argv, environ) == 0);
    LP_CHECK(wait_ok(pid) == 0);
    pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        execv("/scripts/hello", argv);
        _exit(40 + (errno & 15));
    }
    LP_CHECK(wait_ok(pid) == 0);
    return 0;
}

static int a_script_with_no_execute_bit_is_refused(void) {
    LP_CHECK(make_script("/scripts/plain", SCRIPT_BODY, 0644) == 0);
    char *argv[] = {"plain", "one", "two", NULL};
    pid_t pid = 0;
    LP_CHECK(posix_spawn(&pid, "/scripts/plain", NULL, NULL, argv, environ) == EACCES);
    LP_CHECK(FAILS(execv("/scripts/plain", argv), EACCES));
    /* A file with the execute bit that starts with no `#!` is ENOEXEC (a shell then runs it itself),
     * and one that starts with an ELF header is EACCES: no program runs from a layer of the user. */
    LP_CHECK(make_script("/scripts/data", "not a script\n", 0755) == 0);
    LP_CHECK(posix_spawn(&pid, "/scripts/data", NULL, NULL, argv, environ) == ENOEXEC);
    LP_CHECK(FAILS(execv("/scripts/data", argv), ENOEXEC));
    LP_CHECK(make_script("/scripts/elf", "\x7f" "ELF and nothing more\n", 0755) == 0);
    LP_CHECK(posix_spawn(&pid, "/scripts/elf", NULL, NULL, argv, environ) == EACCES);
    LP_CHECK(FAILS(execv("/scripts/elf", argv), EACCES));
    return 0;
}

static int an_interpreter_the_layer_deletes_is_not_found(void) {
    /* /bin/layer-posix-gone is a file of the lower set that the layer deletes. */
    LP_CHECK(make_script("/scripts/gone", "#!/bin/layer-posix-gone\n", 0755) == 0);
    char *argv[] = {"gone", NULL};
    pid_t pid = 0;
    LP_CHECK(posix_spawn(&pid, "/scripts/gone", NULL, NULL, argv, environ) == ENOENT);
    LP_CHECK(FAILS(execv("/scripts/gone", argv), ENOENT));
    return 0;
}

static int an_interpreter_of_the_layer_is_refused(void) {
    /* The interpreter is a script of the layer: no program runs from a layer of the user. */
    LP_CHECK(make_script("/scripts/nested", "#!/scripts/hello\n", 0755) == 0);
    char *argv[] = {"nested", NULL};
    pid_t pid = 0;
    LP_CHECK(posix_spawn(&pid, "/scripts/nested", NULL, NULL, argv, environ) == EACCES);
    LP_CHECK(FAILS(execv("/scripts/nested", argv), EACCES));
    return 0;
}

/* The role of the interpreter of the set-ID script: a script's set-ID bits are ignored, so the
 * program runs with the identity of the caller (1001), not the owner's (1000). */
static int script_euid(void) {
    if (geteuid() != 1001 || getuid() != 1001 || getegid() != 100) return 51;
    return 0;
}

static int a_set_id_script_runs_with_the_callers_identity(void) {
    LP_CHECK(make_script("/scripts/suid", "#!/bin/layer-posix script-euid\n", 0755) == 0);
    LP_CHECK(chown("/scripts/suid", 1000, 100) == 0 && chmod("/scripts/suid", 04755) == 0);
    struct stat st;
    LP_CHECK(stat("/scripts/suid", &st) == 0 && (st.st_mode & 07777) == 04755 && st.st_uid == 1000);
    pid_t pid = fork();
    LP_CHECK(pid >= 0);
    if (pid == 0) {
        if (setgid(100) != 0 || setuid(1001) != 0) _exit(2);
        char *argv[] = {"suid", NULL};
        execv("/scripts/suid", argv);
        _exit(40 + (errno & 15));
    }
    LP_CHECK(wait_ok(pid) == 0);
    return 0;
}

static int script_first(void) {
    run_check("a script of the layer runs through its interpreter",
              a_script_of_the_layer_runs_through_its_interpreter);
    run_check("a script with no execute bit is refused", a_script_with_no_execute_bit_is_refused);
    run_check("an interpreter the layer deletes is not found", an_interpreter_the_layer_deletes_is_not_found);
    run_check("an interpreter of the layer is refused", an_interpreter_of_the_layer_is_refused);
    run_check("a set-ID script runs with the caller's identity", a_set_id_script_runs_with_the_callers_identity);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: script checks passed\n");
    return 0;
}

/* ---- a machine with no data volume (the role "bare") ----
 *
 * The data file service has no disk, so the layer service answers every SESSION with NO_STORE and
 * the root is the RAM file service's alone: a write goes to memory (the guard of the file service
 * was never asked for), and nothing says the root is layered. */

static int the_root_is_the_file_services_alone(void) {
    struct stat st;
    LP_CHECK(stat("/bin/layer-posix", &st) == 0 && S_ISREG(st.st_mode));
    LP_CHECK(st.st_dev != LAYERED_DEVICE);
    LP_CHECK(stat("/etc/layer-lower", &st) == 0 && st.st_dev != LAYERED_DEVICE);
    /* The layer the volume would have had is not there. */
    LP_CHECK(FAILS(stat("/etc/layer-own", &st), ENOENT));
    return 0;
}

static int a_write_to_the_root_goes_to_memory(void) {
    struct stat st;
    char text[8];
    int fd = open("/etc/bare-new", O_CREAT | O_RDWR, 0644);
    LP_CHECK(fd >= 0 && write(fd, "memory", 6) == 6 && close(fd) == 0);
    LP_CHECK(read_file("/etc/bare-new", text, sizeof text) == 6 && memcmp(text, "memory", 6) == 0);
    LP_CHECK(mkdir("/bare-dir", 0755) == 0 && rename("/etc/bare-new", "/bare-dir/moved") == 0);
    LP_CHECK(stat("/bare-dir/moved", &st) == 0 && st.st_size == 6 && st.st_dev != LAYERED_DEVICE);
    /* The files of the image are the file service's own, immutable: a write is its refusal, and
     * nothing is copied up. */
    LP_CHECK(FAILS(open("/etc/layer-lower", O_WRONLY), EROFS));
    LP_CHECK(unlink("/bare-dir/moved") == 0 && rmdir("/bare-dir") == 0);
    /* statvfs of the root answers with the figures of the file system in memory (stafeto#1678):
     * there is no volume to ask. */
    struct statvfs root;
    LP_CHECK(statvfs("/", &root) == 0 && root.f_blocks > 0);
    int motd = open("/etc/layer-lower", O_RDONLY);
    LP_CHECK(motd >= 0 && fstatvfs(motd, &root) == 0 && close(motd) == 0);
    return 0;
}

/* The links of the lower set are the file service's to follow: the layered argument alone sends no
 * walk to a layer service that is not serving (the break `break-ramfs-bounce-early` does). */
static int the_links_of_the_root_are_followed_by_the_file_service(void) {
    struct stat st;
    LP_CHECK(has_bytes("/lower/ln", "lower keep\n"));
    LP_CHECK(has_bytes("/lowlink/keep", "lower keep\n"));
    LP_CHECK(has_bytes("/lowdir/../lower/keep", "lower keep\n"));
    LP_CHECK(stat("/lowlink", &st) == 0 && S_ISDIR(st.st_mode) && st.st_dev != LAYERED_DEVICE);
    /* A program through a link: the walk of the exec is the file service's too. */
    char *argv[] = {"layer-posix", "exit0", NULL};
    pid_t pid = 0;
    LP_CHECK(posix_spawn(&pid, "/bin/layer-posix-ln", NULL, NULL, argv, environ) == 0);
    LP_CHECK(wait_ok(pid) == 0);
    return 0;
}

static int bare_first(void) {
    run_check("the root is the file service's alone", the_root_is_the_file_services_alone);
    run_check("a write to the root goes to memory", a_write_to_the_root_goes_to_memory);
    run_check("the links of the root are followed by the file service", the_links_of_the_root_are_followed_by_the_file_service);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: bare checks passed\n");
    return 0;
}

/* ---- the stack of layers (the roles "freeze" and "freezereread", `cargo xtask layer-posix freeze`) ----
 *
 * The probe makes names, freezes the live layer with the helper `/bin/layer-names freeze` (a Rust
 * program that speaks to the layer service: exit 0 when the layer was frozen, 3 for a refusal: WRITERS or BUSY) and
 * works on the names of the frozen layer. The second boot, on the same disk, reads what the layers
 * left. */

#define FZ_MANY 60
#define FZ_PROCESSES 3

static int run_helper(const char *a1, const char *a2, const char *a3) {
    char *argv[] = {"layer-names", (char *)a1, (char *)a2, (char *)a3, NULL};
    pid_t pid = 0;
    if (posix_spawn(&pid, "/bin/layer-names", NULL, NULL, argv, environ) != 0) return -1;
    return wait_ok(pid);
}

static int run_helper4(const char *a1, const char *a2, const char *a3, const char *a4) {
    char *argv[] = {"layer-names", (char *)a1, (char *)a2, (char *)a3, (char *)a4, NULL};
    pid_t pid = 0;
    if (posix_spawn(&pid, "/bin/layer-names", NULL, NULL, argv, environ) != 0) return -1;
    return wait_ok(pid);
}

static int make_file(const char *path, const char *bytes) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) return -1;
    size_t n = strlen(bytes);
    int ok = write(fd, bytes, n) == (ssize_t)n;
    return (close(fd) == 0 && ok) ? 0 : -1;
}

static dev_t fz_dev;
static ino_t fz_ino_a;

static int the_layer_is_frozen_with_its_names_in_it(void) {
    char name[64];
    LP_CHECK(mkdir("/fz", 0755) == 0 && mkdir("/fz/dir", 0755) == 0 && mkdir("/fz/empty", 0755) == 0);
    LP_CHECK(mkdir("/fz/odir", 0755) == 0 && mkdir("/fz/many", 0755) == 0);
    LP_CHECK(make_file("/fz/a", "alpha\n") == 0 && make_file("/fz/b", "bravo\n") == 0);
    LP_CHECK(make_file("/fz/dir/c", "charlie\n") == 0 && make_file("/fz/odir/x", "x\n") == 0);
    for (int i = 0; i < FZ_MANY; i++) {
        snprintf(name, sizeof name, "/fz/many/f%02d", i);
        LP_CHECK(make_file(name, "m\n") == 0);
    }
    /* A lower name the layer deletes before the freeze stays deleted after it. */
    LP_CHECK(unlink("/etc/layer-lower") == 0);
    struct stat st;
    /* Two symbolic links, for the frozen layer to hold (the file that holds the text of each). */
    LP_CHECK(symlink("/etc/layer-link-text", "/fz/lnk") == 0);
    LP_CHECK(symlink("/etc/layer-link-text", "/fz/lnkb") == 0);
    LP_CHECK(stat("/fz/a", &st) == 0);
    fz_dev = st.st_dev;
    fz_ino_a = st.st_ino;
    LP_CHECK(run_helper("freeze", "first", NULL) == 0);
    LP_CHECK(run_helper("list", "1", "1") == 0);
    return 0;
}

static int the_names_read_the_same_after_the_freeze(void) {
    struct stat st;
    LP_CHECK(has_bytes("/fz/a", "alpha\n") && has_bytes("/fz/b", "bravo\n"));
    LP_CHECK(has_bytes("/fz/dir/c", "charlie\n"));
    LP_CHECK(stat("/fz/a", &st) == 0);
    LP_CHECK(st.st_ino == fz_ino_a && st.st_dev == fz_dev && st.st_dev == LAYERED_DEVICE);
    LP_CHECK(FAILS(stat("/etc/layer-lower", &st), ENOENT));
    /* A description of a file of a frozen layer changes nothing in the file. */
    int fd = open("/fz/b", O_RDONLY);
    LP_CHECK(fd >= 0);
    LP_CHECK(FAILS(fchmod(fd, 0600), EROFS));
    LP_CHECK(FAILS(fchown(fd, 5, 5), EROFS));
    LP_CHECK(close(fd) == 0);
    return 0;
}

static int a_write_to_a_frozen_file_copies_it_up(void) {
    struct stat st;
    int fd = open("/fz/a", O_WRONLY | O_APPEND);
    LP_CHECK(fd >= 0 && write(fd, "more\n", 5) == 5 && close(fd) == 0);
    LP_CHECK(has_bytes("/fz/a", "alpha\nmore\n"));
    LP_CHECK(stat("/fz/a", &st) == 0 && st.st_ino == fz_ino_a && st.st_dev == LAYERED_DEVICE);
    /* The number is kept for the second boot to compare. */
    char text[32];
    snprintf(text, sizeof text, "%llx\n", (unsigned long long)st.st_ino);
    LP_CHECK(make_file("/fz/ino-a", text) == 0);
    return 0;
}

static int an_unlink_of_a_frozen_name_hides_it(void) {
    struct stat st;
    LP_CHECK(unlink("/fz/b") == 0);
    LP_CHECK(FAILS(stat("/fz/b", &st), ENOENT));
    DIR *d = opendir("/fz");
    LP_CHECK(d != NULL);
    struct names list;
    LP_CHECK(collect(d, &list) == 0);
    closedir(d);
    LP_CHECK(occurrences(&list, "b") == 0 && occurrences(&list, "a") == 1);
    return 0;
}

static int a_rename_of_a_frozen_name_gives_the_new_name_and_hides_the_old(void) {
    struct stat st;
    LP_CHECK(rename("/fz/dir/c", "/fz/dir/c2") == 0);
    LP_CHECK(has_bytes("/fz/dir/c2", "charlie\n"));
    LP_CHECK(FAILS(stat("/fz/dir/c", &st), ENOENT));
    DIR *d = opendir("/fz/dir");
    LP_CHECK(d != NULL);
    struct names list;
    LP_CHECK(collect(d, &list) == 0);
    closedir(d);
    LP_CHECK(occurrences(&list, "c") == 0 && occurrences(&list, "c2") == 1);
    return 0;
}

static int a_directory_made_over_a_removed_frozen_one_is_empty(void) {
    struct stat st;
    LP_CHECK(rmdir("/fz/empty") == 0 && FAILS(stat("/fz/empty", &st), ENOENT));
    LP_CHECK(mkdir("/fz/empty", 0755) == 0);
    DIR *d = opendir("/fz/empty");
    LP_CHECK(d != NULL);
    struct names list;
    LP_CHECK(collect(d, &list) == 0);
    closedir(d);
    LP_CHECK(list.count == 2);
    /* A directory with a file of the frozen layer: the file goes, the directory goes, and the one
     * made in its place has only what is made in it (the layer marks it opaque). */
    LP_CHECK(unlink("/fz/odir/x") == 0 && rmdir("/fz/odir") == 0 && mkdir("/fz/odir", 0755) == 0);
    LP_CHECK(make_file("/fz/odir/y", "y\n") == 0);
    LP_CHECK(FAILS(stat("/fz/odir/x", &st), ENOENT));
    return 0;
}

/* A link of a frozen layer is copied up as a file by a rename and by an lchown: the text and the
 * owner come out right, and the old name of the rename is gone. */
static int a_link_of_a_frozen_layer_is_renamed_and_lchowned(void) {
    char text[64];
    struct stat st;
    const char *want = "/etc/layer-link-text";
    LP_CHECK(rename("/fz/lnk", "/fz/lnk2") == 0);
    ssize_t n = readlink("/fz/lnk2", text, sizeof text - 1);
    LP_CHECK(n == (ssize_t)strlen(want) && memcmp(text, want, (size_t)n) == 0);
    LP_CHECK(FAILS(lstat("/fz/lnk", &st), ENOENT));
    LP_CHECK(lchown("/fz/lnkb", 1234, 100) == 0);
    LP_CHECK(lstat("/fz/lnkb", &st) == 0 && st.st_uid == 1234 && st.st_gid == 100);
    n = readlink("/fz/lnkb", text, sizeof text - 1);
    LP_CHECK(n == (ssize_t)strlen(want) && memcmp(text, want, (size_t)n) == 0);
    return 0;
}

static int a_freeze_with_a_writer_is_busy_and_without_one_goes_through(void) {
    int fd = open("/fz/live", O_CREAT | O_WRONLY, 0644);
    LP_CHECK(fd >= 0 && write(fd, "w\n", 2) == 2);
    LP_CHECK(run_helper("freeze", "busy", NULL) == 3);
    LP_CHECK(close(fd) == 0);
    LP_CHECK(run_helper("freeze", "second", NULL) == 0);
    LP_CHECK(has_bytes("/fz/live", "w\n"));
    LP_CHECK(run_helper("list", "2", "2") == 0);
    return 0;
}

static int sixty_files_of_the_layer_are_open_at_once_in_three_processes(void) {
    int up[2], go[2];
    LP_CHECK(pipe(up) == 0 && pipe(go) == 0);
    pid_t pids[FZ_PROCESSES];
    for (int k = 0; k < FZ_PROCESSES; k++) {
        pids[k] = fork();
        LP_CHECK(pids[k] >= 0);
        if (pids[k] == 0) {
            int fds[FZ_MANY / FZ_PROCESSES];
            char name[64], tell = 'o', fail = 'f', go_on;
            for (int i = 0; i < FZ_MANY / FZ_PROCESSES; i++) {
                snprintf(name, sizeof name, "/fz/many/f%02d", k * (FZ_MANY / FZ_PROCESSES) + i);
                fds[i] = open(name, O_RDONLY);
                if (fds[i] < 0) {
                    (void)!write(up[1], &fail, 1);
                    _exit(10 + (errno & 15));
                }
            }
            (void)!write(up[1], &tell, 1);
            if (read(go[0], &go_on, 1) != 1) _exit(30);
            for (int i = 0; i < FZ_MANY / FZ_PROCESSES; i++) {
                char c;
                if (read(fds[i], &c, 1) != 1 || c != 'm') _exit(31);
            }
            _exit(0);
        }
    }
    int opened = 0, failed = 0;
    for (int k = 0; k < FZ_PROCESSES; k++) {
        char c;
        if (read(up[0], &c, 1) != 1) break;
        if (c == 'o') opened++;
        else failed++;
    }
    for (int k = 0; k < FZ_PROCESSES; k++) {
        char go_on = 'g';
        (void)!write(go[1], &go_on, 1);
    }
    int bad = 0;
    for (int k = 0; k < FZ_PROCESSES; k++)
        if (wait_ok(pids[k]) != 0) bad++;
    LP_CHECK(opened == FZ_PROCESSES && failed == 0 && bad == 0);
    return 0;
}

static int the_directory_of_the_layers_and_its_files_are_hidden(void) {
    struct stat st;
    LP_CHECK(FAILS(stat("/data/.layers/01", &st), ENOENT));
    LP_CHECK(FAILS(stat("/data/.layers/01.MANIFEST", &st), ENOENT));
    LP_CHECK(FAILS(open("/data/.layers/COMPOSITION", O_RDONLY), ENOENT));
    LP_CHECK(FAILS(open("/data/.layers/01/fz/a", O_RDONLY), ENOENT));
    return 0;
}

static int list_offers_the_frozen_layers_and_the_live_one(void) {
    LP_CHECK(run_helper("list", "2", "2") == 0);
    LP_CHECK(run_helper("list", "1", "2") != 0);
    return 0;
}

static int freeze_first(void) {
    if (lp_session() != 0) {
        printf("layer-posix: the program started with a session\n");
        failures++;
    }
    run_check("the live layer is frozen with its names in it", the_layer_is_frozen_with_its_names_in_it);
    run_check("the names read the same after the freeze", the_names_read_the_same_after_the_freeze);
    run_check("a write to a frozen file copies it up", a_write_to_a_frozen_file_copies_it_up);
    run_check("an unlink of a frozen name hides it", an_unlink_of_a_frozen_name_hides_it);
    run_check("a rename of a frozen name gives the new name and hides the old", a_rename_of_a_frozen_name_gives_the_new_name_and_hides_the_old);
    run_check("a directory made over a removed frozen one is empty", a_directory_made_over_a_removed_frozen_one_is_empty);
    run_check("a link of a frozen layer is renamed and lchowned", a_link_of_a_frozen_layer_is_renamed_and_lchowned);
    run_check("a freeze with a writer is busy and without one goes through", a_freeze_with_a_writer_is_busy_and_without_one_goes_through);
    run_check("sixty files of the layer are open at once in three processes", sixty_files_of_the_layer_are_open_at_once_in_three_processes);
    run_check("the directory of the layers and its files are hidden", the_directory_of_the_layers_and_its_files_are_hidden);
    run_check("LIST offers the frozen layers and the live one", list_offers_the_frozen_layers_and_the_live_one);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: freeze checks passed\n");
    return 0;
}

/* The second boot: the stack is built from the volume and shows what the first boot left. */
static int the_stack_is_the_same_after_a_restart(void) {
    struct stat st;
    char name[64];
    LP_CHECK(has_bytes("/fz/a", "alpha\nmore\n"));
    char text[32];
    LP_CHECK(read_file("/fz/ino-a", text, sizeof text) > 0);
    LP_CHECK(stat("/fz/a", &st) == 0 && (unsigned long long)st.st_ino == strtoull(text, NULL, 16));
    LP_CHECK(st.st_dev == LAYERED_DEVICE);
    LP_CHECK(FAILS(stat("/fz/b", &st), ENOENT));
    LP_CHECK(FAILS(stat("/fz/dir/c", &st), ENOENT));
    LP_CHECK(has_bytes("/fz/dir/c2", "charlie\n"));
    LP_CHECK(has_bytes("/fz/live", "w\n"));
    /* The links of the frozen layer, moved and chowned before the restart, as they were left. */
    {
        char link[64];
        ssize_t got = readlink("/fz/lnk2", link, sizeof link - 1);
        LP_CHECK(got == (ssize_t)strlen("/etc/layer-link-text") && memcmp(link, "/etc/layer-link-text", (size_t)got) == 0);
        LP_CHECK(FAILS(lstat("/fz/lnk", &st), ENOENT));
        LP_CHECK(lstat("/fz/lnkb", &st) == 0 && st.st_uid == 1234 && st.st_gid == 100);
    }
    LP_CHECK(FAILS(stat("/etc/layer-lower", &st), ENOENT));
    DIR *d = opendir("/fz/empty");
    LP_CHECK(d != NULL);
    struct names list;
    LP_CHECK(collect(d, &list) == 0 && list.count == 2);
    closedir(d);
    d = opendir("/fz/odir");
    LP_CHECK(d != NULL);
    LP_CHECK(collect(d, &list) == 0);
    closedir(d);
    LP_CHECK(occurrences(&list, "y") == 1 && occurrences(&list, "x") == 0);
    for (int i = 0; i < FZ_MANY; i++) {
        snprintf(name, sizeof name, "/fz/many/f%02d", i);
        LP_CHECK(has_bytes(name, "m\n"));
    }
    LP_CHECK(run_helper("list", "2", "2") == 0);
    return 0;
}

/* The third boot: the service checks its two sealed layers at the first quiet moment, and a FREEZE
 * meets that check (`probe-slow-check` holds its first job at the hasher). The host looks for the
 * line of the check that gave way to the seal, and for the seal of the layer 02 ahead of the check
 * of the layer 00. */
static int a_freeze_beside_the_check_of_the_service_is_answered(void) {
    nanosleep(&(struct timespec){5, 0}, NULL);
    LP_CHECK(run_helper("freeze", "third", "reply") == 0);
    return 0;
}

/* One session takes no result of two freezes: it gets no third key, and another session does. */
static int a_session_that_takes_no_result_holds_two_and_another_is_served(void) {
    LP_CHECK(run_helper("hoard", NULL, NULL) == 0);
    return 0;
}

static int sealfirst_first(void) {
    run_check("a freeze beside the check of the service is answered", a_freeze_beside_the_check_of_the_service_is_answered);
    run_check("a session that takes no result holds two and another is served", a_session_that_takes_no_result_holds_two_and_another_is_served);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: seal first checks passed\n");
    return 0;
}

static int freezereread_first(void) {
    run_check("the stack of layers is the same after a restart", the_stack_is_the_same_after_a_restart);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: freeze reread checks passed\n");
    return 0;
}

/* ---- ROLLBACK and REMOVE (the roles "rollback" and "rollbackreread", `cargo xtask layer-posix
 * rollback`) ----
 *
 * Names in three frozen layers (the second changes the file of the first, so it is copied up) and
 * a live layer. A rollback to the lowest layer takes the names above it away, a listing descriptor
 * opened before it answers EIO, and a rollback forward to the deferred layer that held the old live
 * names brings every name back with its bytes. A removal takes a deferred subtree. The second boot
 * reads what is left. */

static int rb_wait_sealed(void) {
    return run_helper("status", "wait", NULL);
}

static int the_names_of_three_layers_and_a_live_one_are_made(void) {
    LP_CHECK(mkdir("/rb", 0755) == 0 && mkdir("/rb/dir", 0755) == 0);
    LP_CHECK(make_file("/rb/a", "a0\n") == 0 && make_file("/rb/dir/x", "x0\n") == 0);
    LP_CHECK(run_helper("freeze", "L0", NULL) == 0);
    /* The second layer writes the file of the first (the copy up) and adds names. */
    LP_CHECK(make_file("/rb/a", "a1\n") == 0 && make_file("/rb/b", "b1\n") == 0);
    LP_CHECK(run_helper("freeze", "L1", NULL) == 0);
    LP_CHECK(make_file("/rb/c", "c2\n") == 0 && make_file("/rb/dir/y", "y2\n") == 0);
    LP_CHECK(run_helper("freeze", "L2", NULL) == 0);
    LP_CHECK(make_file("/rb/d", "d3\n") == 0);
    LP_CHECK(has_bytes("/rb/a", "a1\n") && has_bytes("/rb/d", "d3\n"));
    LP_CHECK(run_helper4("list", "3", "3", "0") == 0);
    return 0;
}

static int a_rollback_to_the_lowest_layer_takes_the_names_above_it_away(void) {
    struct stat st;
    DIR *old = opendir("/rb");
    LP_CHECK(old != NULL);
    LP_CHECK(run_helper("rollback", "0", NULL) == 0);
    LP_CHECK(has_bytes("/rb/a", "a0\n") && has_bytes("/rb/dir/x", "x0\n"));
    LP_CHECK(FAILS(stat("/rb/b", &st), ENOENT) && FAILS(stat("/rb/c", &st), ENOENT));
    LP_CHECK(FAILS(stat("/rb/d", &st), ENOENT) && FAILS(stat("/rb/dir/y", &st), ENOENT));
    /* The listing descriptor of the old stack answers EIO. */
    errno = 0;
    LP_CHECK(readdir(old) == NULL && errno == EIO);
    closedir(old);
    /* The stack: one frozen layer, the old ones deferred (the live layer held a name), a new live. */
    LP_CHECK(run_helper4("list", "1", "4", "3") == 0);
    return 0;
}

static int a_rollback_forward_brings_every_name_back_with_its_bytes(void) {
    struct stat st;
    LP_CHECK(rb_wait_sealed() == 0);
    LP_CHECK(run_helper("rollback", "3", NULL) == 0);
    LP_CHECK(has_bytes("/rb/a", "a1\n") && has_bytes("/rb/b", "b1\n") && has_bytes("/rb/c", "c2\n"));
    LP_CHECK(has_bytes("/rb/d", "d3\n") && has_bytes("/rb/dir/x", "x0\n") && has_bytes("/rb/dir/y", "y2\n"));
    LP_CHECK(stat("/rb/dir", &st) == 0 && S_ISDIR(st.st_mode));
    /* The live layer 04 was empty: it is gone, and the new live layer is the next number. */
    LP_CHECK(run_helper4("list", "4", "5", "0") == 0);
    /* A write goes to the new live layer; the rollback of a layer that is live is refused. */
    LP_CHECK(make_file("/rb/e", "e5\n") == 0);
    LP_CHECK(run_helper("rollback", "5", NULL) != 0);
    return 0;
}

static int a_removal_takes_a_deferred_subtree_and_leaves_the_rest(void) {
    struct stat st;
    /* Back to the second layer: the live layer holds /rb/e and stays as a deferred one. */
    LP_CHECK(run_helper("rollback", "1", NULL) == 0);
    LP_CHECK(has_bytes("/rb/a", "a1\n") && has_bytes("/rb/b", "b1\n"));
    LP_CHECK(FAILS(stat("/rb/c", &st), ENOENT) && FAILS(stat("/rb/e", &st), ENOENT));
    LP_CHECK(rb_wait_sealed() == 0);
    /* A layer of the main stack is refused; the deferred layer 02 takes 03 and 05 with it. */
    LP_CHECK(run_helper("remove", "0", NULL) != 0);
    LP_CHECK(run_helper("remove", "2", NULL) == 0);
    LP_CHECK(run_helper("status", "wait", NULL) == 0);
    LP_CHECK(run_helper4("list", "2", "6", "0") == 0);
    LP_CHECK(has_bytes("/rb/a", "a1\n") && has_bytes("/rb/b", "b1\n"));
    LP_CHECK(FAILS(stat("/rb/c", &st), ENOENT) && FAILS(stat("/rb/d", &st), ENOENT));
    LP_CHECK(make_file("/rb/f", "f6\n") == 0);
    return 0;
}

static int a_squash_of_two_layers_keeps_the_names_and_the_bytes(void) {
    struct stat st;
    /* Two more layers over the stack: 06 holds /rb/f and /rb/g, 07 holds /rb/h. */
    LP_CHECK(make_file("/rb/g", "g6\n") == 0);
    LP_CHECK(run_helper("freeze", "L6", NULL) == 0);
    LP_CHECK(make_file("/rb/h", "h7\n") == 0 && make_file("/rb/a", "a8\n") == 0);
    LP_CHECK(run_helper("freeze", "L7", NULL) == 0);
    LP_CHECK(run_helper4("list", "4", "8", "0") == 0);
    LP_CHECK(run_helper("squash", "6", "7") == 0);
    LP_CHECK(run_helper("status", "wait", NULL) == 0);
    /* Three frozen layers are left: 00, 01 and the new one, with the live layer on it. */
    LP_CHECK(run_helper4("list", "3", "8", "0") == 0);
    LP_CHECK(has_bytes("/rb/a", "a8\n") && has_bytes("/rb/b", "b1\n") && has_bytes("/rb/dir/x", "x0\n"));
    LP_CHECK(has_bytes("/rb/f", "f6\n") && has_bytes("/rb/g", "g6\n") && has_bytes("/rb/h", "h7\n"));
    LP_CHECK(FAILS(stat("/rb/c", &st), ENOENT) && FAILS(stat("/rb/d", &st), ENOENT));
    /* A write to a name that moved copies it up as to any frozen name. */
    LP_CHECK(make_file("/rb/h", "h9\n") == 0 && has_bytes("/rb/h", "h9\n"));
    return 0;
}

/* The cache of file data blocks of the data service (stafeto#951) under the stack of layers: a file of
 * 24,000 bytes (6 blocks) is read twice, which fills the cache, and then follows a freeze, an
 * overwrite that copies it up into the new live layer, a rollback to the frozen layer and a squash.
 * Every read is compared with the bytes written, whole. */
#define DC_BYTES 24000
/* The layers: the live layer the check starts in is 08 (it holds /rb/h), so the freeze makes it the
 * frozen 08 and 10 is the live layer with the second bytes, which the rollback leaves deferred; the
 * layer the second freeze makes is the live layer the rollback made (11). */
#define DC_FROZEN "8"
#define DC_DEFERRED "10"
#define DC_SECOND "11"

static void dc_fill(unsigned char *buf, unsigned salt) {
    for (int i = 0; i < DC_BYTES; i++) buf[i] = (unsigned char)(i * 31 + (int)salt + (i >> 8));
}

static int dc_make(const char *path, unsigned salt) {
    static unsigned char buf[DC_BYTES];
    dc_fill(buf, salt);
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) return -1;
    int done = 0, ok = 1;
    while (done < DC_BYTES && ok) {
        int part = DC_BYTES - done > 5000 ? 5000 : DC_BYTES - done;
        ok = write(fd, buf + done, (size_t)part) == part;
        done += part;
    }
    return (close(fd) == 0 && ok) ? 0 : -1;
}

/* Whether the file has the bytes of `salt`, read in pieces of `piece` bytes. */
static int dc_has(const char *path, unsigned salt, size_t piece) {
    static unsigned char want[DC_BYTES], got[DC_BYTES + 16];
    dc_fill(want, salt);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    size_t have = 0;
    for (;;) {
        ssize_t r = read(fd, got + have, piece < sizeof got - have ? piece : sizeof got - have);
        if (r < 0) {
            close(fd);
            return 0;
        }
        if (r == 0) break;
        have += (size_t)r;
    }
    close(fd);
    return have == DC_BYTES && memcmp(got, want, DC_BYTES) == 0;
}

static int a_file_read_through_the_data_cache_follows_a_freeze_a_rollback_and_a_squash(void) {
    /* A file of the live layer, read until the cache holds its blocks. */
    LP_CHECK(mkdir("/dc", 0755) == 0 && dc_make("/dc/f", 1) == 0);
    LP_CHECK(dc_has("/dc/f", 1, 24000) && dc_has("/dc/f", 1, 4096) && dc_has("/dc/f", 1, 1000));
    LP_CHECK(run_helper("freeze", "Ldc1", NULL) == 0);
    LP_CHECK(rb_wait_sealed() == 0);
    LP_CHECK(dc_has("/dc/f", 1, 4096));
    /* The overwrite copies the file up into the new live layer: the new bytes, at once and again. */
    LP_CHECK(dc_make("/dc/f", 2) == 0);
    LP_CHECK(dc_has("/dc/f", 2, 24000) && dc_has("/dc/f", 2, 4096) && !dc_has("/dc/f", 1, 4096));
    /* A rollback to the frozen layer brings the first bytes back. */
    LP_CHECK(run_helper("rollback", DC_FROZEN, NULL) == 0);
    LP_CHECK(rb_wait_sealed() == 0);
    LP_CHECK(dc_has("/dc/f", 1, 24000) && dc_has("/dc/f", 1, 1000) && !dc_has("/dc/f", 2, 4096));
    /* The layer of the second bytes stands deferred on the frozen layer: it goes first, since a
     * squash takes layers that nothing else stands on. */
    LP_CHECK(run_helper("remove", DC_DEFERRED, NULL) == 0);
    LP_CHECK(rb_wait_sealed() == 0);
    LP_CHECK(dc_has("/dc/f", 1, 4096));
    /* Another layer over it, and a squash of the two: both files read as written. */
    LP_CHECK(dc_make("/dc/g", 3) == 0 && dc_has("/dc/g", 3, 4096));
    LP_CHECK(run_helper("freeze", "Ldc2", NULL) == 0);
    LP_CHECK(rb_wait_sealed() == 0);
    LP_CHECK(dc_has("/dc/f", 1, 4096) && dc_has("/dc/g", 3, 4096));
    LP_CHECK(run_helper("squash", DC_FROZEN, DC_SECOND) == 0);
    LP_CHECK(run_helper("status", "wait", NULL) == 0);
    LP_CHECK(dc_has("/dc/f", 1, 24000) && dc_has("/dc/f", 1, 4096) && dc_has("/dc/g", 3, 24000));
    /* A write after the squash copies the file up again, and the cache gives the new bytes. */
    LP_CHECK(dc_make("/dc/f", 4) == 0 && dc_has("/dc/f", 4, 4096) && dc_has("/dc/g", 3, 4096));
    return 0;
}

static int rollback_first(void) {
    if (lp_session() != 0) {
        printf("layer-posix: the program started with a session\n");
        failures++;
    }
    run_check("the names of three layers and a live one are made", the_names_of_three_layers_and_a_live_one_are_made);
    run_check("a rollback to the lowest layer takes the names above it away", a_rollback_to_the_lowest_layer_takes_the_names_above_it_away);
    run_check("a rollback forward brings every name back with its bytes", a_rollback_forward_brings_every_name_back_with_its_bytes);
    run_check("a removal takes a deferred subtree and leaves the rest", a_removal_takes_a_deferred_subtree_and_leaves_the_rest);
    run_check("a squash of two layers keeps the names and the bytes", a_squash_of_two_layers_keeps_the_names_and_the_bytes);
    run_check("a file read through the data cache follows a freeze, a rollback and a squash", a_file_read_through_the_data_cache_follows_a_freeze_a_rollback_and_a_squash);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: rollback checks passed\n");
    return 0;
}

/* The second boot: the stack the first one left, built from the volume. */
static int the_stack_after_a_rollback_and_a_removal_is_the_same_after_a_restart(void) {
    struct stat st;
    LP_CHECK(has_bytes("/rb/a", "a8\n") && has_bytes("/rb/b", "b1\n") && has_bytes("/rb/f", "f6\n"));
    LP_CHECK(has_bytes("/rb/g", "g6\n") && has_bytes("/rb/h", "h9\n") && has_bytes("/rb/dir/x", "x0\n"));
    LP_CHECK(FAILS(stat("/rb/c", &st), ENOENT) && FAILS(stat("/rb/d", &st), ENOENT));
    LP_CHECK(FAILS(stat("/rb/e", &st), ENOENT) && FAILS(stat("/rb/dir/y", &st), ENOENT));
    /* The layer of the data cache check: the squashed layer 13 is frozen, the live layer 12 holds /dc/f. */
    LP_CHECK(dc_has("/dc/f", 4, 4096) && dc_has("/dc/g", 3, 4096) && dc_has("/dc/g", 3, 1000));
    LP_CHECK(run_helper4("list", "4", "12", "0") == 0);
    return 0;
}

static int rollbackreread_first(void) {
    run_check("the stack after a rollback and a removal is the same after a restart", the_stack_after_a_rollback_and_a_removal_is_the_same_after_a_restart);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: rollback reread checks passed\n");
    return 0;
}

/* ---- the seal and the check (the roles "tamper", "tampercheck", "tamperreread", "cutseal" and
 * "cutsealverify", `cargo xtask layer-tamper` and `cargo xtask layer-cut seal`) ----
 *
 * The first boot makes two layers of known files and freezes each (the freeze waits for the seal).
 * The host then changes one byte of a file of the second layer in the image of the disk. The second
 * boot's check names that file (the helper ends with 4 and prints the layer and the path) and LIST
 * shows the layer damaged. The host then changes one byte of the MANIFEST of the second layer; the
 * third boot starts with the root raised: the names of that layer are gone and the first layer reads
 * as before. The cut of the seal: a layer frozen while the service is cut in the middle of the seal,
 * and a boot that finds the layer sealed when it asks. */

static int the_two_layers_are_frozen_and_sealed_and_a_check_finds_them_clean(void) {
    LP_CHECK(mkdir("/tp", 0755) == 0);
    LP_CHECK(make_file("/tp/a", "alpha of the first layer\n") == 0);
    LP_CHECK(run_helper("freeze", "tp0", NULL) == 0);
    LP_CHECK(make_file("/tp/b", "bravo of the second layer\n") == 0);
    LP_CHECK(run_helper("freeze", "tp1", NULL) == 0);
    LP_CHECK(run_helper("check", "all", NULL) == 0);
    LP_CHECK(run_helper("status", NULL, NULL) == 0);
    LP_CHECK(has_bytes("/tp/a", "alpha of the first layer\n"));
    return 0;
}

static int tamper_first(void) {
    run_check("two layers are frozen and sealed and a check finds them clean", the_two_layers_are_frozen_and_sealed_and_a_check_finds_them_clean);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: tamper checks passed\n");
    return 0;
}

static int a_check_names_the_changed_file_and_the_root_stays(void) {
    LP_CHECK(run_helper("check", "all", NULL) == 4);
    LP_CHECK(run_helper("list", "2", "2") == 0);
    LP_CHECK(run_helper("status", NULL, NULL) == 0);
    LP_CHECK(has_bytes("/tp/a", "alpha of the first layer\n"));
    return 0;
}

static int tampercheck_first(void) {
    run_check("a check names the changed file and the root stays", a_check_names_the_changed_file_and_the_root_stays);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: tamper check checks passed\n");
    return 0;
}

static int the_layer_of_the_bad_manifest_is_gone_and_the_one_below_reads_the_same(void) {
    struct stat st;
    LP_CHECK(has_bytes("/tp/a", "alpha of the first layer\n"));
    LP_CHECK(FAILS(stat("/tp/b", &st), ENOENT));
    LP_CHECK(run_helper("status", NULL, NULL) == 0);
    return 0;
}

static int tamperreread_first(void) {
    run_check("the layer of the bad manifest is gone and the one below reads the same", the_layer_of_the_bad_manifest_is_gone_and_the_one_below_reads_the_same);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: tamper reread checks passed\n");
    return 0;
}

/* The start with the chain id of the first layer changed in COMPOSITION, and nothing else: the root
 * is raised over that layer, so its names are gone. */
static int a_chain_id_that_is_not_the_roots_raises_the_root(void) {
    struct stat st;
    LP_CHECK(FAILS(stat("/tp/a", &st), ENOENT));
    LP_CHECK(run_helper("status", NULL, NULL) == 0);
    return 0;
}

static int tamperchain_first(void) {
    run_check("a chain id that is not the roots raises the root", a_chain_id_that_is_not_the_roots_raises_the_root);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: tamper chain checks passed\n");
    return 0;
}

/* The seal that is cut: five files of known bytes and a freeze that never returns (the host kills
 * the machine when the service stops at its point). */
static int cutseal_first(void) {
    char name[32];
    if (mkdir("/cs", 0755) != 0) return 20;
    for (int i = 0; i < 5; i++) {
        snprintf(name, sizeof name, "/cs/f%d", i);
        char text[32];
        snprintf(text, sizeof text, "file number %d\n", i);
        if (make_file(name, text) != 0) return 20;
    }
    printf("layer-posix: cutseal begins\n");
    fflush(stdout);
    int code = run_helper("freeze", "cs", NULL);
    printf("layer-posix: cutseal freeze ended with %d\n", code);
    return 0;
}

static int the_layer_is_sealed_when_the_service_has_started_again(void) {
    char name[32];
    LP_CHECK(run_helper("status", "wait", NULL) == 0);
    for (int i = 0; i < 5; i++) {
        snprintf(name, sizeof name, "/cs/f%d", i);
        char text[32];
        snprintf(text, sizeof text, "file number %d\n", i);
        LP_CHECK(has_bytes(name, text));
    }
    /* SEALED of the layer the cut seal belonged to ends with the seal of the new instance. */
    LP_CHECK(run_helper("sealed", "0", NULL) == 0);
    LP_CHECK(run_helper("check", "all", NULL) == 0);
    return 0;
}

static int cutsealverify_first(void) {
    run_check("the layer is sealed when the service has started again", the_layer_is_sealed_when_the_service_has_started_again);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: cut seal verify checks passed\n");
    return 0;
}

/* ---- the cut of the operations on layers (the roles "cutfreeze", "cutrollback", "cutsquash",
 * "cutremove" and "cutopsverify", `cargo xtask layer-cut freeze|rollback|squash|remove`) ----
 *
 * Two frozen layers of known files and a live one with a file; then the operation, which the host
 * cuts at a point of the service (the machine is killed on the line). The boot on the same disk
 * must show one of the two views of the names, whole: the one before the operation or the one
 * after it, and the operation ends by itself. */

#define CO_FILES 6

static int cut_setup(void) {
    char name[32];
    if (mkdir("/co", 0755) != 0) return -1;
    if (make_file("/co/a", "a0\n") != 0 || make_file("/co/b", "b0\n") != 0) return -1;
    if (run_helper("freeze", "L0", NULL) != 0) return -1;
    if (make_file("/co/a", "a1\n") != 0) return -1;
    for (int i = 1; i <= CO_FILES; i++) {
        snprintf(name, sizeof name, "/co/c%d", i);
        if (make_file(name, "c1\n") != 0) return -1;
    }
    if (run_helper("freeze", "L1", NULL) != 0) return -1;
    return make_file("/co/d", "d2\n");
}

static int cut_op(const char *op) {
    if (cut_setup() != 0) return 20;
    if (strcmp(op, "remove") == 0) {
        /* The layers 01 and 02 become deferred, and the removal of 01 takes both. */
        if (run_helper("rollback", "0", NULL) != 0 || run_helper("status", "wait", NULL) != 0) return 20;
    }
    printf("layer-posix: cut %s begins\n", op);
    fflush(stdout);
    int code = 0;
    if (strcmp(op, "freeze") == 0) code = run_helper("freeze", "cut", NULL);
    else if (strcmp(op, "rollback") == 0) code = run_helper("rollback", "0", NULL);
    else if (strcmp(op, "squash") == 0) code = run_helper("squash", "0", "1");
    else code = run_helper("remove", "1", NULL);
    printf("layer-posix: cut %s ended with %d\n", op, code);
    return 0;
}

static int cutfreeze_first(void) { return cut_op("freeze"); }
static int cutrollback_first(void) { return cut_op("rollback"); }
static int cutsquash_first(void) { return cut_op("squash"); }
static int cutremove_first(void) { return cut_op("remove"); }

static int the_names_are_one_of_the_two_views_whole_and_the_operation_ends(void) {
    struct stat st;
    char name[32];
    LP_CHECK(run_helper("status", "wait", NULL) == 0);
    char text[32];
    LP_CHECK(read_file("/co/a", text, sizeof text) > 0);
    LP_CHECK(has_bytes("/co/b", "b0\n"));
    if (strcmp(text, "a1\n") == 0) {
        /* The view before a rollback, and the view of a freeze and of a squash. */
        for (int i = 1; i <= CO_FILES; i++) {
            snprintf(name, sizeof name, "/co/c%d", i);
            LP_CHECK(has_bytes(name, "c1\n"));
        }
        LP_CHECK(has_bytes("/co/d", "d2\n"));
    } else {
        /* The view of the lowest layer, which a rollback and a removal of the layers above it give. */
        LP_CHECK(strcmp(text, "a0\n") == 0);
        LP_CHECK(FAILS(stat("/co/c1", &st), ENOENT) && FAILS(stat("/co/d", &st), ENOENT));
    }
    return 0;
}

static int cutopsverify_first(void) {
    run_check("the names are one of the two views whole and the operation ends", the_names_are_one_of_the_two_views_whole_and_the_operation_ends);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: cut ops verify checks passed\n");
    return 0;
}

/* ---- the restarts of the services in the middle of a call (the role "restart", `cargo xtask
 * layer-posix restart`) ----
 *
 * The layer service and the data file service are built to end on a name: a change of the name
 * `.die-after` (the layer service) or `.data-die-after` (the data file service): a mkdir, an rmdir or
 * an exclusive create is carried out and the service ends before it answers (the names differ,
 * since the layer service passes its names on to the data file service), and an open for writing with O_TRUNC of `.die` ends it at once. A call that changes is
 * not sent again to the next instance (EIO, and the change is there once); a call that reads is
 * sent once to the next instance and answers; a call that changes on a session that died with
 * nothing in flight takes a session of the next instance and succeeds. */

/* Asks again every half second, for up to 60 s of the clock, until a stat of `path` answers: the new
 * instance takes a few seconds to mount the volume and build its index. A client that waits for
 * a root that never comes (a service init marked broken) takes seconds in each stat, so the limit
 * is the clock and not a count. */
static int up_after(const char *path) {
    struct stat st;
    struct timespec t0, t;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        if (stat(path, &st) == 0) return 0;
        clock_gettime(CLOCK_MONOTONIC, &t);
        if (t.tv_sec - t0.tv_sec >= 60) return -1;
        nap_ms(500);
    }
}

/* A process of its own opens `path` for writing with O_TRUNC: the service ends on the name. It
 * then waits, on a fresh session of its own, until `after` answers: the next instance is up. The
 * parent, which has not called the service since, still holds the session of the old instance. */
static int die_child(const char *path, const char *after) {
    errno = 0;
    int fd = open(path, O_WRONLY | O_TRUNC);
    if (fd >= 0) return 40;
    if (errno != EIO) return 41;
    return up_after(after) == 0 ? 0 : 42;
}

/* Ends the service by `path` in a child that returns when the next instance answers for `after`. */
static int ends_service_by(const char *path, const char *after) {
    char *argv[] = {"layer-posix", "die-child", (char *)path, (char *)after, NULL};
    pid_t pid = 0;
    if (posix_spawn(&pid, "/bin/layer-posix", NULL, NULL, argv, environ) != 0) return -1;
    return wait_ok(pid);
}

/* A process that holds a session of the instance that is about to end, and makes a change on it
 * after the next instance is up, with nothing in flight when the service ended: the change must
 * succeed with no EIO (the client asks whether its session is closed before it sends a change,
 * takes a session of the next instance and sends once). It reports on a pipe when it holds the
 * session and waits for the go on another. The parent starts it before the end of the service,
 * and sends the go after the read check. */
static int stale_child(char **argv) {
    struct stat st;
    char dir[PATH_MAX];
    char byte = 'r';
    int ready = atoi(argv[4]);
    int go = atoi(argv[5]);
    if (stat(argv[2], &st) != 0) return 50;
    if (write(ready, &byte, 1) != 1) return 51;
    if (read(go, &byte, 1) != 1) return 52;
    snprintf(dir, sizeof dir, "%s/after-stale", argv[3]);
    errno = 0;
    if (mkdir(dir, 0755) != 0) return 53;
    if (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) return 54;
    if (rmdir(dir) != 0) return 55;
    return 0;
}

/* A process that holds a description of a file of the data file service and writes on it after the
 * service ended and the next instance is up: its session is the dead one. The write names a
 * description of that session, so the new instance would answer STALE (EIO) for it: the client
 * sends it on the dead session at once and puts no question about the session to the kernel. */
static int desc_child(char **argv) {
    char byte = 'r';
    int ready = atoi(argv[4]);
    int go = atoi(argv[5]);
    int fd = open(argv[2], O_RDWR);
    if (fd < 0) return 60;
    if (write(ready, &byte, 1) != 1) return 61;
    if (read(go, &byte, 1) != 1) return 62;
    unsigned before = lp_stale_looks();
    errno = 0;
    if (write(fd, "x", 1) != -1 || errno != EIO) return 63;
    if (lp_stale_looks() != before) return 64;
    return 0;
}

static pid_t stale_pid[3];
static int stale_go[3];

static int stale_start_kind(const char *kind, int which, const char *probe, const char *dir) {
    int ready[2], go[2];
    char a[16], b[16];
    if (pipe(ready) != 0 || pipe(go) != 0) return -1;
    snprintf(a, sizeof a, "%d", ready[1]);
    snprintf(b, sizeof b, "%d", go[0]);
    char *argv[] = {"layer-posix", (char *)kind, (char *)probe, (char *)dir, a, b, NULL};
    if (posix_spawn(&stale_pid[which], "/bin/layer-posix", NULL, NULL, argv, environ) != 0) return -1;
    close(ready[1]);
    close(go[0]);
    char byte = 0;
    if (read(ready[0], &byte, 1) != 1) return -1;
    close(ready[0]);
    stale_go[which] = go[1];
    return 0;
}

static int stale_start(int which, const char *probe, const char *dir) {
    return stale_start_kind("stale-child", which, probe, dir);
}

static int stale_finish(int which) {
    if (stale_pid[which] == 0) return -1;
    char byte = 'g';
    if (write(stale_go[which], &byte, 1) != 1) return -1;
    close(stale_go[which]);
    return wait_ok(stale_pid[which]);
}

static int layer_change_after_commit_mkdir(void) {
    LP_CHECK(mkdir("/rs", 0755) == 0);
    LP_CHECK(FAILS(mkdir("/rs/.die-after", 0755), EIO));
    return 0;
}

static struct sigaction signals_before;
static timer_t signals_timer;

/* A timer signal every 20 ms with a handler that has `flags` (SA_RESTART or none). */
static int signals_on(int flags) {
    struct sigaction sa;
    struct sigevent ev;
    struct itimerspec on = {{0, 20000000}, {0, 20000000}};
    memset(&sa, 0, sizeof sa);
    memset(&ev, 0, sizeof ev);
    ev.sigev_notify = SIGEV_SIGNAL;
    ev.sigev_signo = SIGALRM;
    sa.sa_handler = on_alarm;
    sa.sa_flags = flags;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGALRM, &sa, &signals_before) != 0) return -1;
    alarmed = 0;
    if (timer_create(CLOCK_MONOTONIC, &ev, &signals_timer) != 0) return -1;
    return timer_settime(signals_timer, 0, &on, NULL);
}

static void signals_off(void) {
    struct itimerspec off = {{0, 0}, {0, 0}};
    timer_settime(signals_timer, 0, &off, NULL);
    timer_delete(signals_timer);
    sigaction(SIGALRM, &signals_before, NULL);
}

/* POSIX gives mkdir no EINTR. The call that follows the end of the service finds its session gone and
 * waits for the root of the next instance (seconds): a handler without SA_RESTART runs during the
 * wait, and the call goes on all the same (it answers, or runs out of its window with EIO). */
static int layer_mkdir_waits_for_the_root_at_any_handler(void) {
    struct stat st;
    LP_CHECK(signals_on(0) == 0);
    errno = 0;
    int made = mkdir("/rs/after-wait", 0755);
    int err = errno;
    signals_off();
    if (made != 0) printf("layer-posix: the mkdir gave errno %d with %d signals\n", err, (int)alarmed);
    LP_CHECK(made == 0 || err == EIO);
    LP_CHECK(alarmed >= 1);
    LP_CHECK(up_after("/rs") == 0);
    /* The first execution made the name: it is there once, and a second mkdir is EEXIST (a resend
     * would have answered EEXIST to the first call). */
    LP_CHECK(stat("/rs/.die-after", &st) == 0 && S_ISDIR(st.st_mode));
    LP_CHECK(FAILS(mkdir("/rs/.die-after", 0755), EEXIST));
    if (made == 0) LP_CHECK(rmdir("/rs/after-wait") == 0);
    return 0;
}

static int layer_change_after_commit_rmdir(void) {
    LP_CHECK(FAILS(rmdir("/rs/.die-after"), EIO));
    return 0;
}

static int layer_read_goes_on_once(void) {
    struct stat st;
    LP_CHECK(stat("/rs", &st) == 0); /* this process holds a session of this instance */
    LP_CHECK(stale_start(0, "/rs", "/rs") == 0);
    LP_CHECK(ends_service_by("/.die", "/rs") == 0);
    /* The next instance is up (the child saw it answer); this process has not touched the service
     * since it ended, so its session is the dead one. The first call meets it and goes on once with
     * the next instance. */
    errno = 0;
    LP_CHECK(stat("/rs", &st) == 0 && S_ISDIR(st.st_mode));
    return 0;
}

static int data_change_after_commit_mkdir(void) {
    struct stat st;
    LP_CHECK(mkdir("/data/rsd", 0755) == 0);
    LP_CHECK(FAILS(mkdir("/data/rsd/.data-die-after", 0755), EIO));
    LP_CHECK(up_after("/data/rsd") == 0);
    LP_CHECK(stat("/data/rsd/.data-die-after", &st) == 0 && S_ISDIR(st.st_mode));
    LP_CHECK(FAILS(mkdir("/data/rsd/.data-die-after", 0755), EEXIST));
    return 0;
}

static int data_change_after_commit_rmdir(void) {
    struct stat st;
    LP_CHECK(FAILS(rmdir("/data/rsd/.data-die-after"), EIO));
    LP_CHECK(up_after("/data/rsd") == 0);
    LP_CHECK(FAILS(stat("/data/rsd/.data-die-after", &st), ENOENT));
    return 0;
}

static int data_exclusive_create_after_commit(void) {
    struct stat st;
    errno = 0;
    LP_CHECK(open("/data/rsd/.data-die-after", O_WRONLY | O_CREAT | O_EXCL, 0644) == -1 && errno == EIO);
    LP_CHECK(up_after("/data/rsd") == 0);
    LP_CHECK(stat("/data/rsd/.data-die-after", &st) == 0 && S_ISREG(st.st_mode));
    LP_CHECK(FAILS(open("/data/rsd/.data-die-after", O_WRONLY | O_CREAT | O_EXCL, 0644), EEXIST));
    return 0;
}

/* A file of the layer of the user that its open emptied (O_TRUNC) has a change with no sync: the
 * close after the data file service went says EIO. The descriptor is opened before the service
 * ends (`data_read_goes_on_once`). */
static int emptied_by_open = -1;

static void empty_an_upper_file(void) {
    int made = open("/rs/emptied", O_WRONLY | O_CREAT, 0644);
    if (made < 0 || write(made, "x", 1) != 1 || close(made) != 0) return;
    emptied_by_open = open("/rs/emptied", O_WRONLY | O_TRUNC);
}

static int data_read_goes_on_once(void) {
    struct stat st;
    int made = open("/data/rsd/descfile", O_RDWR | O_CREAT, 0644);
    LP_CHECK(made >= 0);
    close(made);
    LP_CHECK(stat("/data/rsd", &st) == 0);
    LP_CHECK(stale_start(1, "/data/rsd", "/data/rsd") == 0);
    LP_CHECK(stale_start_kind("desc-child", 2, "/data/rsd/descfile", "/data/rsd") == 0);
    empty_an_upper_file();
    LP_CHECK(ends_service_by("/data/.die", "/data/rsd") == 0);
    errno = 0;
    LP_CHECK(stat("/data/rsd", &st) == 0 && S_ISDIR(st.st_mode));
    return 0;
}

static int layer_change_on_a_dead_session(void) {
    int code = stale_finish(0);
    if (code != 0) printf("layer-posix: the process with the dead session ended with %d\n", code);
    LP_CHECK(code == 0);
    return 0;
}

static int data_close_of_an_emptied_upper_file(void) {
    LP_CHECK(emptied_by_open >= 0);
    errno = 0;
    LP_CHECK(close(emptied_by_open) == -1 && errno == EIO);
    return 0;
}

static int data_write_on_a_dead_description(void) {
    int code = stale_finish(2);
    if (code != 0) printf("layer-posix: the process with the old description ended with %d\n", code);
    LP_CHECK(code == 0);
    return 0;
}

static int data_change_on_a_dead_session(void) {
    int code = stale_finish(1);
    if (code != 0) printf("layer-posix: the process with the dead session ended with %d\n", code);
    LP_CHECK(code == 0);
    return 0;
}

/* The call that follows the end of the service (the rmdir above) waits for the root of the next
 * instance: a timer signal every 20 ms runs a handler with SA_RESTART during the wait, and the call
 * goes on and answers (a stat has EINTR in POSIX, a handler with SA_RESTART does not end it). */
static int layer_stat_waits_for_the_root_at_a_handler_with_restart(void) {
    struct stat st;
    LP_CHECK(signals_on(SA_RESTART) == 0);
    errno = 0;
    int answered = stat("/rs", &st);
    int err = errno;
    signals_off();
    if (answered != 0) printf("layer-posix: the stat gave errno %d with %d signals\n", err, (int)alarmed);
    /* The new instance may take longer than the window of the wait to come up (the call then ends
     * with EIO): no handler ended it. */
    LP_CHECK(answered == 0 ? S_ISDIR(st.st_mode) : err == EIO);
    LP_CHECK(alarmed >= 1);
    LP_CHECK(up_after("/rs") == 0);
    LP_CHECK(FAILS(stat("/rs/.die-after", &st), ENOENT));
    return 0;
}

/* The resolver opens /etc/resolv.conf at each lookup (#792): the file written after the layer
 * service went and came back is the one read. This image has no network service, so a lookup with
 * a name server ends at the socket, and one with none ends at the file with EIO. The build of
 * the restart probe alone has these (build.rs): the resolver makes the program larger, and the
 * memory of the other roles is close to its quota. */
#ifdef LP_RESOLVER
static int resolv_write(const char *text) {
    int fd = open("/etc/resolv.conf", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    ssize_t n = write(fd, text, strlen(text));
    close(fd);
    return n == (ssize_t)strlen(text) ? 0 : -1;
}

static int lookup_errno(void) {
    struct addrinfo *list = NULL;
    errno = 0;
    int code = getaddrinfo("t.test", NULL, NULL, &list);
    if (code == 0) freeaddrinfo(list);
    return code == EAI_SYSTEM ? errno : 0;
}

static int resolv_before;

static int the_resolver_reads_the_new_file(void) {
    LP_CHECK(resolv_before == EIO);
    LP_CHECK(resolv_write("nameserver 10.0.2.3\n") == 0);
    LP_CHECK(lookup_errno() != EIO);
    return 0;
}
#endif

static int restart_first(void) {
#ifdef LP_RESOLVER
    if (resolv_write("# no name server\n") == 0) resolv_before = lookup_errno();
#endif
    run_check("layer: a mkdir carried out before the service went is EIO and made once", layer_change_after_commit_mkdir);
    run_check("layer: a mkdir that waits for the new root is not ended by a handler", layer_mkdir_waits_for_the_root_at_any_handler);
    run_check("layer: an rmdir carried out before the service went is EIO and done once", layer_change_after_commit_rmdir);
    run_check("layer: a stat that waits for the new root goes on at a handler with SA_RESTART", layer_stat_waits_for_the_root_at_a_handler_with_restart);
    run_check("layer: a read is sent once to the next instance", layer_read_goes_on_once);
    run_check("layer: a change on a session that died with nothing in flight succeeds", layer_change_on_a_dead_session);
#ifdef LP_RESOLVER
    run_check("layer: the resolver reads the resolv.conf written after the restart", the_resolver_reads_the_new_file);
#endif
    /* The data file service ends last: the layer service meets its end at its next call to it. */
    run_check("data: a mkdir carried out before the service went is EIO and made once", data_change_after_commit_mkdir);
    run_check("data: an rmdir carried out before the service went is EIO and done once", data_change_after_commit_rmdir);
    run_check("data: an exclusive create carried out before the service went is EIO and made once", data_exclusive_create_after_commit);
    run_check("data: a read is sent once to the next instance", data_read_goes_on_once);
    run_check("data: a write on a description of the old session is EIO with no question about the session", data_write_on_a_dead_description);
    run_check("data: a change on a session that died with nothing in flight succeeds", data_change_on_a_dead_session);
    run_check("data: the close of an upper file its open emptied is EIO after the service went", data_close_of_an_emptied_upper_file);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: restart checks passed\n");
    return 0;
}


/* ---------------------------------------------------------------- the build of the index (#675)
 *
 * The layer service is built with `probe-slow-build`: each step of the build of 8,192 names takes
 * 8 ms more, about 40 s in all, which is longer than the window of 6.2 s of the clients and than the
 * start deadline of init (30 s). The programs start when the service says READY, which it does
 * before the build, and their calls wait for the event READY in the service. The probe runs in the
 * process init started (a program started from the layered root waits for the build before its
 * first instruction, and a fork needs the process service's process), with threads. */

#define BUILD_THREADS 12

static long build_wait[BUILD_THREADS];
static int build_errno[BUILD_THREADS];

static void *build_stat(void *arg) {
    long at = (long)(intptr_t)arg;
    struct stat st;
    long t0 = mono_ms();
    int rc = stat("/bin/layer-posix", &st);
    build_errno[at] = rc == 0 ? 0 : errno;
    build_wait[at] = mono_ms() - t0;
    return NULL;
}

static volatile int building_handled;

static void building_handler(int sig) {
    (void)sig;
    building_handled++;
}

/* A thread blocked on a stat during the build, and a signal sent to it: the result of the call and
 * the times the handler ran. */
struct building_signal {
    int restart;
    int rc;
    int err;
    long took;
    /* The handler runs inside the call, from the first look at the path (probe-signal-in-route). */
    int arm;
};

static void *building_signal_thread(void *arg) {
    struct building_signal *b = arg;
    /* The thread was made with the signal blocked (the main thread blocks it): this one takes it. */
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGUSR1);
    pthread_sigmask(SIG_UNBLOCK, &unblock, NULL);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = building_handler;
    sa.sa_flags = b->restart ? SA_RESTART : 0;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGUSR1, &sa, NULL);
    struct stat st;
    if (b->arm) lp_arm_signal_in_route();
    long t0 = mono_ms();
    b->rc = stat("/bin/layer-posix", &st);
    b->err = b->rc == 0 ? 0 : errno;
    b->took = mono_ms() - t0;
    return NULL;
}

/* Without SA_RESTART the call ends with EINTR after the handler ran (and asked again it waits on),
 * with it the call goes on and is answered when the build ends. The thread of the second is not
 * joined here: it waits with the 24 threads of the other check. */
static pthread_t building_restarted;
static struct building_signal building_restarted_result = {1, 0, 0, 0, 0};

static int building_signal_start(struct building_signal *b, pthread_t *t) {
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    /* The main thread does not take the signal: the thread that waits does. */
    LP_CHECK(pthread_sigmask(SIG_BLOCK, &mask, NULL) == 0);
    LP_CHECK(pthread_create(t, NULL, building_signal_thread, b) == 0);
    struct timespec pause = {1, 0};
    nanosleep(&pause, NULL);
    LP_CHECK(pthread_kill(*t, SIGUSR1) == 0);
    return 0;
}

static int building_interrupted(void) {
    struct building_signal b = {0, 0, 0, 0, 0};
    pthread_t t;
    building_handled = 0;
    LP_CHECK(building_signal_start(&b, &t) == 0);
    LP_CHECK(pthread_join(t, NULL) == 0);
    printf("layer-posix: building signal (no SA_RESTART): stat %d errno %d after %ld ms, handler ran %d times\n",
           b.rc, b.err, b.took, building_handled);
    LP_CHECK(building_handled == 1);
    LP_CHECK(b.rc == -1 && b.err == EINTR && b.took < 6000);
    return 0;
}

/* A handler without SA_RESTART that runs inside the call, outside any wait (the first look at the path
 * raises the signal in the thread: probe-signal-in-route), ends the call with EINTR at its next wait,
 * the wait for the end of the build: the handler's mark is the call's from the first look, in every
 * wait that follows. The first version cleared it at the start of each wait (the break
 * break-outer-restart-nested-clears), and the call went on to the end of the build. */
static int building_early(void) {
    struct building_signal b = {0, 0, 0, 0, 1};
    pthread_t t;
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    /* The main thread does not take the signal: the thread that calls does. */
    LP_CHECK(pthread_sigmask(SIG_BLOCK, &mask, NULL) == 0);
    building_handled = 0;
    LP_CHECK(pthread_create(&t, NULL, building_signal_thread, &b) == 0);
    LP_CHECK(pthread_join(t, NULL) == 0);
    printf("layer-posix: building signal inside the call (no SA_RESTART): stat %d errno %d after %ld ms, handler ran %d times\n",
           b.rc, b.err, b.took, building_handled);
    LP_CHECK(building_handled == 1);
    LP_CHECK(b.rc == -1 && b.err == EINTR && b.took < 6000);
    return 0;
}

/* Twelve threads of one process (with the thread of the signal, 13 of the 16 path calls a session
 * of the data file service may have at once when the build ends), and the thread of the signal with
 * SA_RESTART, wait for the build at once. The service holds four notifications of a session (`PER_OWNER`) and answers STARTING
 * to the others, who pause and ask again with no window. None ends with EIO, the longest wait is more
 * than the window of 6.2 s, and the thread that took the signal with SA_RESTART went on and was
 * answered when the build ended. */
static int building_waiters(void) {
    pthread_t id[BUILD_THREADS];
    building_handled = 0;
    LP_CHECK(building_signal_start(&building_restarted_result, &building_restarted) == 0);
    for (long k = 0; k < BUILD_THREADS; k++) {
        LP_CHECK(pthread_create(&id[k], NULL, build_stat, (void *)(intptr_t)k) == 0);
    }
    int failed = 0;
    long longest = 0;
    for (long k = 0; k < BUILD_THREADS; k++) {
        LP_CHECK(pthread_join(id[k], NULL) == 0);
        if (build_errno[k] != 0) {
            failed++;
            printf("layer-posix: building: thread %ld failed with errno %d after %ld ms\n", k,
                   build_errno[k], build_wait[k]);
        }
        if (build_wait[k] > longest) longest = build_wait[k];
    }
    LP_CHECK(pthread_join(building_restarted, NULL) == 0);
    printf("layer-posix: building signal (SA_RESTART): stat %d errno %d after %ld ms, handler ran %d times\n",
           building_restarted_result.rc, building_restarted_result.err, building_restarted_result.took,
           building_handled);
    printf("layer-posix: building: %d of %d threads failed, longest wait %ld ms\n", failed,
           BUILD_THREADS, longest);
    LP_CHECK(failed == 0);
    LP_CHECK(longest > 6200);
    LP_CHECK(building_handled == 1);
    LP_CHECK(building_restarted_result.rc == 0 && building_restarted_result.took > 6200);
    /* The recheck of 250 ms hides a lost notification (the waiter finds the end of the build by
     * itself), so the count says how the held waits ended: each by the notification of the service. */
    unsigned notified = lp_wait_ends(1, 0), timed = lp_wait_ends(1, 1);
    printf("layer-posix: building: held waits for READY ended by the notification %u, by the timer %u\n",
           notified, timed);
    LP_CHECK(notified >= 2);
    LP_CHECK(timed == 0);
    return 0;
}

/* A SCHED_FIFO 10 loop of 70 s during the build, longer than the watch of the build waits: the
 * ordinary threads of the service do not run, the same instance finishes the build afterwards. */
#define STARVED_MS 70000

static void *starves_the_build(void *unused) {
    (void)unused;
    struct sched_param level = {0};
    level.sched_priority = 10;
    if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &level) != 0) return (void *)1;
    long end = mono_ms() + STARVED_MS;
    while (mono_ms() < end) {
    }
    return NULL;
}

static int starved_first(void) {
    pthread_t t;
    void *bad = NULL;
    if (pthread_create(&t, NULL, starves_the_build, NULL) != 0 || pthread_join(t, &bad) != 0 || bad != NULL) {
        printf("layer-posix: starved build: no loop\n");
        return 20;
    }
    struct stat s;
    long began = mono_ms();
    if (stat("/etc", &s) != 0) {
        printf("layer-posix: starved build: stat errno %d\n", errno);
        return 20;
    }
    printf("layer-posix: starved build: stat after the loop took %ld ms\n", mono_ms() - began);
    return 0;
}

/* A SCHED_FIFO 20 thread comes to wait for the build with a SCHED_FIFO 10 loop busy since before it:
 * the build goes on at the level of the waiter. The loop ends with the wait, or by itself after LATE_LOOP_MS. */
#define LATE_LOOP_MS 100000
#define LATE_WAIT_MS 40000
static volatile int late_done;
#define LATE_CHECK(expr)                                                                         \
    do {                                                                                        \
        if (!(expr)) {                                                                          \
            printf("layer-posix: check failed at line %d: %s (errno %d)\n", __LINE__, #expr, errno); \
            late_done = 1;                                                                      \
            return (void *)20;                                                                  \
        }                                                                                       \
    } while (0)

static void *busy_until_done(void *unused) {
    (void)unused;
    struct sched_param level = {0};
    level.sched_priority = 10;
    if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &level) != 0) return (void *)1;
    long end = mono_ms() + LATE_LOOP_MS;
    while (!late_done && mono_ms() < end) {
    }
    return NULL;
}

static void *waits_late(void *unused) {
    (void)unused;
    struct sched_param level = {0};
    level.sched_priority = 20;
    LATE_CHECK(pthread_setschedparam(pthread_self(), SCHED_FIFO, &level) == 0);
    nanosleep(&(struct timespec){1, 0}, NULL);
    struct stat s;
    long began = mono_ms();
    LATE_CHECK(stat("/etc", &s) == 0);
    long took = mono_ms() - began;
    late_done = 1;
    printf("layer-posix: late waiter: the stat took %ld ms\n", took);
    LATE_CHECK(took < LATE_WAIT_MS);
    return NULL;
}

static int late_first(void) {
    pthread_t busy, waiter;
    void *bad = NULL, *failed = NULL;
    /* The waiter first: it sleeps when the loop takes the CPU. */
    if (pthread_create(&waiter, NULL, waits_late, NULL) != 0 ||
        pthread_create(&busy, NULL, busy_until_done, NULL) != 0 || pthread_join(waiter, &failed) != 0 ||
        pthread_join(busy, &bad) != 0)
        return 20;
    return bad == NULL && failed == NULL ? 0 : 20;
}

static int building_first(void) {
    run_check("a handler inside a call before its first wait ends the call with EINTR", building_early);
    run_check("a program blocked on the build is interrupted by a signal as the rules say", building_interrupted);
    run_check("twelve threads wait for the build with no EIO and past the window", building_waiters);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: building checks passed\n");
    return 0;
}


/* ---------------------------------------------------------------- the walk of the data file service (#904)
 *
 * The data file service ends (`layer-names data-die unclean`, the feature `probe-restart` of the
 * service) and walks its volume, about a hundred thousand reads, while the layer service answers
 * WALKING to a call that changes the volume. Two threads open files of the layer with O_TRUNC in
 * that time: the client asks again every 20 ms, and the thread with a handler that has no SA_RESTART
 * is interrupted by a signal in the middle of the walk. */

static volatile int walking_handled;

static void walking_handler(int sig) {
    (void)sig;
    walking_handled++;
}

struct walking_open {
    volatile int done;
    int handler;
    int rc;
    int err;
    long took;
    const char *path;
};

static void *walking_open_thread(void *arg) {
    struct walking_open *w = arg;
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGUSR1);
    pthread_sigmask(SIG_UNBLOCK, &unblock, NULL);
    if (w->handler) {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = walking_handler;
        sa.sa_flags = 0;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGUSR1, &sa, NULL);
    }
    long t0 = mono_ms();
    int fd = open(w->path, O_WRONLY | O_TRUNC);
    w->err = fd < 0 ? errno : 0;
    w->rc = fd < 0 ? -1 : 0;
    if (fd >= 0) close(fd);
    w->took = mono_ms() - t0;
    w->done = 1;
    return NULL;
}

static long file_size(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 ? (long)st.st_size : -1;
}

static int walking_opens(void) {
    /* /walk-a and /walk-b are files of the layer of the volume, ten bytes each. */
    LP_CHECK(file_size("/walk-a") == 10 && file_size("/walk-b") == 10);
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    /* The main thread does not take the signal: the thread that waits does. */
    LP_CHECK(pthread_sigmask(SIG_BLOCK, &mask, NULL) == 0);
    /* The data file service ends and walks its volume; the helper ends when the new instance has
     * made its first change, that is when the walk is over. */
    char *argv[] = {"layer-names", "data-die", "unclean", NULL};
    pid_t helper = 0;
    LP_CHECK(posix_spawn(&helper, "/bin/layer-names", NULL, NULL, argv, environ) == 0);
    /* The end takes effect before the opens: the layer service meets it at its next call, ends and
     * comes back, and the opens wait for it (BUILDING, then WALKING). */
    struct timespec pause = {1, 0};
    nanosleep(&pause, NULL);
    /* A stat of the layer goes to the data file service: the layer service ends at it and the client
     * goes on with the new instance once it serves (a call that changes is never sent again after
     * the end, so the opens that truncate come after). */
    int primed = -1;
    for (int i = 0; i < 600 && primed < 0; i++) {
        struct stat st;
        primed = stat("/walk-a", &st);
        if (primed < 0) {
            struct timespec again = {0, 100000000};
            nanosleep(&again, NULL);
        }
    }
    printf("layer-posix: walking: the stat went through at %ld ms of the clock\n", mono_ms());
    LP_CHECK(primed == 0);
    struct walking_open a = {0, 0, 0, 0, 0, "/walk-a"}, b = {0, 1, 0, 0, 0, "/walk-b"};
    pthread_t ta, tb;
    walking_handled = 0;
    long t0 = mono_ms();
    LP_CHECK(pthread_create(&ta, NULL, walking_open_thread, &a) == 0);
    LP_CHECK(pthread_create(&tb, NULL, walking_open_thread, &b) == 0);
    /* Both are told WALKING once and wait for the end of the walk with WAIT (#902): no request
     * goes again until the layer service tells them. */
    while (lp_walking_answers() < 2 && !(a.done && b.done) && mono_ms() - t0 < 120000) {
        struct timespec tick = {0, 50000000};
        nanosleep(&tick, NULL);
    }
    long seen_at = mono_ms() - t0;
    printf("layer-posix: walking: %u answers WALKING after %ld ms\n", lp_walking_answers(), seen_at);
    /* Three seconds in the middle of the walk: the two threads send no request (before: about 50 a
     * second each); a recheck of the wait is a WAIT and no request. */
    unsigned before_quiet = lp_walking_answers();
    long quiet_from = mono_ms();
    long stat_longest = 0, stat_lower = 0, stat_layer = 0;
    int stats = 0;
    if (!a.done && !b.done) {
        /* A STAT of a name of the lower set and of a name of the layer, one after the other for
         * three seconds in the middle of the walk: each is answered within five seconds (a name of the layer takes 0.7 to 1.4 s on a runner of GitHub, the walk itself 25 to 45 s). */
        long until = mono_ms() + 3000;
        while (mono_ms() < until) {
            struct stat st;
            long s0 = mono_ms();
            int r1 = stat("/bin/layer-posix", &st);
            long s1 = mono_ms();
            int r2 = stat("/walk-b", &st);
            long s2 = mono_ms();
            if (r1 == 0 && r2 == 0) stats++;
            if (s1 - s0 > stat_lower) stat_lower = s1 - s0;
            if (s2 - s1 > stat_layer) stat_layer = s2 - s1;
        }
    }
    stat_longest = stat_lower > stat_layer ? stat_lower : stat_layer;
    printf("layer-posix: walking: %d pairs of STAT answered during the walk, the longest STAT %ld ms (lower name %ld ms, layer name %ld ms)\n", stats, stat_longest, stat_lower, stat_layer);
    unsigned fresh = lp_walking_answers() - before_quiet;
    printf("layer-posix: walking: %u new answers WALKING in %ld ms while two threads wait\n", fresh, mono_ms() - quiet_from);
    /* The wait is one request for each thread, whatever the length of the walk. This check comes
     * before the bound on the STAT: a client that keeps asking also slows the STAT down. */
    LP_CHECK(fresh <= 2);
    LP_CHECK(stat_longest < 5000);
    /* The signal goes to the thread with the handler in the middle of the walk. */
    if (!b.done) pthread_kill(tb, SIGUSR1);
    LP_CHECK(pthread_join(tb, NULL) == 0);
    long b_done = mono_ms() - t0;
    LP_CHECK(pthread_join(ta, NULL) == 0);
    long a_done = mono_ms() - t0;
    LP_CHECK(wait_ok(helper) == 0);
    printf("layer-posix: walking: the thread with the handler ended with rc %d errno %d after %ld ms (handler ran %d times); the other opened after %ld ms with rc %d errno %d\n",
           b.rc, b.err, b_done, walking_handled, a_done, a.rc, a.err);
    LP_CHECK(lp_walking_answers() >= 2);
    /* The wait that the walk's end closed was told by the service, no timer found it. */
    printf("layer-posix: walking: waits ended by notification %u, by the timer %u\n", lp_walk_wait_ends(0), lp_walk_wait_ends(1));
    LP_CHECK(lp_walk_wait_ends(0) >= 1 && lp_walk_wait_ends(1) == 0);
    /* The signal came before the end of the walk: the thread that took it was still waiting. */
    LP_CHECK(b.rc == -1 && b.err == EINTR);
    LP_CHECK(walking_handled == 1);
    LP_CHECK(b_done < a_done);
    /* The open that waited went through once the walk ended, and the file is empty; the file of the
     * interrupted open was not touched. */
    LP_CHECK(a.rc == 0 && a.err == 0);
    LP_CHECK(file_size("/walk-a") == 0);
    LP_CHECK(file_size("/walk-b") == 10);
    return 0;
}

/* ---- what the layer service lends the data file service (`layer-posix lend-lock | lend-walk | lend-kill`,
 * stafeto#1784, stafeto#1764), one CPU ----
 * A SCHED_FIFO 20 thread comes to wait behind work of an ordinary program while a SCHED_FIFO 10
 * loop is busy: the work goes on at the level of who waits for it. */
#define LEND_ROUNDS 3
/* The watch of the data file service raises a starved worker after 5 s: a wait that is lent the
 * level takes far less, a wait that is not takes at least one such look. */
#define LEND_LOCK_LIMIT_MS 3000
#define LEND_LOCK_BUSY_MS 60000

static volatile int lend_busy_stop;

static int lend_fifo(int priority) {
    struct sched_param level = {0};
    level.sched_priority = priority;
    return pthread_setschedparam(pthread_self(), SCHED_FIFO, &level);
}

/* The busy loop of a lend: it is made ahead of the moment it is for, sleeps until then and spins,
 * so that the thread that measures makes no call of its own between the two. */
struct lend_busy {
    struct timespec from;
    long ms;
};

static void *lend_busy_ten(void *arg) {
    struct lend_busy *b = arg;
    if (lend_fifo(10) != 0 || clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &b->from, NULL) != 0)
        return (void *)1;
    long end = mono_ms() + b->ms;
    while (!lend_busy_stop && mono_ms() < end) {
    }
    return NULL;
}

/* Starts the busy loop for `ms` after `after_ms` from now, and sleeps until a millisecond after its
 * start. With `body`, an ordinary thread that runs it is started before the sleep: it comes after
 * the loop is made, so that nothing of the two is created while its work is under way. */
static int lend_busy_after(pthread_t *t, struct lend_busy *b, long after_ms, long ms,
                           pthread_t *other, void *(*body)(void *)) {
    struct timespec at;
    lend_busy_stop = 0;
    if (clock_gettime(CLOCK_MONOTONIC, &at) != 0) return 1;
    at.tv_nsec += after_ms * 1000000L;
    at.tv_sec += at.tv_nsec / 1000000000L;
    at.tv_nsec %= 1000000000L;
    b->from = at;
    b->ms = ms;
    if (pthread_create(t, NULL, lend_busy_ten, b) != 0) return 1;
    if (body != NULL) {
        pthread_attr_t attr;
        struct sched_param ordinary = {0};
        if (pthread_attr_init(&attr) != 0 ||
            pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) != 0 ||
            pthread_attr_setschedpolicy(&attr, SCHED_OTHER) != 0 ||
            pthread_attr_setschedparam(&attr, &ordinary) != 0 ||
            pthread_create(other, &attr, body, NULL) != 0 || pthread_attr_destroy(&attr) != 0)
            return 1;
    }
    at.tv_nsec += 1000000L;
    at.tv_sec += at.tv_nsec / 1000000000L;
    at.tv_nsec %= 1000000000L;
    return clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &at, NULL);
}

/* An ordinary program makes one directory. The data file service of this row takes 300 ms of its
 * worker for a name with `lend-slow` in it (`probe-slow-change`), so the change is there, at the
 * level of the ordinary programs, when the loop and the higher change come. */
/* Each round makes new names and removes none: a removal leaves work of the layer service's own,
 * whose requests of level 33 raise the data file service's worker for one unit of work, here the
 * slow change. */
static char lend_slow_name[32], lend_b_name[32];

static void *lend_changes_ordinary(void *unused) {
    (void)unused;
    int rc = mkdir(lend_slow_name, 0755);
    return rc == 0 ? NULL : (void *)1;
}

/* The slow change takes 300 ms of the data file service and the higher one comes 100 ms after it
 * began, so the higher one waits some 200 ms: less than this says that it met no change in hand. */
#define LEND_LOCK_MIN_MS 100

#define LEND_CHECK(expr)                                                                         \
    do {                                                                                        \
        if (!(expr)) {                                                                          \
            printf("layer-posix: check failed at line %d: %s (errno %d)\n", __LINE__, #expr, errno); \
            lend_busy_stop = 1;                                                     \
            return (void *)20;                                                                  \
        }                                                                                       \
    } while (0)

static void *lend_lock_waiter(void *unused) {
    (void)unused;
    void *bad = NULL;
    long longest = 0;
    int met = 0;
    for (int round = 0; met < LEND_ROUNDS && longest < LEND_LOCK_LIMIT_MS; round++) {
        LEND_CHECK(round < 3 * LEND_ROUNDS);
        /* A beat of the layer service passes, so that no level of this thread's earlier changes is
         * still lent. */
        nanosleep(&(struct timespec){0, 600000000}, NULL);
        pthread_t ordinary, busy;
        struct lend_busy spin;
        snprintf(lend_slow_name, sizeof lend_slow_name, "/etc/lend-slow-%d", round);
        snprintf(lend_b_name, sizeof lend_b_name, "/etc/lend-b-%d", round);
        LEND_CHECK(lend_fifo(20) == 0);
        /* The loop stands below this thread: it runs while this thread waits in the call. */
        LEND_CHECK(lend_busy_after(&busy, &spin, 100, LEND_LOCK_BUSY_MS, &ordinary,
                                   lend_changes_ordinary) == 0);
        long began = mono_ms();
        LEND_CHECK(mkdir(lend_b_name, 0755) == 0);
        long took = mono_ms() - began;
        lend_busy_stop = 1;
        LEND_CHECK(pthread_join(busy, &bad) == 0 && bad == NULL);
        LEND_CHECK(pthread_setschedparam(pthread_self(), SCHED_OTHER, &(struct sched_param){0}) == 0);
        LEND_CHECK(pthread_join(ordinary, &bad) == 0 && bad == NULL);
        printf("layer-posix: lend-lock: round %d: mkdir took %ld ms\n", round, took);
        /* A shorter call did not meet the ordinary change (the host stood still before it took the
         * lock): it tells nothing, and the round is made again. */
        met += took >= LEND_LOCK_MIN_MS;
        if (took > longest) longest = took;
    }
    printf("layer-posix: lend-lock: the longest mkdir took %ld ms\n", longest);
    LEND_CHECK(longest < LEND_LOCK_LIMIT_MS);
    return NULL;
}

static int lend_run(void *(*body)(void *), const char *name) {
    pthread_t t;
    void *bad = NULL;
    if (pthread_create(&t, NULL, body, NULL) != 0 || pthread_join(t, &bad) != 0 || bad != NULL) return 20;
    printf("layer-posix: %s checks passed\n", name);
    return 0;
}

static struct walking_open lend_ordinary_open;

/* The data file service ends and walks its volume, as in the role "walking". Returns the helper
 * that ends it, 0 for a failure. */
static pid_t lend_die(void) {
    char *argv[] = {"layer-names", "data-die", "unclean", NULL};
    pid_t helper = 0;
    if (posix_spawn(&helper, "/bin/layer-names", NULL, NULL, argv, environ) != 0) return 0;
    nanosleep(&(struct timespec){1, 0}, NULL);
    /* An open, so that the layer service calls the data file service: an instance from before the
     * end learns of it here, and the open goes on until the new one serves. */
    for (int i = 0; i < 600; i++) {
        int fd = open("/walk-a", O_RDONLY);
        if (fd >= 0) return close(fd) == 0 ? helper : 0;
        nanosleep(&(struct timespec){0, 100000000}, NULL);
    }
    return 0;
}

/* An ordinary program meets the walk first (the layer service asks the data file service for its
 * end at that program's level) and waits for its end. */
static int lend_meet_walk(pthread_t *ordinary) {
    lend_ordinary_open = (struct walking_open){0, 0, 0, 0, 0, "/walk-a"};
    if (pthread_create(ordinary, NULL, walking_open_thread, &lend_ordinary_open) != 0) return 1;
    nanosleep(&(struct timespec){1, 0}, NULL);
    return lend_ordinary_open.done;
}

/* One walk with a change that waits for its end: the time of the change, -1 for a failure. With
 * `busy_ms` the change is at SCHED_FIFO 20 and a loop at SCHED_FIFO 10 runs for that long from
 * 600 ms after it began; with 0 it is an ordinary one with nothing beside it. */
static long lend_walk_once(long busy_ms) {
    pthread_t ordinary, busy;
    struct lend_busy spin;
    void *bad = NULL;
    pid_t helper = lend_die();
    if (helper == 0 || lend_meet_walk(&ordinary) != 0) return -(long)__LINE__;
    if (busy_ms != 0 && (lend_fifo(20) != 0 || lend_busy_after(&busy, &spin, 600, busy_ms, NULL, NULL) != 0))
        return -(long)__LINE__;
    long began = mono_ms();
    if (mkdir("/etc/lend-walk", 0755) != 0) return -(long)__LINE__;
    long took = mono_ms() - began;
    lend_busy_stop = 1;
    if (busy_ms != 0 && (pthread_join(busy, &bad) != 0 || bad != NULL)) return -(long)__LINE__;
    if (pthread_setschedparam(pthread_self(), SCHED_OTHER, &(struct sched_param){0}) != 0) return -(long)__LINE__;
    if (pthread_join(ordinary, &bad) != 0 || lend_ordinary_open.rc != 0) {
        printf("layer-posix: lend: the ordinary open ended with errno %d\n", lend_ordinary_open.err);
        return -(long)__LINE__;
    }
    if (wait_ok(helper) != 0 || rmdir("/etc/lend-walk") != 0) return -(long)__LINE__;
    return took;
}

static void *lend_walk_waiter(void *unused) {
    (void)unused;
    /* The measure of this machine: the same walk and the same change with nothing beside it. */
    long alone = lend_walk_once(0);
    printf("layer-posix: lend-walk: alone: mkdir during the walk took %ld ms\n", alone);
    LEND_CHECK(alone >= 0);
    /* Half as long again, and 3 s for the steps of the two builds of the index to differ. With
     * the lend the walk runs at the level 20 as it does alone at the level 2; with none it waits
     * for the end of the loop, which spins for twice the bound. */
    long bound = alone * 3 / 2 + 3000;
    long took = lend_walk_once(2 * bound);
    printf("layer-posix: lend-walk: mkdir during the walk took %ld ms, bound %ld ms\n", took, bound);
    LEND_CHECK(took >= 0);
    LEND_CHECK(took <= bound);
    return NULL;
}

/* A SCHED_FIFO 20 program waits for the end of the walk and is killed: nothing of its level is left,
 * and a loop at SCHED_FIFO 10 keeps its CPU while the walk goes on. What the walk takes from the loop
 * is measured twice in one walk, with the program waiting and after it was killed, and the second has
 * to be a tenth of the first at most: how much the walk takes depends on the machine. The measure
 * is the CPU time of the loop's thread, so time the host gives to others is no loss of the loop. */
#define LEND_KILL_WINDOW_MS 1500
/* With the program waiting the walk takes this much of the loop at least, in thousandths. */
#define LEND_KILL_SEEN 20

static long long lend_clock(clockid_t clock) {
    struct timespec now = {0, 0};
    clock_gettime(clock, &now);
    return now.tv_sec * 1000000000LL + now.tv_nsec;
}

static void *lend_kill_spin(void *lost) {
    if (lend_fifo(10) != 0) return (void *)1;
    long long start = lend_clock(CLOCK_MONOTONIC), ran = lend_clock(CLOCK_THREAD_CPUTIME_ID), at;
    while ((at = lend_clock(CLOCK_MONOTONIC)) - start < LEND_KILL_WINDOW_MS * 1000000LL) {}
    ran = lend_clock(CLOCK_THREAD_CPUTIME_ID) - ran;
    *(long *)lost = 1000 - (long)(ran * 1000 / (at - start));
    return NULL;
}

/* The thousandths of a window that a loop at SCHED_FIFO 10 loses, -1 for a failure. */
static long lend_kill_lost(void) {
    pthread_t spin;
    void *bad = NULL;
    long lost = -1;
    if (pthread_create(&spin, NULL, lend_kill_spin, &lost) != 0) return -1;
    return pthread_join(spin, &bad) == 0 && bad == NULL ? lost : -1;
}

static void *lend_kill_waiter(void *unused) {
    (void)unused;
    pthread_t ordinary;
    void *bad = NULL;
    pid_t helper = lend_die();
    LEND_CHECK(helper != 0 && lend_meet_walk(&ordinary) == 0);
    pid_t waiter = fork();
    LEND_CHECK(waiter >= 0);
    if (waiter == 0) {
        if (lend_fifo(20) != 0) _exit(2);
        mkdir("/etc/lend-kill", 0755);
        _exit(3);
    }
    /* The waiter is answered WALKING and waits, and the walk runs at its level. */
    nanosleep(&(struct timespec){0, 500000000}, NULL);
    long waited = lend_kill_lost();
    int status = 0;
    LEND_CHECK(waitpid(waiter, &status, WNOHANG) == 0);
    LEND_CHECK(kill(waiter, SIGKILL) == 0 && waitpid(waiter, &status, 0) == waiter);
    LEND_CHECK(WIFSIGNALED(status));
    long killed = lend_kill_lost();
    /* The walk went on through both windows. */
    LEND_CHECK(!lend_ordinary_open.done);
    printf("layer-posix: lend-kill: the walk took %ld thousandths of the loop's CPU, %ld after the kill\n", waited, killed);
    LEND_CHECK(waited >= LEND_KILL_SEEN && killed >= 0);
    LEND_CHECK(killed * 10 <= waited);
    LEND_CHECK(pthread_join(ordinary, &bad) == 0 && lend_ordinary_open.rc == 0);
    LEND_CHECK(wait_ok(helper) == 0);
    return NULL;
}

static int lend_lock_first(void) { return lend_run(lend_lock_waiter, "lend-lock"); }
static int lend_walk_first(void) { return lend_run(lend_walk_waiter, "lend-walk"); }
static int lend_kill_first(void) { return lend_run(lend_kill_waiter, "lend-kill"); }

static int walking_first(void) {
    run_check("an open with O_TRUNC waits for the walk of the data file service and a signal ends the wait of another", walking_opens);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: walking checks passed\n");
    return 0;
}

/* ---------------------------------------------------------------- calls across a restart and a ROLLBACK (#675)
 *
 * Two threads of a running program stat in a loop, one a name of the lower set (answered in the
 * request) and one a name of the layer (a job), while the layer service ends and comes back (the
 * name `.die` of `probe-restart`) and while a ROLLBACK rebuilds the index of 8,192 names. A call never
 * ends with EIO, and the longest wait is told for the console to judge. */

#define LOOP_THREADS 2
static const char *loop_name[LOOP_THREADS] = {"/bin/layer-posix", "/etc"};
static volatile int loop_stop;
/* The times (ms of the clock of the guest) of the two ends of the service and of the ROLLBACK, for the
 * line that tells a failed call (#916). */
static volatile long loop_die[2];
static volatile long loop_rollback_at;
static volatile int loop_pause;
static volatile long loop_ok[LOOP_THREADS];
static volatile long loop_errors[LOOP_THREADS];
static volatile long loop_eio[LOOP_THREADS];
static volatile int loop_errno[LOOP_THREADS];
static volatile long loop_longest[LOOP_THREADS];
static volatile long loop_first_at[LOOP_THREADS];

static void *loop_stat(void *arg) {
    long at = (long)(intptr_t)arg;
    struct stat st;
    while (!loop_stop) {
        while (loop_pause) {
            struct timespec q = {0, 20000000};
            nanosleep(&q, NULL);
        }
        long t0 = mono_ms();
        int rc = stat(loop_name[at], &st);
        int err = errno;
        long t1 = mono_ms();
        if (rc == 0) {
            if (loop_ok[at] == 0) loop_first_at[at] = t1;
            loop_ok[at]++;
        } else {
            loop_errors[at]++;
            loop_errno[at] = err;
            if (err == EIO) loop_eio[at]++;
            /* The call that failed: which, when, and where it stands against the ends of the service. */
            printf("layer-posix: restartloop: FAILED CALL %ld of the %s thread (%s): errno %d, sent at %ld ms, answered at %ld ms (%ld ms), die 1 at %ld ms, die 2 at %ld ms, rollback at %ld ms; sent %ld ms after die 1, %ld ms after die 2\n",
                   loop_ok[at] + loop_errors[at], at == 0 ? "lower name" : "layer name", loop_name[at], err, t0, t1, t1 - t0,
                   loop_die[0], loop_die[1], loop_rollback_at, t0 - loop_die[0], t0 - loop_die[1]);
        }
        if (t1 - t0 > loop_longest[at]) loop_longest[at] = t1 - t0;
        struct timespec p = {0, 2000000};
        nanosleep(&p, NULL);
    }
    return NULL;
}

static void loop_reset(void) {
    for (int k = 0; k < LOOP_THREADS; k++) {
        loop_ok[k] = 0;
        loop_errors[k] = 0;
        loop_eio[k] = 0;
        loop_errno[k] = 0;
        loop_longest[k] = 0;
    }
}

static void loop_tell(const char *what, long took) {
    for (int k = 0; k < LOOP_THREADS; k++) {
        printf("layer-posix: restartloop: %s (%s): %ld answered, %ld failed (errno %d, %ld of them EIO), longest wait %ld ms, %s %ld ms\n",
               what, k == 0 ? "lower name" : "layer name", loop_ok[k], loop_errors[k], loop_errno[k], loop_eio[k],
               loop_longest[k], strcmp(what, "restart") == 0 ? "die to the first answer" : "the rollback took", took);
    }
}

/* Waits until both threads have been answered more often than `base` says (zeros: at all). */
static void loop_wait_answered(const long base[LOOP_THREADS]) {
    for (int tries = 0; tries < 6000; tries++) {
        if (loop_ok[0] > base[0] && loop_ok[1] > base[1]) return;
        struct timespec p = {0, 10000000};
        nanosleep(&p, NULL);
    }
}

static int recheck_armed_in_every_wait(const char *when) {
    unsigned waits = lp_recheck_waits(), armed = lp_recheck_armed();
    printf("layer-posix: restartloop: the recheck was armed in %u of %u waits %s\n", armed, waits, when);
    if (waits == 0 || armed != waits) {
        printf("layer-posix: restartloop: the recheck of a held wait was left out (%u armed of %u)\n", armed, waits);
        return 0;
    }
    return 1;
}

static int restartloop_first(void) {
    pthread_t id[LOOP_THREADS];
    loop_stop = 0;
    loop_reset();
    for (long k = 0; k < LOOP_THREADS; k++) {
        LP_CHECK(pthread_create(&id[k], NULL, loop_stat, (void *)(intptr_t)k) == 0);
    }
    /* The first answers come when the build of the first instance ends. */
    static const long none[LOOP_THREADS] = {0, 0};
    loop_wait_answered(none);
    struct timespec rest = {2, 0};
    nanosleep(&rest, NULL);
    printf("layer-posix: restartloop: the first instance answers, %ld and %ld calls\n", loop_ok[0], loop_ok[1]);
    /* The threads waited for the first build with a notification the service held: every such wait
     * sets the timer of the recheck, which is what finds a service that ended under the wait. The
     * count does not depend on the timing of the restart that follows. */
    if (!recheck_armed_in_every_wait("after the first build")) return 20;
    /* The restart: the open of `.die` for writing ends the service (a call that changes is not sent
     * again, so each open ends one instance); the call itself fails. The second open takes the session
     * of the instance that came back and ends it too. A read-only open would be sent to every new
     * instance until the third fresh one ended under it: four instances for each end, eight in two
     * seconds, which init gives up (five failures in 60 s). */
    loop_reset();
    long die = mono_ms();
    loop_die[0] = die;
    (void)open("/etc/.die", O_WRONLY | O_TRUNC);
    (void)open("/etc/.die", O_WRONLY | O_TRUNC);
    printf("layer-posix: restartloop: die sent at %ld ms\n", die);
    /* A call that only reads is sent to each new instance until the third fresh one ended under it
     * (FRESH_DEATHS_MAX of the client: four instances for a poison request, under init's five
     * failures in 60 s). A call that began after the first end meets every later end as a fresh
     * death, so the four ends of this probe must not fall inside one call: the second pair comes
     * when both threads have been answered by the instance after the first pair (#960). That
     * instance is ended once it answers, and the one after it at its build, with the threads
     * waiting for it with a notification the service holds: they go on with the one after. The
     * count of answers is taken after the first pair ended: the answers the threads got before the
     * ends (the count was zeroed just before them) would let the second pair come at once, inside
     * the calls that met the first pair. */
    long base[LOOP_THREADS];
    for (int k = 0; k < LOOP_THREADS; k++) base[k] = loop_ok[k];
    loop_wait_answered(base);
    loop_die[1] = mono_ms();
    (void)open("/etc/.die", O_WRONLY | O_TRUNC);
    (void)open("/etc/.die", O_WRONLY | O_TRUNC);
    /* Wait for both loops to be answered by the instance after the second pair: the count is taken
     * again here, as the answers between the pairs are past the first one already. The quiet time
     * below has to begin after the last build, or the check of the layers has not begun when the
     * ROLLBACK comes on a slow host. */
    for (int k = 0; k < LOOP_THREADS; k++) base[k] = loop_ok[k];
    loop_wait_answered(base);
    long first = loop_first_at[0] > loop_first_at[1] ? loop_first_at[0] : loop_first_at[1];
    nanosleep(&rest, NULL);
    loop_tell("restart", first - die);
    long restart_errors = loop_errors[0] + loop_errors[1];
    long restart_eio = loop_eio[0] + loop_eio[1];
    /* The program is quiet for 5 s (2 s of silence, up to 1 s to the next heartbeat of the service
     * and a margin), so that the service starts its own check of all the layers, and the ROLLBACK
     * comes while the check runs: the check gives way to it (#891). */
    loop_pause = 1;
    struct timespec quiet5 = {5, 0};
    nanosleep(&quiet5, NULL);
    loop_pause = 0;
    struct timespec brief = {0, 300000000};
    nanosleep(&brief, NULL);
    /* The ROLLBACK to the lowest layer: the index is built again. */
    loop_reset();
    long r0 = mono_ms();
    loop_rollback_at = r0;
    int code = run_helper("rollback", "0", NULL);
    long took = mono_ms() - r0;
    printf("layer-posix: restartloop: rollback helper ended with %d\n", code);
    nanosleep(&rest, NULL);
    loop_stop = 1;
    for (long k = 0; k < LOOP_THREADS; k++) pthread_join(id[k], NULL);
    loop_tell("rollback", took);
    if (!recheck_armed_in_every_wait("at the end")) return 20;
    long rollback_errors = loop_errors[0] + loop_errors[1];
    long rollback_eio = loop_eio[0] + loop_eio[1];
    if (code != 0 || restart_errors != 0 || rollback_errors != 0) {
        printf("layer-posix: %ld failed calls (%ld EIO) across the restart and %ld (%ld EIO) across the rollback\n",
               restart_errors, restart_eio, rollback_errors, rollback_eio);
        return 20;
    }
    printf("layer-posix: restartloop checks passed\n");
    return 0;
}


/* ---------------------------------------------------------------- a storm of stats (#890)
 *
 * 24 threads of one process stat names of the layered root, 200 calls each, at once. A stat never
 * ends with EMFILE (the limit of path calls of a session of the data file service is a limit to
 * retry) and none with EIO. */

#define STORM_THREADS 24
#define STORM_CALLS 200
static long storm_calls;
static int storm_layer_names;
static long storm_emfile[STORM_THREADS], storm_eio[STORM_THREADS], storm_other[STORM_THREADS];
static pthread_barrier_t storm_start;
static long storm_longest[STORM_THREADS];

static void *storm_stat(void *arg) {
    long at = (long)(intptr_t)arg;
    struct stat st;
    /* Half of the threads stat a name of the lower set, half a name of the layer (a job). */
    const char *name = storm_layer_names && at % 2 != 0 ? "/etc" : "/bin/layer-posix";
    pthread_barrier_wait(&storm_start);
    for (int k = 0; k < storm_calls; k++) {
        long t0 = mono_ms();
        if (stat(name, &st) != 0) {
            if (errno == EMFILE) storm_emfile[at]++;
            else if (errno == EIO) storm_eio[at]++;
            else storm_other[at]++;
        }
        long took = mono_ms() - t0;
        if (took > storm_longest[at]) storm_longest[at] = took;
    }
    return NULL;
}

static int statstorm_round(long calls, int policy, long *emfile, long *eio, long *other, long *longest) {
    pthread_t id[STORM_THREADS];
    /* SCHED_FIFO: the answer to a call puts such a thread behind the others of its level, so their
     * calls are under way together. A thread of SCHED_OTHER keeps its slice and ends call after
     * call alone on one CPU. */
    pthread_attr_t attr;
    struct sched_param level = {.sched_priority = policy == SCHED_FIFO};
    LP_CHECK(pthread_attr_init(&attr) == 0 && pthread_attr_setstacksize(&attr, 65536) == 0);
    LP_CHECK(pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) == 0);
    LP_CHECK(pthread_attr_setschedpolicy(&attr, policy) == 0 && pthread_attr_setschedparam(&attr, &level) == 0);
    storm_calls = calls;
    LP_CHECK(pthread_barrier_init(&storm_start, NULL, STORM_THREADS + 1) == 0);
    for (long k = 0; k < STORM_THREADS; k++) {
        storm_emfile[k] = storm_eio[k] = storm_other[k] = storm_longest[k] = 0;
        LP_CHECK(pthread_create(&id[k], &attr, storm_stat, (void *)(intptr_t)k) == 0);
    }
    pthread_attr_destroy(&attr);
    pthread_barrier_wait(&storm_start);
    for (long k = 0; k < STORM_THREADS; k++) {
        LP_CHECK(pthread_join(id[k], NULL) == 0);
        *emfile += storm_emfile[k];
        *eio += storm_eio[k];
        *other += storm_other[k];
        if (storm_longest[k] > *longest) *longest = storm_longest[k];
    }
    LP_CHECK(pthread_barrier_destroy(&storm_start) == 0);
    return 0;
}

/* Rounds of fresh threads released together (the first call of each thread meets the others at once),
 * and one round of long loops. */
static int statstorm_first(void) {
    long emfile = 0, eio = 0, other = 0, longest = 0, calls = 0;
    for (int round = 0; round < 6; round++) {
        storm_layer_names = round >= 3;
        LP_CHECK(statstorm_round(1, SCHED_FIFO, &emfile, &eio, &other, &longest) == 0);
        calls += STORM_THREADS;
    }
    storm_layer_names = 1;
    LP_CHECK(statstorm_round(STORM_CALLS, SCHED_OTHER, &emfile, &eio, &other, &longest) == 0);
    calls += (long)STORM_THREADS * STORM_CALLS;
    printf("layer-posix: statstorm: %ld calls, %ld EMFILE, %ld EIO, %ld other failures, longest %ld ms, %u retries of the client\n",
           calls, emfile, eio, other, longest, lp_retries());
    if (emfile != 0 || eio != 0 || other != 0) return 20;
    printf("layer-posix: statstorm checks passed\n");
    return 0;
}

/* ---------------------------------------------------------------- instances that end in a row (#916)
 *
 * The layer service of this probe has the feature probe-die-first-request: three instances in a row
 * end at their first request that names `.die-first`. Two threads stat that name (the answer is ENOENT)
 * across the three deaths: a call that only reads is sent to each new instance until the window of its
 * first close is spent, so no call ends with EIO. */

#define CHAIN_THREADS 2
static volatile int chain_stop;
static volatile long chain_ok[CHAIN_THREADS];
static volatile long chain_eio[CHAIN_THREADS];
static volatile long chain_other[CHAIN_THREADS];
static volatile long chain_longest[CHAIN_THREADS];

static void *chain_stat(void *arg) {
    long at = (long)(intptr_t)arg;
    struct stat st;
    while (!chain_stop) {
        long t0 = mono_ms();
        int rc = stat("/etc/.die-first", &st);
        int err = errno;
        long t1 = mono_ms();
        if (rc == -1 && err == ENOENT) {
            chain_ok[at]++;
        } else {
            if (err == EIO) chain_eio[at]++;
            else chain_other[at]++;
            printf("layer-posix: diechain: FAILED CALL %ld of thread %ld: rc %d, errno %d, sent at %ld ms, answered at %ld ms (%ld ms)\n",
                   chain_ok[at] + chain_eio[at] + chain_other[at], at, rc, err, t0, t1, t1 - t0);
        }
        if (t1 - t0 > chain_longest[at]) chain_longest[at] = t1 - t0;
        struct timespec p = {0, 2000000};
        nanosleep(&p, NULL);
    }
    return NULL;
}

static int diechain_first(void) {
    pthread_t id[CHAIN_THREADS];
    /* The session is open before the threads call: its death does not count against their calls. */
    {
        struct stat st;
        LP_CHECK(stat("/etc", &st) == 0);
    }
    chain_stop = 0;
    for (long k = 0; k < CHAIN_THREADS; k++) {
        LP_CHECK(pthread_create(&id[k], NULL, chain_stat, (void *)(intptr_t)k) == 0);
    }
    /* Until each thread has had 20 answers (the instance after the three that end answers them), at
     * most 60 s. */
    for (int tries = 0; tries < 3000; tries++) {
        if (chain_ok[0] >= 20 && chain_ok[1] >= 20) break;
        struct timespec p = {0, 20000000};
        nanosleep(&p, NULL);
    }
    chain_stop = 1;
    for (long k = 0; k < CHAIN_THREADS; k++) pthread_join(id[k], NULL);
    long ok = chain_ok[0] + chain_ok[1], eio = chain_eio[0] + chain_eio[1], other = chain_other[0] + chain_other[1];
    long longest = chain_longest[0] > chain_longest[1] ? chain_longest[0] : chain_longest[1];
    printf("layer-posix: diechain: %ld answered, %ld failed with EIO, %ld with another errno, longest call %ld ms\n", ok, eio, other, longest);
    if (eio != 0 || other != 0 || chain_ok[0] < 20 || chain_ok[1] < 20) return 20;
    printf("layer-posix: diechain checks passed\n");
    return 0;
}

/* ---------------------------------------------------------------- a request that ends the service (#916)
 *
 * The layer service of this probe has the feature probe-poison: every instance ends while it serves a
 * request that names `.poison`. A call that only reads is sent to the next instance after each end, and
 * stops after the third fresh instance that ended under it: four instances end, which is under init's
 * five failures in 60 s, the call answers EIO, and the next stat of an ordinary name succeeds. */

static int poison_first(void) {
    struct stat st;
    /* The session is open before the call: its death does not count against the call. */
    LP_CHECK(stat("/etc", &st) == 0);
    long t0 = mono_ms();
    int rc = stat("/etc/.poison", &st);
    int err = errno;
    long t1 = mono_ms();
    printf("layer-posix: poison: the request that ends the service: rc %d, errno %d after %ld ms\n", rc, err, t1 - t0);
    LP_CHECK(rc == -1 && err == EIO);
    long u0 = mono_ms();
    rc = stat("/etc", &st);
    err = errno;
    long u1 = mono_ms();
    printf("layer-posix: poison: the next stat of /etc: rc %d, errno %d after %ld ms\n", rc, rc == 0 ? 0 : err, u1 - u0);
    LP_CHECK(rc == 0);
    if (failures != 0) return 20;
    printf("layer-posix: poison checks passed\n");
    return 0;
}

static int launcher(void) {
    /* The building probe runs in the process init started: a program started from the layered
     * root would wait for the build before its first instruction. */
    if (strcmp(LAYER_POSIX_MODE, "building") == 0) return building_first();
    if (strcmp(LAYER_POSIX_MODE, "starved") == 0) return starved_first();
    if (strcmp(LAYER_POSIX_MODE, "late") == 0) return late_first();
    if (strcmp(LAYER_POSIX_MODE, "statstorm") == 0) return statstorm_first();
    if (strcmp(LAYER_POSIX_MODE, "restartloop") == 0) return restartloop_first();
    if (strcmp(LAYER_POSIX_MODE, "diechain") == 0) return diechain_first();
    if (strcmp(LAYER_POSIX_MODE, "poison") == 0) return poison_first();
    char *argv[] = {"layer-posix", LAYER_POSIX_MODE, NULL};
    pid_t pid = 0;
    int code = posix_spawn(&pid, "/bin/layer-posix", NULL, NULL, argv, environ);
    if (code != 0) {
        printf("layer-posix: the launcher could not start /bin/layer-posix (error %d)\n", code);
        return 20;
    }
    int status = wait_ok(pid);
    if (status != 0) printf("layer-posix: the program ended with %d\n", status);
    return status == 0 ? 0 : 20;
}

/* ---- the shares of the users in the layer service's sessions (the role "cloneshare", `cargo
 * xtask layer-posix clone-share`, #1837) ----
 *
 * User 1000 takes every session the service gives it, first by CLONE and then by SESSION through
 * the root. Beside it the superuser still forks with a directory of the layered root open, and so
 * does user 1001. */
extern int lp_fill(unsigned kind, int *refusal);

enum { CS_CHAIN, CS_BOUND_CHAIN, CS_SESSION, CS_OWN };
/* `layerd::sessions`: PER_PROCESS, UNNAMED_MOST and USER_MOST. */
enum { CS_PER_PROCESS = 16, CS_UNNAMED = 32, CS_USER = 112, CS_HOLDERS = 3 };

struct cs_held {
    pid_t pid;
    int release;
    int made[3];
};

/* A child of user 1000 that takes what `kinds` name (-1 ends them), says how many of each and
 * keeps them until its pipe closes. It is forked while the parent has a directory of the layered
 * root open, so it starts with a clone of the parent's session that nobody bound. */
static int cs_holder(const int *kinds, struct cs_held *held) {
    int up[2], down[2];
    held->pid = -1;
    held->release = -1;
    memset(held->made, 0, sizeof held->made);
    if (pipe(up) != 0 || pipe(down) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        int error = errno;
        close(up[0]);
        close(up[1]);
        close(down[0]);
        close(down[1]);
        errno = error;
        return -1;
    }
    if (pid == 0) {
        close(up[0]);
        close(down[1]);
        int made[3] = {-2, -2, -2};
        if (setgid(1000) == 0 && setuid(1000) == 0) {
            for (int i = 0; i < 3 && kinds[i] >= 0; i++) {
                int refusal = 0;
                made[i] = lp_fill(kinds[i], &refusal);
                printf("layer-posix: clone-share: user 1000 took %d by fill %d (errno %d)\n",
                       made[i], kinds[i], refusal);
            }
        }
        fflush(stdout);
        if (write(up[1], made, sizeof made) != sizeof made) _exit(2);
        char go;
        _exit(read(down[0], &go, 1) == 0 ? 0 : 3);
    }
    close(up[1]);
    close(down[0]);
    if (read(up[0], held->made, sizeof held->made) != sizeof held->made) return -1;
    close(up[0]);
    held->pid = pid;
    held->release = down[1];
    return 0;
}

static int cs_end(const struct cs_held *held) {
    int status = 0;
    close(held->release);
    return waitpid(held->pid, &status, 0) == held->pid && WIFEXITED(status)
                   && WEXITSTATUS(status) == 0 ? 0 : -1;
}

/* A child of `uid` that opens a directory of the layered root, forks and waits: 0, or the errno
 * of the step that failed. */
static int cs_fork(uid_t uid) {
    pid_t pid = fork();
    if (pid < 0) return errno;
    if (pid == 0) {
        if (uid != 0 && (setgid(uid) != 0 || setuid(uid) != 0)) _exit(100);
        int dir = open("/etc", O_RDONLY | O_DIRECTORY);
        if (dir < 0) _exit(errno);
        pid_t kid = fork();
        if (kid < 0) _exit(errno);
        if (kid == 0) _exit(0);
        int status = 0;
        _exit(waitpid(kid, &status, 0) == kid && status == 0 ? 0 : ECHILD);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return ECHILD;
    return WEXITSTATUS(status);
}

static int cs_forks_beside(const char *flood) {
    int root = cs_fork(0), other = cs_fork(1001);
    printf("layer-posix: clone-share: beside the %s a fork of the superuser: errno %d, of user 1001: errno %d\n",
           flood, root, other);
    return root == 0 && other == 0 ? 0 : 1;
}

static int cs_by_clone(void) {
    static const int kinds[3] = {CS_OWN, CS_CHAIN, CS_BOUND_CHAIN};
    struct cs_held held;
    LP_CHECK(cs_holder(kinds, &held) == 0);
    /* The clones of an unbound session count against that session: the superuser, who made it,
     * still forks, whatever the child takes. */
    int forks = cs_forks_beside("clones");
    LP_CHECK(cs_end(&held) == 0);
    LP_CHECK(forks == 0);
    LP_CHECK(held.made[0] == CS_PER_PROCESS);
    LP_CHECK(held.made[1] == CS_UNNAMED - CS_PER_PROCESS);
    /* The user's share holds the session BIND moved to it beside the chain's. */
    LP_CHECK(held.made[2] == CS_USER - 1);
    return 0;
}

/* What one attempt of cs_by_session saw. */
struct cs_sessions {
    int forks, sessions, rest, last, started;
};

/* Three processes take their 16 by SESSION, a chain of CLONE takes what is left of the user's
 * share, and a fourth process is refused at its first SESSION: SESSION is counted for the user.
 * The pool of this image has room for eight processes, so five stand beside the forks. */
static int cs_sessions_once(struct cs_sessions *saw) {
    static const int by_session[3] = {CS_SESSION, -1, -1};
    static const int by_clone[3] = {CS_BOUND_CHAIN, -1, -1};
    struct cs_held held[CS_HOLDERS + 2];
    const int holders = CS_HOLDERS + 2;
    memset(saw, 0, sizeof *saw);
    /* A holder that does not start, as under the break, leaves the forks beside the others. */
    int started = 0;
    while (started < holders
           && cs_holder(started == CS_HOLDERS ? by_clone : by_session, &held[started]) == 0)
        started++;
    saw->started = started == holders;
    for (int i = 0; i < started && i < CS_HOLDERS; i++) saw->sessions += held[i].made[0];
    if (started > CS_HOLDERS) saw->rest = held[CS_HOLDERS].made[0];
    if (saw->started) saw->last = held[CS_HOLDERS + 1].made[0];
    printf("layer-posix: clone-share: user 1000 holds %d by SESSION, %d by CLONE and %d more by SESSION\n",
           saw->sessions, saw->rest, saw->last);
    saw->forks = cs_forks_beside("sessions");
    /* A holder has the pipe ends of those forked before it: the last one goes first. */
    for (int i = started - 1; i >= 0; i--) LP_CHECK(cs_end(&held[i]) == 0);
    return 0;
}

/* The session BIND moved to the user is the one more of its share. */
static int cs_counts_right(const struct cs_sessions *saw) {
    return saw->sessions == CS_HOLDERS * CS_PER_PROCESS
           && saw->rest == CS_USER - saw->sessions - 1 && saw->last == 0;
}

static int cs_by_session(void) {
    struct cs_sessions saw;
    /* The sessions of the check before may still be closing, and count for the user until the
     * service has heard of each: the attempt repeats for 5 s at the most. */
    for (int attempt = 0;; attempt++) {
        LP_CHECK(cs_sessions_once(&saw) == 0);
        if (saw.forks != 0 || !saw.started || cs_counts_right(&saw) || attempt == 50) break;
        struct timespec pause = {0, 100 * 1000 * 1000};
        nanosleep(&pause, NULL);
    }
    LP_CHECK(saw.forks == 0);
    LP_CHECK(saw.started);
    LP_CHECK(cs_counts_right(&saw));
    return 0;
}

/* The files of `/shares` and the shares of the data file service (`datafs::admit::USER_FILES`):
 * what one user holds, what a second one takes beside it, and one more for the superuser. */
enum { CS_USER_FILES = 80, CS_OTHER_FILES = 16, CS_FILES = CS_USER_FILES + CS_OTHER_FILES + 1 };
/* The descriptions one session holds (`datafs::server::HELD_MAX`). */
enum { CS_HELD = 64 };

static void cs_name(int i, char *path, size_t size) {
    snprintf(path, size, "/shares/f%d", i);
}

static int cs_make_files(void) {
    LP_CHECK(mkdir("/shares", 0755) == 0);
    for (int i = 0; i < CS_FILES; i++) {
        char path[32];
        cs_name(i, path, sizeof path);
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
        LP_CHECK(fd >= 0);
        LP_CHECK(close(fd) == 0);
    }
    return 0;
}

/* A forked child of `uid` that opens the files `first` to `first + count - 1` until one is
 * refused, says how many it took and the errno, and keeps them until its pipe closes. */
static int cs_opener(uid_t uid, int first, int count, struct cs_held *held) {
    int up[2], down[2];
    memset(held, 0, sizeof *held);
    held->pid = -1;
    held->release = -1;
    if (pipe(up) != 0 || pipe(down) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        close(up[0]);
        close(down[1]);
        int made[3] = {0, 0, 0};
        if (uid != 0 && (setgid(uid) != 0 || setuid(uid) != 0)) _exit(100);
        for (int i = 0; i < count; i++) {
            char path[32];
            cs_name(first + i, path, sizeof path);
            if (open(path, O_RDONLY) < 0) {
                made[1] = errno;
                break;
            }
            made[0]++;
        }
        if (write(up[1], made, sizeof made) != sizeof made) _exit(2);
        char go;
        _exit(read(down[0], &go, 1) == 0 ? 0 : 3);
    }
    close(up[1]);
    close(down[0]);
    if (read(up[0], held->made, sizeof held->made) != sizeof held->made) return -1;
    close(up[0]);
    held->pid = pid;
    held->release = down[1];
    return 0;
}

/* Every child inherits the parent's descriptor of `/data`, so its session with the data file
 * service is a clone nobody bound: the first open binds it, and each user pays for its own
 * files (#1847). */
static int cs_by_open(void) {
    struct cs_held first, more, second, superuser;
    LP_CHECK(cs_make_files() == 0);
    /* A descriptor of the data file service: a child of this process starts with a session that
     * holds it. */
    int data = open("/data", O_RDONLY | O_DIRECTORY);
    LP_CHECK(data >= 0);
    /* One session holds CS_HELD descriptions at most, and the inherited one is among them: a
     * second process of the user takes the rest of its share and asks for one more. */
    int rest = CS_USER_FILES - (CS_HELD - 1);
    LP_CHECK(cs_opener(1000, 0, CS_HELD - 1, &first) == 0);
    LP_CHECK(cs_opener(1000, CS_HELD - 1, rest + 1, &more) == 0);
    LP_CHECK(cs_opener(1001, CS_USER_FILES, CS_OTHER_FILES, &second) == 0);
    LP_CHECK(cs_opener(0, CS_FILES - 1, 1, &superuser) == 0);
    printf("layer-posix: clone-share: opens: user 1000 %d and %d, errno %d, user 1001 %d, errno %d, the superuser errno %d\n",
           first.made[0], more.made[0], more.made[1], second.made[0], second.made[1], superuser.made[1]);
    LP_CHECK(cs_end(&superuser) == 0);
    LP_CHECK(cs_end(&second) == 0);
    LP_CHECK(cs_end(&more) == 0);
    LP_CHECK(cs_end(&first) == 0);
    LP_CHECK(close(data) == 0);
    LP_CHECK(first.made[0] == CS_HELD - 1);
    LP_CHECK(more.made[0] == rest && more.made[1] == ENFILE);
    LP_CHECK(second.made[0] == CS_OTHER_FILES);
    LP_CHECK(superuser.made[0] == 1);
    return 0;
}

static int cloneshare_first(void) {
    int dir = open("/etc", O_RDONLY | O_DIRECTORY);
    if (dir < 0) {
        printf("layer-posix: clone-share: no directory of the root, errno %d\n", errno);
        return 21;
    }
    run_check("a user that clones leaves the others their forks", cs_by_clone);
    run_check("a user that takes sessions leaves the others their forks", cs_by_session);
    run_check("a user that fills its share leaves the others their opens", cs_by_open);
    close(dir);
    if (failures != 0) {
        printf("layer-posix: %d checks failed\n", failures);
        return 20;
    }
    printf("layer-posix: clone share checks passed\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 2 && strcmp(argv[1], "child-list") == 0) return child_list(argv);
    if (argc > 1 && strcmp(argv[1], "exit0") == 0) return 0;
    if (argc > 3 && strcmp(argv[1], "die-child") == 0) return die_child(argv[2], argv[3]);
    if (argc > 5 && strcmp(argv[1], "stale-child") == 0) return stale_child(argv);
    if (argc > 5 && strcmp(argv[1], "desc-child") == 0) return desc_child(argv);
    if (argc > 3 && strcmp(argv[1], "dev-child") == 0) return dev_child(argv);
    if (argc > 2 && strcmp(argv[1], "nopath-child") == 0) return nopath_child(argv);
    if (argc > 2 && strcmp(argv[1], "places") == 0) return places_role(argv);
    if (argc > 2 && strcmp(argv[1], "ended") == 0) return ended_role(argv);
    if (argc > 1 && strcmp(argv[1], "forged") == 0) return forged_role();
    if (argc > 1 && strcmp(argv[1], "setid") == 0) return setid_role();
    if (argc > 2 && strcmp(argv[1], "genuine") == 0) return genuine_role(argv);
    if (argc > 1 && strcmp(argv[1], "script-euid") == 0) return script_euid();
    if (argc > 1 && strcmp(argv[1], "script-run") == 0) return script_run(argc, argv);
    if (argc > 1 && strcmp(argv[1], "run") == 0) return first();
    if (argc > 1 && strcmp(argv[1], "script") == 0) return script_first();
    if (argc > 1 && strcmp(argv[1], "restart") == 0) return restart_first();
    if (argc > 1 && strcmp(argv[1], "building") == 0) return building_first();
    if (argc > 1 && strcmp(argv[1], "walking") == 0) return walking_first();
    if (argc > 1 && strcmp(argv[1], "lend-lock") == 0) return lend_lock_first();
    if (argc > 1 && strcmp(argv[1], "lend-walk") == 0) return lend_walk_first();
    if (argc > 1 && strcmp(argv[1], "lend-kill") == 0) return lend_kill_first();
    if (argc > 1 && strcmp(argv[1], "bare") == 0) return bare_first();
    if (argc > 1 && strcmp(argv[1], "cloneshare") == 0) return cloneshare_first();
    if (argc > 1 && strcmp(argv[1], "growth") == 0) return growth_first();
    if (argc > 1 && strcmp(argv[1], "write") == 0) return write_first();
    if (argc > 1 && strcmp(argv[1], "reread") == 0) return reread_first();
    if (argc > 1 && strcmp(argv[1], "copy") == 0) return copy_first();
    if (argc > 1 && strcmp(argv[1], "copyreread") == 0) return copyreread_first();
    if (argc > 1 && strcmp(argv[1], "freeze") == 0) return freeze_first();
    if (argc > 1 && strcmp(argv[1], "freezereread") == 0) return freezereread_first();
    if (argc > 1 && strcmp(argv[1], "sealfirst") == 0) return sealfirst_first();
    if (argc > 1 && strcmp(argv[1], "rollback") == 0) return rollback_first();
    if (argc > 1 && strcmp(argv[1], "rollbackreread") == 0) return rollbackreread_first();
    if (argc > 1 && strcmp(argv[1], "copyrace") == 0) return race_first();
    if (argc > 1 && strcmp(argv[1], "copyplace") == 0) return place_first();
    if (argc > 1 && strcmp(argv[1], "copyfull") == 0) return full_first();
    if (argc > 1 && strcmp(argv[1], "copyfullreread") == 0) return fullreread_first();
    if (argc > 1 && strcmp(argv[1], "cut") == 0) return cut_first();
    if (argc > 1 && strcmp(argv[1], "cutverify") == 0) return cutverify_first();
    if (argc > 1 && strcmp(argv[1], "sync") == 0) return sync_first();
    if (argc > 1 && strcmp(argv[1], "syncverify") == 0) return syncverify_first();
    if (argc > 1 && strcmp(argv[1], "tamper") == 0) return tamper_first();
    if (argc > 1 && strcmp(argv[1], "tampercheck") == 0) return tampercheck_first();
    if (argc > 1 && strcmp(argv[1], "tamperreread") == 0) return tamperreread_first();
    if (argc > 1 && strcmp(argv[1], "tamperchain") == 0) return tamperchain_first();
    if (argc > 1 && strcmp(argv[1], "cutseal") == 0) return cutseal_first();
    if (argc > 1 && strcmp(argv[1], "cutsealverify") == 0) return cutsealverify_first();
    if (argc > 1 && strcmp(argv[1], "cutfreeze") == 0) return cutfreeze_first();
    if (argc > 1 && strcmp(argv[1], "cutrollback") == 0) return cutrollback_first();
    if (argc > 1 && strcmp(argv[1], "cutsquash") == 0) return cutsquash_first();
    if (argc > 1 && strcmp(argv[1], "cutremove") == 0) return cutremove_first();
    if (argc > 1 && strcmp(argv[1], "cutopsverify") == 0) return cutopsverify_first();
    return launcher();
}
