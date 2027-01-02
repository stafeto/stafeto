/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* A name with a slash at its end is a directory's (POSIX.1-2024, XBD 4.16): a call that is refused
 * for it changes nothing (stafeto#1964). The probes of /data, of the RAM file service and of the
 * layered root include this file; each names itself with SLASH_PROBE. */

static int slash_failures;

static int slash_holds(const char *path, const char *want) {
    char got[64] = {0};
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    long n = read(fd, got, sizeof got - 1);
    close(fd);
    return n == (long)strlen(want) && strcmp(got, want) == 0;
}

/* After a call that lost the bytes, the next case needs them again. */
static void slash_restore(const char *path, const char *want) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    if (write(fd, want, strlen(want)) != (ssize_t)strlen(want)) printf("slash: not restored\n");
    close(fd);
}

static void slash_report(int line, const char *call, int ok) {
    if (!ok) {
        printf(SLASH_PROBE ": slash line %d: %s (errno %d)\n", line, call, errno);
        slash_failures++;
    }
}

/* The call answers -1 with `first` or `second`, and the file keeps its bytes. */
#define SLASH_REFUSED(call, first, second)                                                         \
    do {                                                                                           \
        errno = 0;                                                                                 \
        long slash_got = (long)(call);                                                             \
        slash_report(__LINE__, #call, slash_got == -1 && (errno == (first) || errno == (second))); \
        if (slash_got >= 0 && strstr(#call, "open") != NULL) close((int)slash_got);                \
        if (!slash_holds(file, want)) {                                                            \
            slash_report(__LINE__, "the file after " #call, 0);                                    \
            slash_restore(file, want);                                                             \
        }                                                                                          \
    } while (0)

/* `file` holds `want` and stays so; `dir` is a directory; `missing` and `other` name nothing. */
static void slash_of_a_file(const char *file, const char *want) {
    char slashed[256];
    snprintf(slashed, sizeof slashed, "%s/", file);
    SLASH_REFUSED(open(slashed, O_WRONLY | O_TRUNC), ENOTDIR, ENOTDIR);
    SLASH_REFUSED(open(slashed, O_RDONLY | O_TRUNC), ENOTDIR, ENOTDIR);
    SLASH_REFUSED(open(slashed, O_WRONLY), ENOTDIR, ENOTDIR);
    SLASH_REFUSED(open(slashed, O_WRONLY | O_CREAT | O_TRUNC, 0600), ENOTDIR, ENOTDIR);
    SLASH_REFUSED(open(slashed, O_WRONLY | O_CREAT, 0600), ENOTDIR, ENOTDIR);
    SLASH_REFUSED(open(slashed, O_RDONLY | O_CREAT, 0600), ENOTDIR, ENOTDIR);
    SLASH_REFUSED(creat(slashed, 0600), ENOTDIR, ENOTDIR);
    SLASH_REFUSED(truncate(slashed, 0), ENOTDIR, ENOTDIR);
    SLASH_REFUSED(unlink(slashed), ENOTDIR, ENOTDIR);
}

static int slash_refusals(const char *base) {
    char file[192], other[192], dir[192], missing[192];
    char slashed[200];
    const char *want = "kept";
    slash_failures = 0;
    snprintf(file, sizeof file, "%s/f", base);
    snprintf(other, sizeof other, "%s/other", base);
    snprintf(dir, sizeof dir, "%s/d", base);
    snprintf(missing, sizeof missing, "%s/none", base);
    if (mkdir(base, 0755) != 0) slash_report(__LINE__, "mkdir base", 0);
    int fd = open(file, O_WRONLY | O_CREAT | O_EXCL, 0644);
    slash_report(__LINE__, "the file", fd >= 0 && write(fd, want, 4) == 4 && close(fd) == 0);
    slash_report(__LINE__, "mkdir", mkdir(dir, 0755) == 0);

    slash_of_a_file(file, want);

    snprintf(slashed, sizeof slashed, "%s/", file);
    SLASH_REFUSED(rename(slashed, other), ENOTDIR, ENOTDIR);
    snprintf(slashed, sizeof slashed, "%s/", other);
    SLASH_REFUSED(rename(file, slashed), ENOTDIR, ENOENT);
    fd = open(other, O_WRONLY | O_CREAT | O_EXCL, 0644);
    slash_report(__LINE__, "the other file", fd >= 0 && close(fd) == 0);
    snprintf(slashed, sizeof slashed, "%s/", file);
    SLASH_REFUSED(rename(other, slashed), ENOTDIR, ENOTDIR);
    slash_report(__LINE__, "the other file stays", unlink(other) == 0);

    snprintf(slashed, sizeof slashed, "%s/", missing);
    SLASH_REFUSED(open(slashed, O_WRONLY | O_TRUNC), ENOENT, ENOENT);
    SLASH_REFUSED(open(slashed, O_WRONLY | O_CREAT | O_TRUNC, 0600), ENOENT, ENOTDIR);
    SLASH_REFUSED(open(slashed, O_WRONLY | O_CREAT, 0600), ENOENT, ENOTDIR);
    SLASH_REFUSED(truncate(slashed, 0), ENOENT, ENOENT);
    struct stat st;
    slash_report(__LINE__, "no file was made",
                 stat(missing, &st) == -1 && errno == ENOENT);

    snprintf(slashed, sizeof slashed, "%s/", dir);
    SLASH_REFUSED(open(slashed, O_WRONLY | O_TRUNC), EISDIR, EISDIR);
    SLASH_REFUSED(open(slashed, O_WRONLY | O_CREAT | O_TRUNC, 0600), EISDIR, EISDIR);
    SLASH_REFUSED(open(slashed, O_WRONLY | O_CREAT, 0600), EISDIR, EISDIR);
    SLASH_REFUSED(open(slashed, O_RDONLY | O_CREAT, 0600), EISDIR, EISDIR);
    SLASH_REFUSED(creat(slashed, 0600), EISDIR, EISDIR);
    SLASH_REFUSED(truncate(slashed, 0), EISDIR, EISDIR);
    SLASH_REFUSED(unlink(slashed), EPERM, EISDIR);
    fd = open(slashed, O_RDONLY);
    slash_report(__LINE__, "the directory opens", fd >= 0 && close(fd) == 0);

    slash_report(__LINE__, "clean up",
                 unlink(file) == 0 && rmdir(dir) == 0 && rmdir(base) == 0);
    return slash_failures == 0 ? 0 : 20;
}
