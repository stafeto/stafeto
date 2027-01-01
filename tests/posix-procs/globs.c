// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

/* glob() looks through the directories above a pattern where the right to
 * search them is enough (stafeto#1870). Included by procs.c. */

#include <glob.h>

/* What the last glob told its errfunc: the last error other than ENOENT
 * with its path, and the calls for a dangling link. */
static int glob_refused, glob_dangling;
static char glob_refused_path[64];

static int glob_error(const char *path, int error) {
    if (error != ENOENT) {
        glob_refused = error;
        snprintf(glob_refused_path, sizeof glob_refused_path, "%s", path);
    } else if (strstr(path, "dangling") != NULL) {
        glob_dangling++;
    }
    return 0;
}

/* glob(pattern, flags) gives `want` and the paths of `paths`, each followed
 * by a space. */
static void expect_glob(const char *pattern, int flags, int want, const char *paths) {
    glob_t found;
    char all[256] = "";
    size_t at = 0;
    memset(&found, 0, sizeof found);
    glob_refused = 0;
    glob_dangling = 0;
    glob_refused_path[0] = 0;
    int got = glob(pattern, flags, glob_error, &found);
    for (size_t i = 0; i < found.gl_pathc && at < sizeof all; i++)
        at += (size_t)snprintf(all + at, sizeof all - at, "%s ", found.gl_pathv[i]);
    if (got != want || strcmp(all, paths) != 0) {
        printf("posix-procs: glob of %s, flags %#x, gave %d \"%s\", expected %d \"%s\"\n", pattern,
               flags, got, all, want, paths);
        failures++;
    }
    globfree(&found);
}

static void expect_glob_refused(const char *what, int error, const char *path) {
    if (glob_refused != error || strcmp(glob_refused_path, path) != 0) {
        printf("posix-procs: glob of %s told errfunc %d at \"%s\", expected %d at \"%s\"\n", what,
               glob_refused, glob_refused_path, error, path);
        failures++;
    }
}

static const char *const glob_dirs[] = {"/tmp/g", "/tmp/g/search", "/tmp/g/search/open",
                                        "/tmp/g/search/open/d", "/tmp/g/closed", "/tmp/g/listed"};
static const mode_t glob_modes[] = {0755, 0711, 0755, 0755, 0700, 0744};
static const char *const glob_files[] = {"/tmp/g/search/plain",       "/tmp/g/search/open/a.txt",
                                         "/tmp/g/search/open/b.txt", "/tmp/g/search/open/x\\y",
                                         "/tmp/g/closed/f",          "/tmp/g/listed/f"};

/* Root makes the tree and a user expands patterns in it: /tmp/g/search may
 * be searched and not read, /tmp/g/closed neither, /tmp/g/listed read and
 * not searched. */
static int globs_role(void) {
    for (size_t i = 0; i < sizeof glob_dirs / sizeof *glob_dirs; i++)
        expect("mkdir for glob", mkdir(glob_dirs[i], 0700), 0);
    for (size_t i = 0; i < sizeof glob_files / sizeof *glob_files; i++) {
        int fd = open(glob_files[i], O_CREAT | O_WRONLY, 0644);
        expect("a file for glob", fd >= 0 ? 0 : errno, 0);
        close(fd);
    }
    expect("a dangling link for glob", symlink("/tmp/g/nowhere", "/tmp/g/search/dangling"), 0);
    for (size_t i = 0; i < sizeof glob_dirs / sizeof *glob_dirs; i++)
        expect("chmod for glob", chmod(glob_dirs[i], glob_modes[i]), 0);
    expect("seteuid(1000) for glob", seteuid(1000), 0);

    expect_glob("/tmp/g/search/open/*.txt", 0, 0,
                "/tmp/g/search/open/a.txt /tmp/g/search/open/b.txt ");
    expect_glob("/tmp/g/search/open/[ab].txt", 0, 0,
                "/tmp/g/search/open/a.txt /tmp/g/search/open/b.txt ");
    expect_glob("/tmp/g/search/plain", 0, 0, "/tmp/g/search/plain ");
    expect_glob("/tmp/g/search/op\\en/a.tx?", 0, 0, "/tmp/g/search/open/a.txt ");
    /* A backslash escapes, and with GLOB_NOESCAPE it is a part of the name. */
    expect_glob("/tmp/g/search/open/x\\y", 0, GLOB_NOMATCH, "");
    expect_glob("/tmp/g/search/open/x\\y", GLOB_NOESCAPE, 0, "/tmp/g/search/open/x\\y ");
    expect_glob("/tmp/g/search/open/.", 0, 0, "/tmp/g/search/open/. ");
    expect_glob("/tmp/g/search/open/../open/./d", GLOB_MARK, 0,
                "/tmp/g/search/open/../open/./d/ ");
    expect_glob("/tmp/g/search/open/", 0, 0, "/tmp/g/search/open ");
    expect_glob("/tmp/g/search/open/", GLOB_MARK, 0, "/tmp/g/search/open/ ");
    expect_glob("/tmp/g/search/none", 0, GLOB_NOMATCH, "");
    expect_glob("/tmp/g/search/none", GLOB_NOCHECK, 0, "/tmp/g/search/none ");
    expect_glob("/tmp/g/search/plain/x", 0, GLOB_NOMATCH, "");
    expect_glob("/tmp/g/search/dangling", 0, 0, "/tmp/g/search/dangling ");
    expect("errfunc calls for a dangling link", glob_dangling, 1);

    expect_glob("/tmp/g/search/*", 0, GLOB_NOMATCH, "");
    expect_glob_refused("a directory to read", EACCES, "/tmp/g/search");
    expect_glob("/tmp/g/search/*", GLOB_ERR, GLOB_ABORTED, "");
    expect_glob("/tmp/g/closed/f", 0, GLOB_NOMATCH, "");
    expect_glob_refused("a directory to search", EACCES, "/tmp/g/closed/f");
    expect_glob("/tmp/g/closed/f", GLOB_ERR, GLOB_ABORTED, "");
    expect_glob("/tmp/g/listed/f", 0, GLOB_NOMATCH, "");
    expect_glob_refused("a file of a directory without search", EACCES, "/tmp/g/listed/f");

    expect("chdir for glob", chdir("/tmp/g/search"), 0);
    expect_glob("open/?.txt", 0, 0, "open/a.txt open/b.txt ");
    expect_glob("plain", 0, 0, "plain ");

    expect("seteuid(0) after glob", seteuid(0), 0);
    expect("chdir back", chdir("/"), 0);
    expect("unlink of the link", unlink("/tmp/g/search/dangling"), 0);
    for (size_t i = 0; i < sizeof glob_files / sizeof *glob_files; i++)
        expect("unlink for glob", unlink(glob_files[i]), 0);
    for (size_t i = sizeof glob_dirs / sizeof *glob_dirs; i > 0; i--)
        expect("rmdir for glob", rmdir(glob_dirs[i - 1]), 0);
    if (failures == 0) printf("posix-procs: glob through directories to search\n");
    return failures;
}
