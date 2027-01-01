// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

/* glob() looks through the directories above a pattern where the right to
 * search them is enough (stafeto#1870). A program of its own, built with the
 * feature glob-probe: its code and that of glob() stay out of the image of the
 * large probe, whose processes run near their quotas. */

#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

static void expect(const char *what, int got, int want) {
    if (got != want) {
        printf("posix-procs: %s gave %d (%s), expected %d\n", what, got, strerror(got), want);
        failures++;
    }
}

/* What the last glob told its errfunc: the last error other than ENOENT
 * with its path, and the calls for a dangling link. */
static int glob_refused, glob_dangling;
static char glob_refused_path[400];

static int glob_error(const char *path, int error) {
    if (error != ENOENT) {
        glob_refused = error;
        snprintf(glob_refused_path, sizeof glob_refused_path, "%s", path);
    } else if (strstr(path, "dangling") != NULL) {
        glob_dangling++;
    }
    return 0;
}

/* An errfunc that ends the search. */
static int glob_stop(const char *path, int error) {
    (void)path;
    (void)error;
    return 1;
}

/* glob(pattern, flags) gives `want` and the paths of `paths`, each followed
 * by a space. The glob_t begins as a program's stack may leave it: without
 * GLOB_DOOFFS glob sets gl_offs to 0, which globfree goes by, and a second
 * globfree does nothing. */
static void expect_glob(const char *pattern, int flags, int want, const char *paths) {
    glob_t found;
    char all[256] = "";
    size_t at = 0;
    memset(&found, 0xa5, sizeof found);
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
    if (found.gl_offs != 0) {
        printf("posix-procs: glob of %s left gl_offs %zu\n", pattern, found.gl_offs);
        failures++;
        found.gl_offs = 0;
    }
    globfree(&found);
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
                                        "/tmp/g/search/open/d", "/tmp/g/closed", "/tmp/g/listed",
                                        "/tmp/g/links"};
static const mode_t glob_modes[] = {0755, 0711, 0755, 0755, 0700, 0744, 0755};
static const char *const glob_files[] = {"/tmp/g/search/plain",       "/tmp/g/search/open/a.txt",
                                         "/tmp/g/search/open/b.txt", "/tmp/g/search/open/x\\y",
                                         "/tmp/g/closed/f",          "/tmp/g/listed/f",
                                         "/tmp/g/search/open/["};
static const char *const glob_links[][2] = {{"/tmp/g/nowhere", "/tmp/g/search/dangling"},
                                            {"/tmp/g/search/loop", "/tmp/g/search/loop"},
                                            {"/tmp/g/nowhere", "/tmp/g/links/dangling"}};

/* Root makes the tree and a user expands patterns in it: /tmp/g/search may
 * be searched and not read, /tmp/g/closed neither, /tmp/g/listed read and
 * not searched. */
int main(void) {
    for (size_t i = 0; i < sizeof glob_dirs / sizeof *glob_dirs; i++)
        expect("mkdir for glob", mkdir(glob_dirs[i], 0700), 0);
    for (size_t i = 0; i < sizeof glob_files / sizeof *glob_files; i++) {
        int fd = open(glob_files[i], O_CREAT | O_WRONLY, 0644);
        expect("a file for glob", fd >= 0 ? 0 : errno, 0);
        close(fd);
    }
    for (size_t i = 0; i < sizeof glob_links / sizeof *glob_links; i++)
        expect("a link for glob", symlink(glob_links[i][0], glob_links[i][1]), 0);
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

    /* A `[` that no `]` closes is an ordinary character. */
    expect_glob("/tmp/g/search/open/[", 0, 0, "/tmp/g/search/open/[ ");

    /* A loop of links, at the end of a pattern and inside it. */
    expect_glob("/tmp/g/search/loop", 0, 0, "/tmp/g/search/loop ");
    expect_glob_refused("a loop of links", ELOOP, "/tmp/g/search/loop");
    expect_glob("/tmp/g/search/loop/x", 0, GLOB_NOMATCH, "");
    expect_glob_refused("a path through a loop of links", ELOOP, "/tmp/g/search/loop");
    expect_glob("/tmp/g/search/loop/x", GLOB_ERR, GLOB_ABORTED, "");

    /* A failure that is no refusal of a right: a name past NAME_MAX. */
    char longer[400] = "/tmp/g/search/";
    size_t prefix = strlen(longer);
    memset(longer + prefix, 'a', 300);
    longer[prefix + 300] = 0;
    expect_glob(longer, 0, GLOB_NOMATCH, "");
    expect_glob_refused("a name too long", ENAMETOOLONG, longer);
    expect_glob(longer, GLOB_ERR, GLOB_ABORTED, "");
    char through[400];
    snprintf(through, sizeof through, "%s/x", longer);
    expect_glob(through, 0, GLOB_NOMATCH, "");
    expect_glob_refused("a path through a name too long", ENAMETOOLONG, longer);
    expect_glob(through, GLOB_ERR, GLOB_ABORTED, "");

    /* The caller's errno is no error of a scan that met a dangling link. */
    errno = EBADF;
    expect_glob("/tmp/g/links/*", 0, 0, "/tmp/g/links/dangling ");
    expect("errors of a scan with a stale errno", glob_refused, 0);
    /* A scan that errfunc ends closes its directory. */
    int free_before = dup(0);
    close(free_before);
    glob_t stopped;
    expect("a scan that errfunc ends", glob("/tmp/g/links/*", 0, glob_stop, &stopped),
           GLOB_ABORTED);
    globfree(&stopped);
    int free_after = dup(0);
    close(free_after);
    expect("the lowest free descriptor after a scan that errfunc ends", free_after, free_before);

    expect("chdir for glob", chdir("/tmp/g/search/open"), 0);
    expect_glob("../../*", 0, 0, "../../closed ../../links ../../listed ../../search ");

    expect("chdir for glob", chdir("/tmp/g/search"), 0);
    expect_glob("open/?.txt", 0, 0, "open/a.txt open/b.txt ");
    expect_glob("plain", 0, 0, "plain ");

    expect("seteuid(0) after glob", seteuid(0), 0);
    expect("chdir back", chdir("/"), 0);
    for (size_t i = 0; i < sizeof glob_links / sizeof *glob_links; i++)
        expect("unlink of a link", unlink(glob_links[i][1]), 0);
    for (size_t i = 0; i < sizeof glob_files / sizeof *glob_files; i++)
        expect("unlink for glob", unlink(glob_files[i]), 0);
    for (size_t i = sizeof glob_dirs / sizeof *glob_dirs; i > 0; i--)
        expect("rmdir for glob", rmdir(glob_dirs[i - 1]), 0);
    if (failures == 0) printf("posix-procs: glob through directories to search\n");
    return failures;
}
