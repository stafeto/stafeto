// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

/* glob() looks through the directories above a pattern where the right to
 * search them is enough (stafeto#1870). A program of its own, built with the
 * feature glob-probe: its code and that of glob() stay out of the image of the
 * large probe, whose processes run near their quotas. */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <pthread.h>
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

/* What the last glob told its errfunc: the calls of it, and the last error
 * other than ENOENT with its path. */
static int glob_refused, glob_calls;
static char glob_refused_path[400];
static size_t glob_refused_length;

static int glob_error(const char *path, int error) {
    glob_calls++;
    if (error != ENOENT) {
        glob_refused = error;
        snprintf(glob_refused_path, sizeof glob_refused_path, "%s", path);
        glob_refused_length = strlen(path);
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
    glob_calls = 0;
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

/* A pattern that is no failure for errfunc: nothing is wrong below /tmp/g/shapes. */
static void expect_glob_quiet(const char *pattern, int flags, int want, const char *paths) {
    expect_glob(pattern, flags, want, paths);
    if (glob_calls != 0) {
        printf("posix-procs: glob of %s, flags %#x, called errfunc %d times, expected 0\n", pattern,
               flags, glob_calls);
        failures++;
    }
}

/* A wildcard component goes on below each of its matches. The walk takes no stack for one:
 * DEEP_LEVELS of them on a thread of DEEP_STACK, which a call each of 328 bytes would pass. The
 * ramfs resolves a path one component after another, so the row's time grows with the square of
 * the levels: 400 levels on the default 128 KiB took a minute under emulation. */
enum { DEEP_LEVELS = 100, DEEP_STACK = 32 * 1024 };

static void *expect_deep_wildcards(void *unused) {
    static char deep[2500];
    strcpy(deep, "/tmp/g/one/");
    size_t at = strlen(deep);
    for (int i = 0; i < DEEP_LEVELS; i++, at += 6) memcpy(deep + at, "a*/../", 6);
    strcpy(deep + at, "zz*");
    expect_glob_quiet(deep, GLOB_ERR, GLOB_NOMATCH, "");
    return unused;
}

/* GLOB_NOSORT leaves the order of the walk: the matches below one directory stand together,
 * and directories and names come in the order of readdir. */
static void expect_unsorted(void) {
    char want[256] = "";
    size_t at = 0;
    DIR *top = opendir("/tmp/g/two");
    expect("opendir for an unsorted glob", top != NULL ? 0 : errno, 0);
    for (struct dirent *d; top != NULL && (d = readdir(top)) != NULL;) {
        if (d->d_name[0] == '.') continue;
        char path[300];
        snprintf(path, sizeof path, "/tmp/g/two/%s", d->d_name);
        DIR *below = opendir(path);
        for (struct dirent *e; below != NULL && (e = readdir(below)) != NULL;)
            if (e->d_name[0] != '.' && at < sizeof want)
                at += (size_t)snprintf(want + at, sizeof want - at, "%s/%s ", path, e->d_name);
        if (below != NULL) closedir(below);
    }
    if (top != NULL) closedir(top);
    expect_glob("/tmp/g/two/*/*", GLOB_NOSORT, 0, want);
}

/* GLOB_DOOFFS and GLOB_APPEND: gl_offs null places, then the paths of both
 * calls; a call that ends early keeps what was found before it. */
static void expect_appended(void) {
    glob_t found;
    memset(&found, 0, sizeof found);
    found.gl_offs = 2;
    int first = glob("/tmp/g/shapes/*/", GLOB_DOOFFS, glob_error, &found);
    int second = glob("/tmp/g/shapes/f*", GLOB_DOOFFS | GLOB_APPEND, glob_error, &found);
    int third = glob("/tmp/g/part/*/?", GLOB_DOOFFS | GLOB_APPEND | GLOB_ERR, glob_error, &found);
    static const char *const want[] = {NULL,
                                       NULL,
                                       "/tmp/g/shapes/sub/",
                                       "/tmp/g/shapes/to-dir/",
                                       "/tmp/g/shapes/file",
                                       "/tmp/g/part/a/x",
                                       NULL};
    int same = first == 0 && second == 0 && third == GLOB_ABORTED && found.gl_pathc == 4 &&
               found.gl_pathv != NULL;
    for (size_t i = 0; same && i < sizeof want / sizeof *want; i++)
        same = want[i] == NULL ? found.gl_pathv[i] == NULL
                               : found.gl_pathv[i] != NULL && strcmp(found.gl_pathv[i], want[i]) == 0;
    if (!same) {
        printf("posix-procs: glob appending after gl_offs gave %d %d %d and %zu paths\n", first, second,
               third, found.gl_pathc);
        failures++;
    }
    globfree(&found);
}

static const char *const glob_dirs[] = {"/tmp/g", "/tmp/g/search", "/tmp/g/search/open",
                                        "/tmp/g/search/open/d", "/tmp/g/closed", "/tmp/g/listed",
                                        "/tmp/g/links",
                                        "/tmp/g/shapes", "/tmp/g/shapes/sub", "/tmp/g/part",
                                        "/tmp/g/part/a", "/tmp/g/part/b", "/tmp/g/mid",
                                        "/tmp/g/mid/.h", "/tmp/g/mid/v",
                                        "/tmp/g/one", "/tmp/g/one/a",
                                        "/tmp/g/two", "/tmp/g/two/p", "/tmp/g/two/q"};
static const mode_t glob_modes[] = {0755, 0711, 0755, 0755, 0700, 0744, 0755,
                                   0755,     0755,  0755, 0755, 0700, 0755, 0755, 0755, 0755, 0755,
                                   0755, 0755, 0755};
static const char *const glob_files[] = {"/tmp/g/search/plain",       "/tmp/g/search/open/a.txt",
                                         "/tmp/g/search/open/b.txt", "/tmp/g/search/open/x\\y",
                                         "/tmp/g/closed/f",          "/tmp/g/listed/f",
                                         "/tmp/g/search/open/[",      "/tmp/g/shapes/file",
                                         "/tmp/g/shapes/.hidden",    "/tmp/g/shapes/sub/in",
                                         "/tmp/g/part/a/x",          "/tmp/g/part/b/x",
                                         "/tmp/g/mid/.h/x",          "/tmp/g/mid/v/x",
                                         "/tmp/g/mid/v/n\xff",        "/tmp/g/two/p/1",
                                         "/tmp/g/two/p/2",           "/tmp/g/two/q/1",
                                         "/tmp/g/two/q/2"};
static const char *const glob_links[][2] = {{"/tmp/g/nowhere", "/tmp/g/search/dangling"},
                                            {"/tmp/g/search/loop", "/tmp/g/search/loop"},
                                            {"/tmp/g/nowhere", "/tmp/g/links/dangling"},
                                            {"sub", "/tmp/g/shapes/to-dir"},
                                            {"file", "/tmp/g/shapes/to-file"},
                                            {"nowhere", "/tmp/g/shapes/gone"}};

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
    expect_glob("/tmp/g/search/open/", 0, 0, "/tmp/g/search/open/ ");
    expect_glob("/tmp/g/search/open/", GLOB_MARK, 0, "/tmp/g/search/open/ ");
    expect_glob("/tmp/g/search/none", 0, GLOB_NOMATCH, "");
    expect_glob("/tmp/g/search/none", GLOB_NOCHECK, 0, "/tmp/g/search/none ");
    expect_glob("/tmp/g/search/plain/x", 0, GLOB_NOMATCH, "");
    expect_glob_quiet("/tmp/g/search/dangling", GLOB_ERR | GLOB_MARK, 0, "/tmp/g/search/dangling ");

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
    expect_glob_quiet("/tmp/g/search/loop", GLOB_ERR | GLOB_MARK, 0, "/tmp/g/search/loop ");
    expect_glob("/tmp/g/search/loop/", 0, GLOB_NOMATCH, "");
    expect_glob_refused("a loop of links before a slash", ELOOP, "/tmp/g/search/loop");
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
    expect("a scan that errfunc ends", glob("/tmp/g/part/*/?", 0, glob_stop, &stopped),
           GLOB_ABORTED);
    globfree(&stopped);
    int free_after = dup(0);
    close(free_after);
    expect("the lowest free descriptor after a scan that errfunc ends", free_after, free_before);

    /* A slash after a pattern asks for directories, and stays in the result. */
    expect_glob("/tmp/g/shapes/*/", 0, 0, "/tmp/g/shapes/sub/ /tmp/g/shapes/to-dir/ ");
    expect_glob("/tmp/g/shapes/*/", GLOB_MARK, 0, "/tmp/g/shapes/sub/ /tmp/g/shapes/to-dir/ ");
    expect_glob("/tmp/g/shapes/sub/", 0, 0, "/tmp/g/shapes/sub/ ");
    expect_glob("/tmp/g/shapes/to-dir/", GLOB_MARK, 0, "/tmp/g/shapes/to-dir/ ");
    expect_glob("/tmp/g/shapes/file/", 0, GLOB_NOMATCH, "");
    expect_glob("/tmp/g/shapes/file/", GLOB_NOCHECK, 0, "/tmp/g/shapes/file/ ");
    expect_glob("/tmp/g/shapes/to-file/", 0, GLOB_NOMATCH, "");
    expect_glob_quiet("/tmp/g/shapes/gone/", GLOB_ERR, GLOB_NOMATCH, "");
    /* Slashes stand in the result as the pattern has them. */
    expect_glob("/tmp/g/shapes//su?//", 0, 0, "/tmp/g/shapes//sub// ");
    expect_glob("/", 0, 0, "/ ");
    expect_glob("/", GLOB_MARK, 0, "/ ");
    expect_glob("//", 0, 0, "// ");

    /* A leading period matches a wildcard with GLOB_PERIOD alone. */
    expect_glob("/tmp/g/shapes/?hidden", 0, GLOB_NOMATCH, "");
    expect_glob("/tmp/g/shapes/?hidden", GLOB_PERIOD, 0, "/tmp/g/shapes/.hidden ");
    expect_glob("/tmp/g/shapes/.h*", 0, 0, "/tmp/g/shapes/.hidden ");

    /* An escaped period is a period; a bracket is none. */
    expect_glob("/tmp/g/shapes/\\.h*", 0, 0, "/tmp/g/shapes/.hidden ");
    expect_glob("/tmp/g/shapes/\\.h*", GLOB_NOESCAPE, GLOB_NOMATCH, "");
    expect_glob("/tmp/g/shapes/[!a]hidden", 0, GLOB_NOMATCH, "");
    expect_glob("/tmp/g/shapes/[!a]hidden", GLOB_PERIOD, 0, "/tmp/g/shapes/.hidden ");
    /* A wildcard in the middle enters no hidden directory without GLOB_PERIOD. */
    expect_glob("/tmp/g/mid/*/x", 0, 0, "/tmp/g/mid/v/x ");
    expect_glob("/tmp/g/mid/*/x", GLOB_PERIOD, 0, "/tmp/g/mid/.h/x /tmp/g/mid/v/x ");
    /* A name that is no UTF-8 is matched and looked up as its bytes. */
    expect_glob("/tmp/g/mid/v/n*", 0, 0, "/tmp/g/mid/v/n\xff ");
    expect_glob("/tmp/g/mid/v/n\xff", 0, 0, "/tmp/g/mid/v/n\xff ");

    /* "." components are entered with no lookup: the walk stops where the path passes PATH_MAX. */
    static char deep[8000] = "/tmp/g/shapes/";
    size_t at = strlen(deep);
    for (int i = 0; i < 3000; i++, at += 2) memcpy(deep + at, "./", 2);
    strcpy(deep + at, "file");
    expect_glob(deep, 0, GLOB_NOMATCH, "");
    expect("errfunc of a path past PATH_MAX", glob_refused, ENAMETOOLONG);
    if (glob_refused_length < PATH_MAX || glob_refused_length > PATH_MAX + 1) {
        printf("posix-procs: glob stopped a deep pattern at %zu bytes\n", glob_refused_length);
        failures++;
    }
    pthread_t walker;
    pthread_attr_t small;
    expect("attributes of the thread for glob", pthread_attr_init(&small), 0);
    expect("its stack", pthread_attr_setstacksize(&small, DEEP_STACK), 0);
    expect("a thread for glob", pthread_create(&walker, &small, expect_deep_wildcards, NULL), 0);
    pthread_attr_destroy(&small);
    expect("join of the thread for glob", pthread_join(walker, NULL), 0);

    /* No match and a dangling link are no errors. */
    expect_glob_quiet("/tmp/g/shapes/zz*", GLOB_ERR, GLOB_NOMATCH, "");
    expect_glob_quiet("/tmp/g/shapes/*/zz*", GLOB_ERR, GLOB_NOMATCH, "");
    expect_glob_quiet("/tmp/g/shapes/s*/zz", GLOB_ERR, GLOB_NOMATCH, "");
    expect_glob_quiet("/tmp/g/shapes/go*", GLOB_ERR, 0, "/tmp/g/shapes/gone ");
    expect_glob_quiet("/tmp/g/shapes/*", GLOB_ERR | GLOB_MARK, 0,
                      "/tmp/g/shapes/file /tmp/g/shapes/gone /tmp/g/shapes/sub/ "
                      "/tmp/g/shapes/to-dir/ /tmp/g/shapes/to-file ");
    expect_glob_quiet("/tmp/g/shapes/*/in", GLOB_ERR, 0,
                      "/tmp/g/shapes/sub/in /tmp/g/shapes/to-dir/in ");

    expect_glob("", 0, GLOB_NOMATCH, "");
    expect_glob("", GLOB_NOCHECK, 0, " ");

    /* What was found before a directory that cannot be read is kept. */
    expect_glob("/tmp/g/part/*/?", GLOB_ERR, GLOB_ABORTED, "/tmp/g/part/a/x ");
    expect_appended();
    expect_unsorted();

    expect("chdir for glob", chdir("/tmp/g/search/open"), 0);
    expect_glob("../../*", 0, 0,
                "../../closed ../../links ../../listed ../../mid ../../one ../../part ../../search "
                "../../shapes ../../two ");

    expect("chdir for glob", chdir("/tmp/g/search"), 0);
    expect_glob("open/?.txt", 0, 0, "open/a.txt open/b.txt ");
    expect_glob("plain", 0, 0, "plain ");
    /* The current directory is "." to errfunc. */
    expect_glob("*", 0, GLOB_NOMATCH, "");
    expect_glob_refused("the current directory", EACCES, ".");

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
