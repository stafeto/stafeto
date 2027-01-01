/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The probe of the source of entropy on relibc (step 5e'). Built with
 * -fno-builtin; every result is compared, so no check folds away.
 *
 * Started by init: getentropy gives 256 bytes twice, which differ and are
 * not all zero; 257 bytes give EINVAL; getrandom with GRND_NONBLOCK gives
 * every byte, an unknown flag and GRND_RANDOM with GRND_INSECURE give
 * EINVAL, GRND_RANDOM gives 4096 bytes. Then it starts itself from its
 * file (/bin/posix-random fork), whose copy can fork.
 *
 * Then the nodes /dev/random and /dev/urandom: both are character devices
 * by stat and fstat, read 4096 bytes each (all different and nonzero) and take a
 * write; arc4random, arc4random_buf and arc4random_uniform; the names of
 * mkstemp and mkdtemp (no file can be created yet, so each call fails and
 * leaves its last name of six letters and digits in the template).
 *
 * Role `fork`: the parent takes 16 bytes (its buffer now holds the rest of
 * a turn), forks; parent and child each take 32 bytes, the child sends its
 * bytes through a pipe, and the parent checks that they differ from its
 * own: the child forgot the parent's key and buffer.
 */

#define _GNU_SOURCE
#include <crypt.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/random.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef AT_RANDOM
#define AT_RANDOM 25
#endif

extern char **environ;
extern uint64_t random_probe_calls(void);
extern void random_probe_drop_session(void);
extern int random_probe_crash(void);
extern int random_probe_session_open(void);
/* One EntropyRejoin request of the process service, a call that bypasses the layer: 0 for a new
 * session, 501 PERMISSION, 506 AGAIN, 1000 the limit of the generation's sessions, -1 any other. */
extern int random_probe_rejoin(void);
extern int stafeto_probe_loader_start(unsigned mode);
extern unsigned stafeto_probe_loader_stop(void);
extern unsigned stafeto_probe_loader_listen(void);

#define CHECK(cond)                                                                  \
    do {                                                                             \
        if (!(cond)) {                                                               \
            printf("posix-random: check failed at line %d: %s (errno %d)\n", __LINE__, \
                   #cond, errno);                                                    \
            return 20;                                                               \
        }                                                                            \
    } while (0)

static int all_zero(const unsigned char *bytes, size_t len) {
    for (size_t i = 0; i < len; i++)
        if (bytes[i] != 0) return 0;
    return 1;
}

static unsigned long long head(const unsigned char *bytes) {
    unsigned long long word = 0;
    for (int i = 0; i < 8; i++) word = word << 8 | bytes[i];
    return word;
}

/* Reads `len` bytes of `fd`, which may come in pieces; the count. */
static ssize_t read_all(int fd, unsigned char *out, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, out + got, len - got);
        if (n <= 0) return n < 0 ? n : (ssize_t)got;
        got += (size_t)n;
    }
    return (ssize_t)got;
}

/* The nodes of the random devices. */
static int devices(void) {
    static unsigned char a[4096], b[4096], c[4096];
    struct stat st;
    memset(&st, 0, sizeof st);
    CHECK(stat("/dev/urandom", &st) == 0);
    CHECK(S_ISCHR(st.st_mode));
    memset(&st, 0, sizeof st);
    CHECK(stat("/dev/random", &st) == 0);
    CHECK(S_ISCHR(st.st_mode));
    int fd = open("/dev/urandom", O_RDONLY);
    CHECK(fd >= 0);
    memset(&st, 0, sizeof st);
    CHECK(fstat(fd, &st) == 0);
    CHECK(S_ISCHR(st.st_mode));
    CHECK(read_all(fd, a, sizeof a) == (ssize_t)sizeof a);
    CHECK(read_all(fd, b, sizeof b) == (ssize_t)sizeof b);
    CHECK(close(fd) == 0);
    int fd2 = open("/dev/random", O_RDONLY);
    CHECK(fd2 >= 0);
    CHECK(read_all(fd2, c, sizeof c) == (ssize_t)sizeof c);
    CHECK(close(fd2) == 0);
    CHECK(!all_zero(a, sizeof a) && !all_zero(b, sizeof b) && !all_zero(c, sizeof c));
    CHECK(memcmp(a, b, sizeof a) != 0);
    CHECK(memcmp(a, c, sizeof a) != 0);
    CHECK(memcmp(b, c, sizeof b) != 0);
    printf("posix-random: /dev/urandom and /dev/random are character devices that give "
           "4096 bytes each, all different (%016llx, %016llx, %016llx)\n",
           head(a), head(b), head(c));
    /* A write is taken whole and dropped. */
    fd = open("/dev/urandom", O_WRONLY);
    CHECK(fd >= 0);
    CHECK(write(fd, a, 100) == 100);
    /* A description opened for writing alone cannot be read. */
    errno = 0;
    CHECK(read(fd, b, 8) == -1);
    CHECK(errno == EBADF);
    CHECK(close(fd) == 0);
    fd = open("/dev/random", O_RDWR);
    CHECK(fd >= 0);
    CHECK(write(fd, a, 7) == 7);
    CHECK(read_all(fd, b, 32) == 32);
    CHECK(!all_zero(b, 32));
    CHECK(close(fd) == 0);
    printf("posix-random: writes to the devices are accepted\n");
    /* A dup keeps the device: the copy reads too, after the original closed. */
    fd = open("/dev/urandom", O_RDONLY);
    CHECK(fd >= 0);
    int copy = dup(fd);
    CHECK(copy >= 0 && copy != fd);
    CHECK(close(fd) == 0);
    memset(b, 0, 32);
    CHECK(read_all(copy, b, 32) == 32);
    CHECK(!all_zero(b, 32));
    CHECK(close(copy) == 0);
    /* The device is a file of the directory /dev. */
    CHECK(stat("/dev/nosuch", &st) == -1 && errno == ENOENT);
    printf("posix-random: a dup of a device reads\n");
    return 0;
}

/* The random functions of the C library. */
static int arc4(void) {
    unsigned char a[64] = {0}, b[64] = {0};
    unsigned int x = arc4random(), y = arc4random(), z = arc4random();
    CHECK(!(x == y && y == z));
    arc4random_buf(a, sizeof a);
    arc4random_buf(b, sizeof b);
    CHECK(memcmp(a, b, sizeof a) != 0);
    CHECK(!all_zero(a, sizeof a) && !all_zero(b, sizeof b));
    arc4random_buf(a, 0);
    CHECK(arc4random_uniform(0) == 0);
    CHECK(arc4random_uniform(1) == 0);
    int seen[10] = {0};
    for (int i = 0; i < 4000; i++) {
        unsigned int v = arc4random_uniform(10);
        CHECK(v < 10);
        seen[v]++;
    }
    for (int i = 0; i < 10; i++) CHECK(seen[i] >= 250 && seen[i] <= 550);
    /* A bound that is no power of two and one past 2^31 stay below it. */
    for (int i = 0; i < 200; i++) {
        CHECK(arc4random_uniform(3) < 3);
        CHECK(arc4random_uniform(0x80000001u) < 0x80000001u);
    }
    printf("posix-random: arc4random, arc4random_buf and arc4random_uniform (%08x %08x)\n", x, y);
    return 0;
}

static int name_is_random(const char *name, size_t from) {
    for (size_t i = from; i < from + 6; i++)
        if (!isalnum((unsigned char)name[i])) return 0;
    return 1;
}

/* mkstemp and mkdtemp make their names from the generator. No file can
 * be created yet (5i), so each call fails after its tries and the
 * template keeps the last name. */
static int temporary(void) {
    char a[] = "/tmp/probe-XXXXXX", b[] = "/tmp/probe-XXXXXX", d[] = "/tmp/dir-XXXXXX";
    char bad[] = "/tmp/short-XXXXX";
    errno = 0;
    CHECK(mkstemp(bad) == -1);
    CHECK(errno == EINVAL);
    CHECK(strcmp(bad, "/tmp/short-XXXXX") == 0);
    int fa = mkstemp(a);
    int ea = errno;
    int fb = mkstemp(b);
    CHECK(strncmp(a, "/tmp/probe-", 11) == 0 && strncmp(b, "/tmp/probe-", 11) == 0);
    CHECK(name_is_random(a, 11) && name_is_random(b, 11));
    CHECK(strcmp(a, b) != 0);
    CHECK(strcmp(a, "/tmp/probe-XXXXXX") != 0);
    char *made = mkdtemp(d);
    int ed = errno;
    CHECK(strncmp(d, "/tmp/dir-", 9) == 0 && name_is_random(d, 9));
    printf("posix-random: mkstemp gave %d (errno %d) with the names %s and %s, mkdtemp %s "
           "(errno %d) as %s\n",
           fa, ea, a, b, made ? "made" : "failed", ed, d);
    if (fa >= 0) close(fa);
    if (fb >= 0) close(fb);
    return 0;
}

/* Runs this program in the role `role` with the number of `fd`; its exit
 * status. */
static int spawn_role(const char *role, int fd) {
    char number[16];
    CHECK(snprintf(number, sizeof number, "%d", fd) > 0);
    char *argv[] = {"posix-random", (char *)role, number, NULL};
    pid_t pid = 0;
    CHECK(posix_spawn(&pid, "/bin/posix-random", NULL, NULL, argv, environ) == 0);
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status));
    return WEXITSTATUS(status);
}

/* The role `auxrandom`: the 16 bytes AT_RANDOM points to, which the loader took from the
 * entropy service, go to the descriptor `number` (a pipe); none, or all zero, is a failure. */
static int auxrandom_role(const char *number) {
    int fd = atoi(number);
    const unsigned char *at = (const unsigned char *)getauxval(AT_RANDOM);
    CHECK(at != NULL);
    unsigned char bytes[16];
    for (int i = 0; i < 16; i++) bytes[i] = at[i];
    CHECK(!all_zero(bytes, sizeof bytes));
    CHECK(write(fd, bytes, sizeof bytes) == (ssize_t)sizeof bytes);
    return 0;
}

/* Two programs started one after the other each have AT_RANDOM, and their 16 bytes differ. */
static int at_random(void) {
    int ends[2];
    unsigned char a[16], b[16];
    CHECK(pipe(ends) == 0);
    CHECK(spawn_role("auxrandom", ends[1]) == 0);
    CHECK(spawn_role("auxrandom", ends[1]) == 0);
    CHECK(read_all(ends[0], a, sizeof a) == (ssize_t)sizeof a);
    CHECK(read_all(ends[0], b, sizeof b) == (ssize_t)sizeof b);
    CHECK(!all_zero(a, sizeof a) && !all_zero(b, sizeof b));
    CHECK(memcmp(a, b, sizeof a) != 0);
    CHECK(close(ends[0]) == 0 && close(ends[1]) == 0);
    printf("posix-random: AT_RANDOM gave 16 bytes to each of two programs, they differ and are "
           "not zero (%016llx, %016llx)\n", head(a), head(b));
    return 0;
}

/* The canary of the stack protector is a value of the process: not zero, the low byte zero (a
 * string copy stops at it), and different in every process. */
static int canary_ok(uintptr_t guard) {
    return guard != 0 && (guard & 0xff) == 0;
}

/* The role `canary`: the canary goes to the descriptor `number` (a pipe). */
static int canary_role(const char *number) {
    uintptr_t guard = __stack_chk_guard;
    CHECK(canary_ok(guard));
    CHECK(write(atoi(number), &guard, sizeof guard) == (ssize_t)sizeof guard);
    return 0;
}

/* Two programs started one after the other (each with AT_RANDOM from the loader) and this
 * program (which init started, so its start took the canary from getrandom) have three canaries
 * that differ; none is the constant the library once had. */
static int canary(void) {
    int ends[2];
    uintptr_t a = 0, b = 0, mine = __stack_chk_guard;
    CHECK(pipe(ends) == 0);
    CHECK(spawn_role("canary", ends[1]) == 0);
    CHECK(spawn_role("canary", ends[1]) == 0);
    CHECK(read_all(ends[0], (unsigned char *)&a, sizeof a) == (ssize_t)sizeof a);
    CHECK(read_all(ends[0], (unsigned char *)&b, sizeof b) == (ssize_t)sizeof b);
    CHECK(close(ends[0]) == 0 && close(ends[1]) == 0);
    CHECK(canary_ok(a) && canary_ok(b) && canary_ok(mine));
    CHECK(a != b && a != mine && b != mine);
    CHECK(mine != (uintptr_t)0xd048c37519fcadfeULL && a != (uintptr_t)0xd048c37519fcadfeULL);
    printf("posix-random: the stack canary differs in each of three programs, is not zero and has a "
           "zero low byte (%016llx, %016llx, %016llx)\n",
           (unsigned long long)a, (unsigned long long)b, (unsigned long long)mine);
    return 0;
}

/* A protected function (a local array, so -fstack-protector-strong gives it a canary) that
 * writes past its buffer with a length known only at run time. The canary sits above the buffer,
 * so the return finds it changed and calls __stack_chk_fail. Without the protector the function
 * returns and the program goes on. */
__attribute__((noinline)) static void overflow(size_t length) {
    char buffer[16];
    memset(buffer, 'A', length);
    __asm__ volatile("" : : "r"(buffer) : "memory");
}

/* The role `smash`: overflows a buffer and, if the function returns, ends with 0. */
static int smash_role(void) {
    volatile size_t length = 64;
    overflow(length);
    return 0;
}

/* The program that smashed its stack says so on its standard error and ends by SIGABRT, which
 * its parent sees. */
static int smash(void) {
    char *argv[] = {"posix-random", (char *)"smash", NULL};
    int ends[2];
    CHECK(pipe(ends) == 0);
    posix_spawn_file_actions_t actions;
    CHECK(posix_spawn_file_actions_init(&actions) == 0);
    CHECK(posix_spawn_file_actions_adddup2(&actions, ends[1], 2) == 0);
    pid_t pid = 0;
    CHECK(posix_spawn(&pid, "/bin/posix-random", &actions, NULL, argv, environ) == 0);
    posix_spawn_file_actions_destroy(&actions);
    CHECK(close(ends[1]) == 0);
    char text[128];
    size_t have = 0;
    for (;;) {
        ssize_t n = read(ends[0], text + have, sizeof text - 1 - have);
        if (n <= 0) break;
        have += (size_t)n;
    }
    text[have] = 0;
    CHECK(close(ends[0]) == 0);
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
    CHECK(strcmp(text, "stack smashing detected\n") == 0);
    printf("posix-random: a stack overflow in a protected function printed \"stack smashing "
           "detected\" and ended the program by SIGABRT\n");
    return 0;
}

/* crypt takes the salt of an empty setting from the generator: two calls give two salts, and the
 * caller's rand sequence goes on as if crypt had not run. */
static int crypt_salts(void) {
    srand(7);
    int first = rand();
    srand(7);
    char *one = crypt("password", "$8$1000$");
    CHECK(one != NULL);
    char a[128];
    CHECK(strlen(one) < sizeof a);
    strcpy(a, one);
    char *two = crypt("password", "$8$1000$");
    CHECK(two != NULL);
    CHECK(rand() == first);
    CHECK(strncmp(a, "$8$1000$", 8) == 0 && strlen(a) > 9);
    CHECK(strcmp(a, two) != 0);
    char salt_a[64], salt_b[64];
    CHECK(sscanf(a, "$8$1000$%63[^$]$", salt_a) == 1);
    CHECK(sscanf(two, "$8$1000$%63[^$]$", salt_b) == 1);
    CHECK(strcmp(salt_a, salt_b) != 0);
    printf("posix-random: crypt drew the salts %s and %s, and rand went on\n", salt_a, salt_b);
    return 0;
}

/* Published hashes of each family of crypt, which a stored string must give again (stafeto#1843):
 * FreeSec's DES, `openssl passwd` for $1$, $5$ and $6$, RFC 7914 section 12 (scrypt N 1024, r 8, p 16) in the form of
 * libxcrypt for $7$, RFC 7914 section 11 (PBKDF2-HMAC-SHA256) in relibc's form for $8$, and the
 * test vectors of the Argon2 reference code. */
static const struct {
    const char *password, *stored;
} published[] = {
    {"password", "abJnggxhB/yWI"},
    {"Hello world!", "$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1"},
    {"Hello world!", "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5"},
    {"Hello world!", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
    {"password", "$7$86....E....NaCl$xffjQo7Bm/.SKRS4B2EuynbOLjAmXU5AbDbRXhoBl64"},
    {"passwd", "$8$1$salt$TYuCZjZhAH9qDnFAHSQ0/dj/fQDr1ePj3msbT6GLpJu"},
    {"Password", "$8$13880$NaCl$RbxW7esWtgEBBM3c6ga/8UOYP/hOR.OSpt6Gf0qyozW"},
    {"password", "$argon2i$v=19$m=256,t=2,p=1$c29tZXNhbHQ$iekCn0Y3spW+sCcFanM2xBT63UP2sghkUoHLIUpWRS8"},
    {"password", "$argon2i$v=19$m=256,t=2,p=2$c29tZXNhbHQ$T/XOJ2mh1/TIpJHfCdQan76Q5esCFVoT5MAeIM1Oq2E"},
};

/* Settings of which crypt makes a new hash, which then takes its own password alone. */
static const char *const made_from[] = {
    "ab", "$1$saltsalt$", "$5$saltsalt", "$6$saltsalt", "$7$86..../....",
    "$7$86..../....SodiumChloride", "$8$1000$", "$8$1000$salt",
};

static int takes(const char *password, const char *stored) {
    const char *got = crypt(password, stored);
    return got != NULL && strcmp(got, stored) == 0;
}

static int crypt_stored(void) {
    int wrong = 0;
    for (size_t i = 0; i < sizeof published / sizeof published[0]; i++) {
        if (!takes(published[i].password, published[i].stored)) {
            printf("posix-random: crypt refused the right password of %.40s (errno %d)\n",
                   published[i].stored, errno);
            wrong = 1;
        }
        CHECK(!takes("wrong password", published[i].stored));
    }
    for (size_t i = 0; i < sizeof made_from / sizeof made_from[0]; i++) {
        const char *got = crypt("a password", made_from[i]);
        if (got == NULL) printf("posix-random: crypt made nothing of %s\n", made_from[i]);
        CHECK(got != NULL);
        char made[256];
        CHECK(strlen(got) < sizeof made);
        strcpy(made, got);
        if (!takes("a password", made)) {
            printf("posix-random: crypt refused the right password of %.40s\n", made);
            wrong = 1;
        }
        CHECK(!takes("wrong password", made));
    }
    /* bcrypt has no code here. */
    errno = 0;
    CHECK(crypt("password", "$2a$04$UuTkLRZZ6QofpDOlMz32Mu") == NULL && errno == EINVAL);
    if (wrong) return 1;
    printf("posix-random: crypt takes the stored hashes of every family and refuses a wrong "
           "password\n");
    return 0;
}

/* The role `cryptnomem`: with its heap full, a hash whose work memory does not fit answers
 * ENOMEM, for argon2 of 19 MiB and for $7$ of 16 MiB. */
static int crypt_no_memory_role(void) {
    size_t held = 0;
    while (held < 4096 && malloc(1 << 20) != NULL) held++;
    CHECK(held < 4096);
    errno = 0;
    CHECK(crypt("password", "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$"
                            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") == NULL &&
          errno == ENOMEM);
    errno = 0;
    CHECK(crypt("password", "$7$C6..../....SodiumChloride") == NULL && errno == ENOMEM);
    printf("posix-random: with a full heap of %zu MiB crypt gave ENOMEM for argon2 and $7$\n", held);
    return 0;
}

/* The role `arc4fork`: the first arc4random output of a program starts from the spare bytes of
 * AT_RANDOM, and a forked child must not repeat the parent's. Neither calls arc4random before
 * the fork. */
static int arc4_fork_role(void) {
    int ends[2];
    CHECK(pipe(ends) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    unsigned char mine[8];
    arc4random_buf(mine, sizeof mine);
    if (pid == 0) {
        _exit(write(ends[1], mine, sizeof mine) == (ssize_t)sizeof mine ? 0 : 1);
    }
    unsigned char theirs[8];
    CHECK(read(ends[0], theirs, sizeof theirs) == (ssize_t)sizeof theirs);
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(memcmp(mine, theirs, sizeof mine) != 0);
    printf("posix-random: the first arc4random words of a parent and its forked child differ\n");
    return 0;
}

/* The role `noentropy`: the session with the entropy service is gone before the process asked
 * the generator for a byte (the program started with AT_RANDOM, so its start took none). Every
 * call that needs a random name fails with ENOSYS and no name made of the clock comes: the
 * template stays as it was, mktemp gives an empty string, tmpnam and tempnam give NULL, a
 * lookup of a name fails with EAI_SYSTEM, and shmget of a new segment fails; a lookup of a
 * segment by its key asks for no number and reaches the service (ENOENT). */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static int no_entropy_role(void) {
    unsigned char bytes[8];
    random_probe_drop_session();
    errno = 0;
    CHECK(getrandom(bytes, sizeof bytes, 0) == -1 && errno == ENOSYS);

    char fd_name[] = "/tmp/probeXXXXXX", ex_name[] = "/tmp/probeXXXXXX";
    char dir_name[] = "/tmp/dirXXXXXX", tmp_name[] = "/tmp/tmpXXXXXX";
    errno = 0;
    CHECK(mkstemp(fd_name) == -1 && errno == ENOSYS);
    CHECK(strcmp(fd_name, "/tmp/probeXXXXXX") == 0);
    errno = 0;
    CHECK(mkostemp(ex_name, O_CLOEXEC) == -1 && errno == ENOSYS);
    CHECK(strcmp(ex_name, "/tmp/probeXXXXXX") == 0);
    errno = 0;
    CHECK(mkdtemp(dir_name) == NULL && errno == ENOSYS);
    CHECK(strcmp(dir_name, "/tmp/dirXXXXXX") == 0);
    CHECK(mktemp(tmp_name) == tmp_name && tmp_name[0] == 0);
    errno = 0;
    CHECK(tmpnam(NULL) == NULL && errno == ENOSYS);
    errno = 0;
    CHECK(tempnam("/tmp", "pfx") == NULL && errno == ENOSYS);

    /* A resolver file with one server, so that the lookup reaches the transaction number. */
    int fd = open("/etc/resolv.conf", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        static const char conf[] = "nameserver 10.0.0.1\n";
        CHECK(write(fd, conf, sizeof conf - 1) == (ssize_t)sizeof conf - 1);
        CHECK(close(fd) == 0);
        struct addrinfo hints, *found = NULL;
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        errno = 0;
        CHECK(getaddrinfo("no-such-name.example", "80", &hints, &found) == EAI_SYSTEM);
        CHECK(errno == ENOSYS);
        printf("posix-random: a lookup without entropy failed with EAI_SYSTEM and ENOSYS\n");
    } else {
        printf("posix-random: no /etc/resolv.conf to write (errno %d), the lookup is not probed\n",
               errno);
    }

    errno = 0;
    CHECK(crypt("password", "$8$1000$") == NULL && errno == ENOSYS);
    errno = 0;
    CHECK(crypt("password", "$7$C6..../....") == NULL && errno == ENOSYS);
    errno = 0;
    CHECK(shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600) == -1 && errno == ENOSYS);
    errno = 0;
    CHECK(shmget((key_t)0x5a17, 4096, 0600) == -1 && errno == ENOENT);
    printf("posix-random: without entropy mkstemp, mkostemp, mkdtemp, mktemp, tmpnam, tempnam and "
           "shmget of a new segment failed with ENOSYS and left no name\n");
    return 0;
}
#pragma clang diagnostic pop

/* A descriptor of a device crosses posix_spawn (without FD_CLOEXEC). */
static int descriptor(void) {
    int fd = open("/dev/urandom", O_RDONLY);
    CHECK(fd >= 0);
    int closed = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    CHECK(closed >= 0);
    CHECK(spawn_role("fdread", fd) == 0);
    CHECK(spawn_role("fdclosed", closed) == 0);
    printf("posix-random: a device descriptor crosses posix_spawn, FD_CLOEXEC closes it\n");
    CHECK(close(fd) == 0 && close(closed) == 0);
    return 0;
}

/*
 * A wait in two steps nested in a signal handler (SA_RESTART) on the
 * thread whose own wait it interrupted: the service tells both labels,
 * and the inner wait may take the outer's notification; the outer wait
 * looks again once a handler ran. Mode 0: getentropy before the first
 * seed in both. Mode 1: a read of a pipe in both; another thread writes
 * the outer pipe while the handler waits on the inner one, then the
 * inner.
 */
static volatile sig_atomic_t nested_mode, nested_done;
static int outer_pipe[2], inner_pipe[2];
static pthread_t main_thread;

static void on_usr1(int sig) {
    (void)sig;
    if (nested_mode == 0) {
        unsigned char inner[32];
        nested_done = getentropy(inner, sizeof inner) == 0 && !all_zero(inner, sizeof inner) ? 1 : -1;
    } else {
        unsigned char b = 0;
        nested_done = read(inner_pipe[0], &b, 1) == 1 && b == 'i' ? 1 : -1;
    }
}

static void pause_ms(long ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {
    }
}

/*
 * Beside the main thread's getentropy: a thread in
 * arc4random gets SIGUSR2, whose handler has no SA_RESTART, and goes on
 * (arc4random has no way to fail); a thread in getentropy gets a request
 * of cancellation, and getentropy, no point of cancellation, returns its
 * bytes; the request waits for the thread's next point.
 */
static volatile sig_atomic_t usr2_ran, arc4_done, cancel_returned;
static pthread_t arc4_thread, cancel_thread;
static uint32_t arc4_value;
static uint64_t cancel_wait_calls;

static void on_usr2(int sig) {
    (void)sig;
    usr2_ran = 1;
}

static void *in_arc4random(void *arg) {
    (void)arg;
    arc4_value = arc4random();
    arc4_done = 1;
    return NULL;
}

static void *in_getentropy(void *arg) {
    (void)arg;
    unsigned char bytes[32];
    uint64_t before = random_probe_calls();
    if (getentropy(bytes, sizeof bytes) == 0 && !all_zero(bytes, sizeof bytes)) cancel_returned = 1;
    cancel_wait_calls = random_probe_calls() - before;
    pthread_testcancel();
    return NULL;
}

static void *poker(void *arg) {
    (void)arg;
    pause_ms(100);
    pthread_kill(main_thread, SIGUSR1);
    if (nested_mode == 0) {
        pthread_kill(arc4_thread, SIGUSR2);
        pthread_cancel(cancel_thread);
    }
    if (nested_mode == 1) {
        pause_ms(100);
        if (write(outer_pipe[1], "o", 1) != 1) return (void *)1;
        pause_ms(100);
        if (write(inner_pipe[1], "i", 1) != 1) return (void *)2;
    }
    return NULL;
}

/* Two threads read /dev/urandom at once, each through its own descriptor. */
static unsigned char urandom_bytes[2][4096];

static void *read_urandom(void *arg) {
    unsigned char *out = urandom_bytes[(long)arg];
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return (void *)1;
    ssize_t n = read_all(fd, out, sizeof urandom_bytes[0]);
    close(fd);
    return n == (ssize_t)sizeof urandom_bytes[0] ? NULL : (void *)2;
}

static int urandom_threads(void) {
    pthread_t t[2];
    void *ended[2] = {(void *)9, (void *)9};
    for (long i = 0; i < 2; i++) CHECK(pthread_create(&t[i], NULL, read_urandom, (void *)i) == 0);
    for (int i = 0; i < 2; i++) CHECK(pthread_join(t[i], &ended[i]) == 0 && ended[i] == NULL);
    CHECK(memcmp(urandom_bytes[0], urandom_bytes[1], sizeof urandom_bytes[0]) != 0);
    CHECK(!all_zero(urandom_bytes[0], 4096) && !all_zero(urandom_bytes[1], 4096));
    printf("posix-random: two threads read 4096 bytes of /dev/urandom at once, all different\n");
    return 0;
}

static int nested(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sa.sa_flags = SA_RESTART;
    CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
    main_thread = pthread_self();
    unsigned char outer[32];
    void *poked = NULL;
    pthread_t t;
    /* The service's first fill waits 500 ms (slow-start). The start of the program, which has no
     * AT_RANDOM before the seed, waited for it to take its stack canary, so the seed is there
     * when main runs: no wait is left to see from here (the wait itself is the probe
     * tests/entropy's). */
    errno = 0;
    CHECK(getrandom(outer, sizeof outer, GRND_NONBLOCK) == (ssize_t)sizeof outer);
    CHECK(!all_zero(outer, sizeof outer));
    printf("posix-random: the start waited for the first seed, so getrandom with GRND_NONBLOCK gave every byte in main\n");
    struct sigaction quiet;
    memset(&quiet, 0, sizeof quiet);
    quiet.sa_handler = on_usr2;
    CHECK(sigaction(SIGUSR2, &quiet, NULL) == 0);
    nested_mode = 0;
    nested_done = 0;
    CHECK(pthread_create(&arc4_thread, NULL, in_arc4random, NULL) == 0);
    CHECK(pthread_create(&cancel_thread, NULL, in_getentropy, NULL) == 0);
    CHECK(pthread_create(&t, NULL, poker, NULL) == 0);
    CHECK(getentropy(outer, sizeof outer) == 0);
    CHECK(pthread_join(t, &poked) == 0 && poked == NULL);
    CHECK(nested_done == 1);
    CHECK(!all_zero(outer, sizeof outer));
    printf("posix-random: getentropy with another inside a handler\n");
    void *ended = NULL;
    CHECK(pthread_join(arc4_thread, &ended) == 0 && ended == NULL);
    /* The seed is there before main, so arc4random does not wait and SIGUSR2 may find the thread
     * gone: the handler need not have run. */
    CHECK(arc4_done == 1);
    printf("posix-random: arc4random gave its word in a thread that got a signal (%08x)\n",
           (unsigned)arc4_value);
    CHECK(pthread_join(cancel_thread, &ended) == 0);
    /* The thread has its bytes before the request of cancellation comes; the request finds it at
     * its next point of cancellation or gone. */
    CHECK((ended == PTHREAD_CANCELED || ended == NULL) && cancel_returned == 1);
    printf("posix-random: getentropy gave its bytes in a thread that was asked to cancel\n");
    /* The counter includes the other three threads, the signal handlers
     * and their joins while this thread waits for the first key. A finite
     * set of requests fits well below this allowance. Retrying SEED on
     * every cancellation EINTR turns the wait into thousands of calls. */
    printf("posix-random: getentropy used %llu kernel calls\n",
           (unsigned long long)cancel_wait_calls);
    CHECK(cancel_wait_calls <= 1024);
    printf("posix-random: cancellation left the calls of getentropy bounded\n");
    CHECK(pipe(outer_pipe) == 0 && pipe(inner_pipe) == 0);
    nested_mode = 1;
    nested_done = 0;
    CHECK(pthread_create(&t, NULL, poker, NULL) == 0);
    unsigned char b = 0;
    CHECK(read(outer_pipe[0], &b, 1) == 1);
    CHECK(b == 'o');
    CHECK(pthread_join(t, &poked) == 0 && poked == NULL);
    CHECK(nested_done == 1);
    CHECK(close(outer_pipe[0]) == 0 && close(outer_pipe[1]) == 0);
    CHECK(close(inner_pipe[0]) == 0 && close(inner_pipe[1]) == 0);
    printf("posix-random: a pipe read went on after another inside a handler\n");
    return urandom_threads();
}

/* The count of requests a forged entropy service got (the listener's return). */
static void *forged_listener(void *unused) {
    (void)unused;
    return (void *)(unsigned long)stafeto_probe_loader_listen();
}

/* Starts `path` in the role `role` with a channel of the probe's own in the Entropy place (mode
 * 5) or the Pipes place (mode 6), a caller that bypasses the layer, which the probe serves as a
 * forged service. Its exit status goes to `*status`, the requests the forged service got to
 * `*requests`. */
static int forged_run(const char *path, const char *role, unsigned mode, int *status,
                      unsigned *requests) {
    pthread_t listener;
    void *count = NULL;
    char *argv[] = {"posix-random", (char *)role, NULL};
    pid_t pid = 0;
    CHECK(stafeto_probe_loader_start(mode) == 0);
    CHECK(pthread_create(&listener, NULL, forged_listener, NULL) == 0);
    CHECK(posix_spawn(&pid, path, NULL, NULL, argv, environ) == 0);
    CHECK(waitpid(pid, status, 0) == pid);
    CHECK(stafeto_probe_loader_stop() == 0);
    CHECK(pthread_join(listener, &count) == 0);
    *requests = (unsigned)(unsigned long)count;
    return 0;
}

/* A set-ID program takes its entropy session only from the entropy service. The control: a
 * program that is not set-ID takes the forged channel and asks it for a key (for its canary), so
 * the forgery reaches the place and the program ends in its start. The set-ID program gets a session of the service in its place: the bytes
 * come from the genuine service, its descendants get them too, and the forged service gets no
 * request. A set-ID program started with the genuine session of its parent works the same (the
 * last run). */
static int forged(void) {
    int status = 0;
    unsigned requests = 0;
    CHECK(forged_run("/bin/posix-random", "forged", 5, &status, &requests) == 0);
    /* The forged service answers no byte, so the program has neither AT_RANDOM nor a getrandom
     * for its stack canary, and its start ends it with abort before main. */
    CHECK((WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT) ||
          (WIFEXITED(status) && WEXITSTATUS(status) == 134));
    CHECK(requests != 0);
    CHECK(forged_run("/bin/posix-random-suid", "setid", 5, &status, &requests) == 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(requests == 0);
    pid_t pid = 0;
    char *argv[] = {"posix-random", "setid", NULL};
    CHECK(posix_spawn(&pid, "/bin/posix-random-suid", NULL, NULL, argv, environ) == 0);
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    printf("posix-random: a set-ID program takes its entropy session from the service, and a forged one gets no request\n");
    printf("posix-random: a set-ID program has AT_RANDOM from its verified session\n");
    return 0;
}

/* A set-ID program takes its Pipes session only from the channel service. The control: a program
 * that is not set-ID takes the forged channel and its pipe() reaches it, so the forgery gets to
 * the place. The set-ID program gets a session of the service in its place: pipe() and a
 * socketpair work, and the forged service gets no request. A set-ID program started with the
 * genuine session of its parent works the same (the last run). */
static int forged_pipes(void) {
    int status = 0;
    unsigned requests = 0;
    CHECK(forged_run("/bin/posix-random", "forgedpipe", 6, &status, &requests) == 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(requests != 0);
    CHECK(forged_run("/bin/posix-random-suid", "setidpipe", 6, &status, &requests) == 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(requests == 0);
    pid_t pid = 0;
    char *argv[] = {"posix-random", "setidpipe", NULL};
    CHECK(posix_spawn(&pid, "/bin/posix-random-suid", NULL, NULL, argv, environ) == 0);
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    printf("posix-random: a set-ID program takes its pipe session from the service, and a forged one gets no request\n");
    return 0;
}

/* The role `forgedpipe`: makes a pipe through the session it was given; a forged service
 * answers none, so the call fails. */
static int forged_pipe_role(void) {
    int ends[2];
    (void)pipe(ends);
    return 0;
}

/* The role `setidpipe`: the pipe session is the service's, so a pipe carries a byte and a
 * socketpair of AF_UNIX does too. */
static int setid_pipe_role(void) {
    int ends[2], pair[2];
    char out = 'p', in = 0;
    CHECK(pipe(ends) == 0);
    CHECK(write(ends[1], &out, 1) == 1);
    CHECK(read(ends[0], &in, 1) == 1);
    CHECK(in == 'p');
    CHECK(close(ends[0]) == 0 && close(ends[1]) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    out = 's';
    CHECK(write(pair[0], &out, 1) == 1);
    CHECK(read(pair[1], &in, 1) == 1);
    CHECK(in == 's');
    CHECK(close(pair[0]) == 0 && close(pair[1]) == 0);
    return 0;
}

/* The role `forged`: asks the entropy session for bytes; a forged service answers none. */
static int forged_role(void) {
    unsigned char bytes[16];
    (void)getentropy(bytes, sizeof bytes);
    return 0;
}

/* The role `setid`: the entropy session is the service's, so every source gives bytes, and a
 * child of the program, which is no set-ID program, gets them from the same service. */
static int setid_role(void) {
    unsigned char bytes[16], again[16];
    CHECK(getentropy(bytes, sizeof bytes) == 0);
    CHECK(!all_zero(bytes, sizeof bytes));
    CHECK(getrandom(again, sizeof again, 0) == (ssize_t)sizeof again);
    CHECK(memcmp(bytes, again, sizeof bytes) != 0);
    CHECK(getrandom(again, sizeof again, GRND_NONBLOCK) == (ssize_t)sizeof again);
    /* The loader took AT_RANDOM from the same verified session. */
    const unsigned char *at = (const unsigned char *)getauxval(AT_RANDOM);
    CHECK(at != NULL);
    unsigned char aux[16];
    for (int i = 0; i < 16; i++) aux[i] = at[i];
    CHECK(!all_zero(aux, sizeof aux));
    pid_t pid = 0;
    int status = 0;
    char *argv[] = {"posix-random", "descendant", NULL};
    CHECK(posix_spawn(&pid, "/bin/posix-random", NULL, NULL, argv, environ) == 0);
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return 0;
}

/* The role `descendant`: started by a set-ID program, takes bytes of the entropy session it
 * inherited. */
static int descendant_role(void) {
    unsigned char bytes[16];
    CHECK(getentropy(bytes, sizeof bytes) == 0);
    CHECK(!all_zero(bytes, sizeof bytes));
    return 0;
}

/* One stream over the loopback through the process's Net session: a listener, a client, the
 * accepted end and a byte each way. */
static int loopback_exchange(void) {
    struct sockaddr_in a;
    socklen_t n = sizeof a;
    char in = 0;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(l >= 0);
    CHECK(bind(l, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(listen(l, 1) == 0);
    CHECK(getsockname(l, (struct sockaddr *)&a, &n) == 0);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(c >= 0);
    CHECK(connect(c, (struct sockaddr *)&a, sizeof a) == 0);
    int s = accept(l, NULL, NULL);
    CHECK(s >= 0);
    CHECK(send(c, "n", 1, 0) == 1);
    CHECK(recv(s, &in, 1, 0) == 1 && in == 'n');
    CHECK(close(s) == 0 && close(c) == 0 && close(l) == 0);
    return 0;
}

/* The role `forgednet`: opens a socket through the Net session it was given; a forged service
 * answers none. */
static int forged_net_role(void) {
    (void)socket(AF_INET, SOCK_STREAM, 0);
    return 0;
}

/* The role `setidnet`: the Net session is the service's, so a stream over the loopback carries
 * a byte. */
static int setid_net_role(void) { return loopback_exchange(); }

/* The role `netinherit`: the descriptor the parent names is a socket of the session the
 * parent made, which the set-ID program inherited with its session; a byte goes through it,
 * and the session makes a stream of its own too. */
static int net_inherit_role(const char *number) {
    CHECK(send(atoi(number), "i", 1, 0) == 1);
    return loopback_exchange();
}

/* The parent opens a stream over the loopback, and a set-ID program it starts keeps the accepted
 * end it inherits: it sends a byte through it, and the parent receives that byte. */
static int inherit_check(void) {
    int status = 0;
    struct sockaddr_in a;
    socklen_t n = sizeof a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(l >= 0);
    CHECK(bind(l, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(listen(l, 1) == 0);
    CHECK(getsockname(l, (struct sockaddr *)&a, &n) == 0);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(c >= 0);
    CHECK(connect(c, (struct sockaddr *)&a, sizeof a) == 0);
    int s = accept(l, NULL, NULL);
    CHECK(s >= 0);
    char number[16], in = 0;
    CHECK(snprintf(number, sizeof number, "%d", s) > 0);
    char *argv[] = {"posix-random", "netinherit", number, NULL};
    pid_t pid = 0;
    CHECK(posix_spawn(&pid, "/bin/posix-random-suid", NULL, NULL, argv, environ) == 0);
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(recv(c, &in, 1, 0) == 1 && in == 'i');
    CHECK(close(s) == 0 && close(c) == 0 && close(l) == 0);
    return 0;
}

/* A set-ID program takes its Net session only from the network service. The control: a program
 * that is not set-ID takes the forged channel, and its socket() reaches it. The set-ID program
 * gets a session of the service in its place: a stream over the loopback works, and the forged
 * service gets no request. A set-ID program that inherits a socket of its parent keeps it: the
 * genuine session of the parent passes the check with the descriptions it holds. */
static int net_run(void) {
    int status = 0;
    unsigned requests = 0;
    CHECK(forged_run("/bin/posix-random", "forgednet", 7, &status, &requests) == 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(requests != 0);
    CHECK(forged_run("/bin/posix-random-suid", "setidnet", 7, &status, &requests) == 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(requests == 0);
    printf("posix-random: a set-ID program takes its net session from the service, and a forged one gets no request\n");
    CHECK(inherit_check() == 0);
    printf("posix-random: a set-ID program keeps the socket it inherited with its net session\n");
    return 0;
}

/* The Net session of a process pinned to CPU 1 is homed on the second stack instance of the
 * service (HOME). The set-ID program it starts inherits a socket of that session, which the
 * loader's check, made by the first instance, forwards to the instance that holds it: the
 * socket survives. */
static int net_home_child(void) {
    int probe = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(probe >= 0);
    unsigned home = 99;
    socklen_t len = sizeof home;
    CHECK(getsockopt(probe, SOL_SOCKET, 0x7353, &home, &len) == 0);
    CHECK(home == 1);
    CHECK(close(probe) == 0);
    printf("posix-random: the net session is homed on the second instance (CPU %u)\n", home);
    CHECK(inherit_check() == 0);
    printf("posix-random: a set-ID program keeps a socket of a session homed on the second instance\n");
    return 0;
}

static int net_home_run(void) {
    cpu_set_t one;
    int status = 0;
    CPU_ZERO(&one);
    CPU_SET(1, &one);
    /* A child spawned under the mask of CPU 1 starts there (the role `net2child`). */
    CHECK(sched_setaffinity(0, sizeof one, &one) == 0);
    pid_t pid = 0;
    char *argv[] = {"posix-random", "net2child", NULL};
    CHECK(posix_spawn(&pid, "/bin/posix-random", NULL, NULL, argv, environ) == 0);
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return 0;
}

static int first(void) {
    static unsigned char a[256], b[256], big[4096];
    unsigned char c[257], d[64];
    if (nested() != 0) return 21;
    CHECK(getentropy(a, sizeof a) == 0);
    CHECK(getentropy(b, sizeof b) == 0);
    CHECK(memcmp(a, b, sizeof a) != 0);
    CHECK(!all_zero(a, sizeof a) && !all_zero(b, sizeof b));
    printf("posix-random: getentropy gave 256 bytes twice, they differ (%016llx, %016llx)\n",
           head(a), head(b));
    errno = 0;
    CHECK(getentropy(c, sizeof c) == -1);
    CHECK(errno == EINVAL);
    printf("posix-random: getentropy of 257 bytes gave EINVAL\n");
    CHECK(getrandom(d, sizeof d, GRND_NONBLOCK) == (ssize_t)sizeof d);
    CHECK(!all_zero(d, sizeof d));
    errno = 0;
    CHECK(getrandom(d, 8, 8) == -1);
    CHECK(errno == EINVAL);
    errno = 0;
    CHECK(getrandom(d, 8, GRND_RANDOM | GRND_INSECURE) == -1);
    CHECK(errno == EINVAL);
    CHECK(getrandom(big, sizeof big, GRND_RANDOM) == (ssize_t)sizeof big);
    CHECK(!all_zero(big, sizeof big));
    printf("posix-random: getrandom: GRND_NONBLOCK and GRND_RANDOM give every byte, "
           "bad flags EINVAL\n");
    pid_t pid = 0;
    char *argv[] = {"posix-random", "fork", NULL};
    CHECK(posix_spawn(&pid, "/bin/posix-random", NULL, NULL, argv, environ) == 0);
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(devices() == 0);
    CHECK(arc4() == 0);
    CHECK(temporary() == 0);
    CHECK(crypt_salts() == 0);
    CHECK(crypt_stored() == 0);
    CHECK(descriptor() == 0);
    CHECK(at_random() == 0);
    CHECK(canary() == 0);
    CHECK(smash() == 0);
    CHECK(spawn_role("arc4fork", -1) == 0);
    CHECK(spawn_role("noentropy", -1) == 0);
    CHECK(spawn_role("cryptnomem", -1) == 0);
    CHECK(forged() == 0);
    CHECK(forged_pipes() == 0);
    return 0;
}

/* A descriptor of a device crosses fork, and the child's bytes differ from
 * the parent's. */
static int device_forked(void) {
    unsigned char warm[16], mine[32], theirs[32];
    int ends[2];
    int fd = open("/dev/urandom", O_RDONLY);
    CHECK(fd >= 0);
    CHECK(read_all(fd, warm, sizeof warm) == (ssize_t)sizeof warm);
    CHECK(pipe(ends) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        unsigned char child[32];
        if (read_all(fd, child, sizeof child) != (ssize_t)sizeof child) _exit(3);
        if (write(ends[1], child, sizeof child) != (ssize_t)sizeof child) _exit(4);
        _exit(0);
    }
    CHECK(read_all(fd, mine, sizeof mine) == (ssize_t)sizeof mine);
    CHECK(close(ends[1]) == 0);
    CHECK(read_all(ends[0], theirs, sizeof theirs) == (ssize_t)sizeof theirs);
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(memcmp(mine, theirs, sizeof mine) != 0);
    CHECK(!all_zero(theirs, sizeof theirs));
    CHECK(close(fd) == 0);
    printf("posix-random: a device descriptor crosses fork, the bytes of parent and child "
           "differ (%016llx, %016llx)\n",
           head(mine), head(theirs));
    return 0;
}

static int forked(void) {
    unsigned char warm[16], mine[32], theirs[32];
    int ends[2];
    CHECK(getentropy(warm, sizeof warm) == 0);
    CHECK(pipe(ends) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        unsigned char child[32];
        if (getentropy(child, sizeof child) != 0) _exit(3);
        if (write(ends[1], child, sizeof child) != (ssize_t)sizeof child) _exit(4);
        _exit(0);
    }
    CHECK(getentropy(mine, sizeof mine) == 0);
    CHECK(close(ends[1]) == 0);
    size_t got = 0;
    while (got < sizeof theirs) {
        ssize_t n = read(ends[0], theirs + got, sizeof theirs - got);
        CHECK(n > 0);
        got += (size_t)n;
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(memcmp(mine, theirs, sizeof mine) != 0);
    CHECK(!all_zero(theirs, sizeof theirs));
    printf("posix-random: after fork the child's bytes differ from the parent's "
           "(%016llx, %016llx)\n",
           head(mine), head(theirs));
    return device_forked();
}

/* Role `fdread`: 16 bytes of the descriptor the parent names. */
static int fd_read(const char *number) {
    unsigned char bytes[16];
    CHECK(read_all(atoi(number), bytes, sizeof bytes) == (ssize_t)sizeof bytes);
    CHECK(!all_zero(bytes, sizeof bytes));
    return 0;
}

/* Role `fdclosed`: the descriptor of a parent's FD_CLOEXEC is no descriptor. */
static int fd_closed(const char *number) {
    unsigned char bytes[16];
    errno = 0;
    CHECK(read(atoi(number), bytes, sizeof bytes) == -1);
    CHECK(errno == EBADF);
    return 0;
}

/* The role `fresh`: a program that started after the entropy service's instance ended has what
 * every program has: 16 bytes of AT_RANDOM that are not zero, and bytes of getentropy. */
static int fresh_role(void) {
    const unsigned char *at = (const unsigned char *)getauxval(AT_RANDOM);
    CHECK(at != NULL);
    unsigned char aux[16], bytes[32];
    for (int i = 0; i < 16; i++) aux[i] = at[i];
    CHECK(!all_zero(aux, sizeof aux));
    CHECK(getentropy(bytes, sizeof bytes) == 0);
    CHECK(!all_zero(bytes, sizeof bytes));
    return 0;
}

/* The role `holder`: started before the service's instance ended, so its session is the old
 * instance's and it has no way to init. It says it is running (a byte on the descriptor `ready`),
 * waits for a byte on the descriptor `go`, and then, each with the dead session: forks a child
 * that takes bytes (the copy of a fork), starts a `fresh` program, starts a set-ID program that
 * takes bytes of its verified session, and execs a `fresh` program. The loader gives each a
 * session of the new instance. The status is that of the exec. */
static int holder_role(const char *go, const char *ready) {
    char byte = 'r';
    CHECK(write(atoi(ready), &byte, 1) == 1);
    CHECK(read(atoi(go), &byte, 1) == 1);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        unsigned char child[32];
        if (getentropy(child, sizeof child) != 0) _exit(100 + errno);
        if (all_zero(child, sizeof child)) _exit(4);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    if (status != 0) printf("posix-random: the forked child ended with status 0x%x\n", status);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(spawn_role("fresh", -1) == 0);
    char *argv[] = {"posix-random", "setid", NULL};
    CHECK(posix_spawn(&pid, "/bin/posix-random-suid", NULL, NULL, argv, environ) == 0);
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    char *exec_argv[] = {"posix-random", "fresh", NULL};
    execv("/bin/posix-random", exec_argv);
    return 21;
}

/* The role `nosession`: a process with no session with the entropy service starts a program.
 * The parent has none to give, so the child has none either, and its start ends in abort ("no
 * AT_RANDOM and no entropy"): the loader gives no clone of the root to a slot left empty. */
static int no_session_role(void) {
    random_probe_drop_session();
    pid_t pid = 0;
    char *argv[] = {"posix-random", "fresh", NULL};
    CHECK(posix_spawn(&pid, "/bin/posix-random", NULL, NULL, argv, environ) == 0);
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK((WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT) ||
          (WIFEXITED(status) && WEXITSTATUS(status) == 134));
    return 0;
}

/* Programs keep starting while the entropy service ends with a fault and init starts it again
 * (the entropy service of this image has CRASH). Every one has AT_RANDOM and getentropy; a
 * program that outlived the old instance starts one that has them too; and the probe's own
 * session is open, a session of the new instance. */
#define RESTART_STARTS 60
static int restart_run(void) {
    int go[2], ready[2];
    CHECK(pipe(go) == 0 && pipe(ready) == 0);
    char number[16], reply[16];
    CHECK(snprintf(number, sizeof number, "%d", go[0]) > 0);
    CHECK(snprintf(reply, sizeof reply, "%d", ready[1]) > 0);
    char *argv[] = {"posix-random", "holder", number, reply, NULL};
    pid_t holder = 0;
    int rc = posix_spawn(&holder, "/bin/posix-random", NULL, NULL, argv, environ);
    if (rc != 0) printf("posix-random: spawn of the holder gave %d\n", rc);
    CHECK(rc == 0);
    char byte;
    CHECK(read(ready[0], &byte, 1) == 1);
    CHECK(random_probe_session_open() == 1);
    CHECK(random_probe_crash() == 0);
    for (int i = 0; i < RESTART_STARTS; i++) CHECK(spawn_role("fresh", -1) == 0);
    printf("posix-random: %d programs started while the entropy service restarted each had "
           "AT_RANDOM and getentropy\n", RESTART_STARTS);
    CHECK(random_probe_session_open() == 1);
    printf("posix-random: the probe's own session is a session of the new instance\n");
    CHECK(write(go[1], "g", 1) == 1);
    int status = 0;
    CHECK(waitpid(holder, &status, 0) == holder);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    printf("posix-random: a program that outlived the old instance forked a child that has "
           "bytes, started a program and a set-ID program and ran exec, each with "
           "AT_RANDOM and getentropy\n");
    CHECK(spawn_role("nosession", -1) == 0);
    printf("posix-random: a parent with no session gave its child none\n");
    return 0;
}

/*
 * Processes with no channel to init rejoin the entropy service after a restart (EntropyRejoin).
 * Role `rejoin`: the probe (init's program) starts a long-lived program L with posix_spawn (the
 * loader's path, so it has no channel to init) and an unseeded one U; L forks a child F. L and
 * F take bytes of the old instance, U takes none yet. The probe ends the entropy service. After
 * the restart each takes bytes again (U its first, which needs the service), then enough bytes
 * to ask for a new key, which lies past the generator's REKEY_BYTES: the process must then
 * hold a session of the new instance, and no wait lasts past 3 s. A request of the same process
 * for a second session is PERMISSION, a process born after the restart gets PERMISSION too, and
 * L's own child, forked after the restart, has bytes.
 *
 * Role `rejoinlimit` (the process service of the image gives 2 sessions in a generation): four
 * old programs ask in turn; the third gets the limit, the fourth gets it after the first ended,
 * and a set-ID program and a plain program still start with their verified sessions.
 */
#define REPORT 34
#define REJOIN_ELAPSED_MS 3500

static void report(int fd, char tag, char stage, const unsigned char *bytes) {
    unsigned char message[REPORT];
    message[0] = (unsigned char)tag;
    message[1] = (unsigned char)stage;
    memcpy(message + 2, bytes, 32);
    if (write(fd, message, sizeof message) != (ssize_t)sizeof message) _exit(31);
}

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

/* Bytes enough that the generator asks for a new key (REKEY_BYTES is 1 MiB). */
static int draw_past_rekey(void) {
    unsigned char bytes[256];
    for (int i = 0; i < 4200; i++) CHECK(getentropy(bytes, sizeof bytes) == 0);
    return 0;
}

/* A member of the rejoin: `tag`; `seeded` takes bytes before the restart. Reports on `up`, waits
 * for a byte on `go`, takes bytes again. 0 or a failure. */
static int rejoin_member(char tag, int seeded, int up, int go) {
    unsigned char bytes[32];
    if (seeded) {
        CHECK(getentropy(bytes, sizeof bytes) == 0);
        CHECK(!all_zero(bytes, sizeof bytes));
        report(up, tag, 'b', bytes);
    } else {
        report(up, tag, 'r', bytes);
    }
    char byte;
    CHECK(read(go, &byte, 1) == 1);
    long began = now_ms();
    CHECK(getentropy(bytes, sizeof bytes) == 0);
    long waited = now_ms() - began;
    if (waited >= REJOIN_ELAPSED_MS) printf("posix-random: %c waited %ld ms\n", tag, waited);
    CHECK(waited < REJOIN_ELAPSED_MS);
    CHECK(!all_zero(bytes, sizeof bytes));
    CHECK(draw_past_rekey() == 0);
    /* The key of the new instance came through a session of it. */
    CHECK(random_probe_session_open() == 1);
    CHECK(getentropy(bytes, sizeof bytes) == 0);
    report(up, tag, 'a', bytes);
    return 0;
}

/* The role `rejoinlong` (L, seeded) and `rejoinfresh` (U, unseeded): a member; L also asks for a
 * second session, which is PERMISSION, and forks a child that has bytes. */
static int rejoin_long_role(int seeded, const char *up_text, const char *go_text) {
    int up = atoi(up_text), go = atoi(go_text);
    /* The forked child is a program of this one, taking its bytes before and after as the others
     * do (a program init started has no code of its own to copy: fork is for the spawned one). */
    pid_t f = 0;
    if (seeded) {
        f = fork();
        CHECK(f >= 0);
        if (f == 0) _exit(rejoin_member('F', 1, up, go));
    }
    CHECK(rejoin_member(seeded ? 'L' : 'U', seeded, up, go) == 0);
    int status = 0;
    CHECK(random_probe_rejoin() == 501);
    if (!seeded) return 0;
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        unsigned char bytes[32];
        if (getentropy(bytes, sizeof bytes) != 0 || all_zero(bytes, sizeof bytes)) _exit(32);
        report(up, 'G', 'a', bytes);
        _exit(0);
    }
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(waitpid(f, &status, 0) == f);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return 0;
}

/* Two threads of one process, which has no key yet, ask for bytes at once after the restart. Each
 * finds the session closed; the process service gives one session in the generation, so the
 * thread that asks second must wait for the first and use its session. */
static volatile int pair_result;

static void *pair_thread(void *arg) {
    (void)arg;
    unsigned char bytes[32];
    pair_result = getentropy(bytes, sizeof bytes) == 0 && !all_zero(bytes, sizeof bytes) ? 1 : -errno;
    return NULL;
}

static int rejoin_pair_role(const char *up_text, const char *go_text) {
    int up = atoi(up_text), go = atoi(go_text);
    unsigned char bytes[32] = {0};
    report(up, 'V', 'r', bytes);
    char byte;
    CHECK(read(go, &byte, 1) == 1);
    pthread_t t;
    CHECK(pthread_create(&t, NULL, pair_thread, NULL) == 0);
    int ok = getentropy(bytes, sizeof bytes) == 0 && !all_zero(bytes, sizeof bytes);
    CHECK(pthread_join(t, NULL) == 0);
    if (!ok || pair_result != 1) printf("posix-random: threads of one process: %d, %d\n", ok, pair_result);
    /* The race of the two threads shows on either of them, so one check holds both. */
    CHECK(ok && pair_result == 1);
    CHECK(random_probe_session_open() == 1);
    report(up, 'V', 'a', bytes);
    return 0;
}

/* GRND_NONBLOCK with no key and a closed session gives bytes or EAGAIN. That it makes one try
 * and no pause is the host test of proto_entropy::reconnect::heal_or_once: neither the time nor
 * the calls of the call say it under the load of the other programs. */
static int rejoin_nonblock_role(const char *up_text, const char *go_text) {
    int up = atoi(up_text), go = atoi(go_text);
    unsigned char bytes[32] = {0};
    report(up, 'W', 'r', bytes);
    char byte;
    CHECK(read(go, &byte, 1) == 1);
    ssize_t n = getrandom(bytes, sizeof bytes, GRND_NONBLOCK);
    int err = errno;
    CHECK(n == (ssize_t)sizeof bytes || (n == -1 && err == EAGAIN));
    CHECK(getentropy(bytes, sizeof bytes) == 0);
    CHECK(!all_zero(bytes, sizeof bytes));
    CHECK(random_probe_session_open() == 1);
    report(up, 'W', 'a', bytes);
    return 0;
}

/* The role `rejoinborn`: started after the restart, with a session of the new instance. It has
 * nothing to replace, so the service refuses. */
static int rejoin_born_role(void) {
    unsigned char bytes[32];
    CHECK(getentropy(bytes, sizeof bytes) == 0);
    CHECK(random_probe_session_open() == 1);
    int code = random_probe_rejoin();
    CHECK(code == 501);
    return 0;
}

/* Reads one report. */
static int read_report(int fd, char *tag, char *stage, unsigned char *bytes) {
    unsigned char message[REPORT];
    CHECK(read_all(fd, message, sizeof message) == (ssize_t)sizeof message);
    *tag = (char)message[0];
    *stage = (char)message[1];
    memcpy(bytes, message + 2, 32);
    return 0;
}

static int spawn_rejoin(const char *role, int up, int go, pid_t *pid) {
    char up_text[16], go_text[16];
    CHECK(snprintf(up_text, sizeof up_text, "%d", up) > 0);
    CHECK(snprintf(go_text, sizeof go_text, "%d", go) > 0);
    char *argv[] = {"posix-random", (char *)role, up_text, go_text, NULL};
    CHECK(posix_spawn(pid, "/bin/posix-random", NULL, NULL, argv, environ) == 0);
    return 0;
}

static int rejoin_run(void) {
    int up[2], go[2];
    CHECK(pipe(up) == 0 && pipe(go) == 0);
    pid_t l = 0, u = 0;
    CHECK(spawn_rejoin("rejoinlong", up[1], go[0], &l) == 0);
    CHECK(spawn_rejoin("rejoinfresh", up[1], go[0], &u) == 0);
    pid_t v = 0, w = 0;
    CHECK(spawn_rejoin("rejoinpair", up[1], go[0], &v) == 0);
    CHECK(spawn_rejoin("rejoinnonblock", up[1], go[0], &w) == 0);
    /* The probe holds neither the writing end of the reports nor the reading end of the go: a
     * member that failed and ended leaves the probe the end of the file. */
    CHECK(close(up[1]) == 0 && close(go[0]) == 0);
    /* Each reports once before the restart: L and F their bytes, U its readiness. */
    unsigned char before[3][32];
    int seen = 0;
    for (int i = 0; i < 5; i++) {
        char tag, stage;
        unsigned char bytes[32];
        CHECK(read_report(up[0], &tag, &stage, bytes) == 0);
        if (tag == 'L' || tag == 'F') {
            CHECK(stage == 'b');
            memcpy(before[tag == 'L' ? 0 : 1], bytes, 32);
            seen |= tag == 'L' ? 1 : 2;
        } else {
            CHECK((tag == 'U' || tag == 'V' || tag == 'W') && stage == 'r');
            seen |= tag == 'U' ? 4 : tag == 'V' ? 8 : 16;
        }
    }
    CHECK(seen == 31);
    CHECK(memcmp(before[0], before[1], 32) != 0);
    CHECK(random_probe_crash() == 0);
    printf("posix-random: the entropy service ended with a spawned program, an unseeded one and a forked child that hold its old sessions\n");
    CHECK(write(go[1], "ggggg", 5) == 5);
    /* After the restart: L, F and U report, then L's child G. */
    unsigned char after[6][32];
    int got = 0;
    for (int i = 0; i < 6; i++) {
        char tag, stage;
        unsigned char bytes[32];
        CHECK(read_report(up[0], &tag, &stage, bytes) == 0);
        CHECK(stage == 'a');
        CHECK(!all_zero(bytes, sizeof bytes));
        int slot = tag == 'L' ? 0 : tag == 'F' ? 1 : tag == 'U' ? 2 : tag == 'G' ? 3 : tag == 'V' ? 4 : tag == 'W' ? 5 : -1;
        CHECK(slot >= 0);
        memcpy(after[slot], bytes, 32);
        got |= 1 << slot;
    }
    CHECK(got == 63);
    for (int i = 0; i < 6; i++)
        for (int j = i + 1; j < 6; j++) CHECK(memcmp(after[i], after[j], 32) != 0);
    CHECK(memcmp(after[0], before[0], 32) != 0 && memcmp(after[1], before[1], 32) != 0);
    int status = 0;
    CHECK(waitpid(l, &status, 0) == l && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(waitpid(u, &status, 0) == u && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(waitpid(v, &status, 0) == v && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(waitpid(w, &status, 0) == w && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    printf("posix-random: two threads of one process, with no key, asked for bytes at once and both had them; GRND_NONBLOCK gave bytes or EAGAIN\n");
    printf("posix-random: a spawned program, an unseeded one and a forked child, none with a channel to init, got bytes from the new instance within 3 s, through a session of it, and a child of the spawned one too\n");
    printf("posix-random: a second request for a session in the same generation was refused\n");
    char *argv[] = {"posix-random", "rejoinborn", NULL};
    pid_t born = 0;
    CHECK(posix_spawn(&born, "/bin/posix-random", NULL, NULL, argv, environ) == 0);
    CHECK(waitpid(born, &status, 0) == born && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    printf("posix-random: a program born after the restart was refused a session\n");
    return 0;
}

/* The role `rejoinraw` (up, go, exit): tells `r` on `up` once started, waits for a byte on `go`, makes one request of the process
 * service, with a pause of 20 ms for AGAIN up to 3 s, tells the code on `up` (a byte: 'o' a
 * session, 'p' PERMISSION, 'l' the limit, 'x' any other) and waits for a byte on `exit`. */
static int rejoin_raw_role(const char *up_text, const char *go_text, const char *exit_text) {
    char byte = 'r';
    /* Up: the member has started (with its session of the instance that is up), so the probe may
     * end the entropy service; one that starts after that has none. */
    CHECK(write(atoi(up_text), &byte, 1) == 1);
    CHECK(read(atoi(go_text), &byte, 1) == 1);
    int code = 506;
    for (int i = 0; i < 150 && code == 506; i++) {
        code = random_probe_rejoin();
        if (code == 506) pause_ms(20);
    }
    byte = code == 0 ? 'o' : code == 501 ? 'p' : code == 1000 ? 'l' : 'x';
    CHECK(write(atoi(up_text), &byte, 1) == 1);
    CHECK(read(atoi(exit_text), &byte, 1) == 1);
    return 0;
}

static int spawn_raw(int up, int go, int exit_fd, pid_t *pid) {
    char a[16], b[16], c[16];
    CHECK(snprintf(a, sizeof a, "%d", up) > 0 && snprintf(b, sizeof b, "%d", go) > 0 &&
          snprintf(c, sizeof c, "%d", exit_fd) > 0);
    char *argv[] = {"posix-random", "rejoinraw", a, b, c, NULL};
    CHECK(posix_spawn(pid, "/bin/posix-random", NULL, NULL, argv, environ) == 0);
    return 0;
}

/* Asks the member `i` to make its request: the byte of the answer. */
static int raw_ask(int up, int go, char *answer) {
    CHECK(write(go, "g", 1) == 1);
    CHECK(read(up, answer, 1) == 1);
    return 0;
}

static int rejoin_limit_run(void) {
    int up[2], go[4][2], leave[4][2];
    pid_t pid[4];
    CHECK(pipe(up) == 0);
    for (int i = 0; i < 4; i++) {
        CHECK(pipe(go[i]) == 0 && pipe(leave[i]) == 0);
        CHECK(spawn_raw(up[1], go[i][0], leave[i][0], &pid[i]) == 0);
        CHECK(close(go[i][0]) == 0 && close(leave[i][0]) == 0);
    }
    CHECK(close(up[1]) == 0);
    /* Each member says it has started before the service ends: a program that starts while the
     * service is down (a slow runner) has no session and would end, and the probe would write to
     * its closed pipe. */
    char answer = 0;
    for (int i = 0; i < 4; i++) CHECK(read(up[0], &answer, 1) == 1 && answer == 'r');
    CHECK(random_probe_crash() == 0);
    /* The first two take the sessions of the generation. */
    CHECK(raw_ask(up[0], go[0][1], &answer) == 0 && answer == 'o');
    CHECK(raw_ask(up[0], go[1][1], &answer) == 0 && answer == 'o');
    /* The third finds them all given. */
    CHECK(raw_ask(up[0], go[2][1], &answer) == 0 && answer == 'l');
    printf("posix-random: the third request of a generation of 2 sessions got the limit\n");
    /* The limit leaves the loaders their clones: a set-ID program and a plain one start, each
     * with a verified session. */
    int status = 0;
    pid_t child = 0;
    char *setid[] = {"posix-random", "setid", NULL};
    CHECK(posix_spawn(&child, "/bin/posix-random-suid", NULL, NULL, setid, environ) == 0);
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(spawn_role("fresh", -1) == 0);
    printf("posix-random: after the limit a set-ID program and a plain program started with sessions of the new instance\n");
    /* The end of a program that took a session gives it back to the count. */
    CHECK(write(leave[0][1], "x", 1) == 1);
    CHECK(waitpid(pid[0], &status, 0) == pid[0] && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    /* A session has TRANSFER: the clone of a process that ended may live in another, so its end
     * frees no place, and the fourth request gets the limit too. */
    CHECK(raw_ask(up[0], go[3][1], &answer) == 0 && answer == 'l');
    printf("posix-random: the end of a program that took a session freed no place, and the fourth request got the limit\n");
    for (int i = 1; i < 4; i++) {
        CHECK(write(leave[i][1], "x", 1) == 1);
        CHECK(waitpid(pid[i], &status, 0) == pid[i] && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    return 0;
}

int main(int argc, char **argv) {
    int status;
    if (argc > 3 && strcmp(argv[1], "rejoinlong") == 0) return rejoin_long_role(1, argv[2], argv[3]);
    if (argc > 3 && strcmp(argv[1], "rejoinfresh") == 0) return rejoin_long_role(0, argv[2], argv[3]);
    if (argc > 3 && strcmp(argv[1], "rejoinpair") == 0) return rejoin_pair_role(argv[2], argv[3]);
    if (argc > 3 && strcmp(argv[1], "rejoinnonblock") == 0) return rejoin_nonblock_role(argv[2], argv[3]);
    if (argc > 1 && strcmp(argv[1], "rejoinborn") == 0) return rejoin_born_role();
    if (argc > 4 && strcmp(argv[1], "rejoinraw") == 0) return rejoin_raw_role(argv[2], argv[3], argv[4]);
    if (argc > 1 && strcmp(argv[1], "rejoin") == 0) {
        status = rejoin_run();
        if (status == 0) printf("posix-random: rejoin ok\n");
        return status;
    }
    if (argc > 1 && strcmp(argv[1], "limit") == 0) {
        status = rejoin_limit_run();
        if (status == 0) printf("posix-random: limit ok\n");
        return status;
    }
    if (argc > 1 && strcmp(argv[1], "fresh") == 0) return fresh_role();
    if (argc > 1 && strcmp(argv[1], "nosession") == 0) return no_session_role();
    if (argc > 3 && strcmp(argv[1], "holder") == 0) return holder_role(argv[2], argv[3]);
    if (argc > 1 && strcmp(argv[1], "restart") == 0) {
        status = restart_run();
        if (status == 0) printf("posix-random: restart ok\n");
        return status;
    }
    if (argc > 1 && strcmp(argv[1], "forged") == 0) return forged_role();
    if (argc > 1 && strcmp(argv[1], "setid") == 0) return setid_role();
    if (argc > 1 && strcmp(argv[1], "descendant") == 0) return descendant_role();
    if (argc > 1 && strcmp(argv[1], "forgednet") == 0) return forged_net_role();
    if (argc > 1 && strcmp(argv[1], "setidnet") == 0) return setid_net_role();
    if (argc > 2 && strcmp(argv[1], "netinherit") == 0) return net_inherit_role(argv[2]);
    if (argc > 1 && strcmp(argv[1], "net2child") == 0) return net_home_child();
    if (argc > 1 && strcmp(argv[1], "net2") == 0) {
        status = net_home_run();
        if (status == 0) printf("posix-random: net2 ok\n");
        return status;
    }
    if (argc > 1 && strcmp(argv[1], "net") == 0) {
        status = net_run();
        if (status == 0) printf("posix-random: net ok\n");
        return status;
    }
    if (argc > 1 && strcmp(argv[1], "forgedpipe") == 0) return forged_pipe_role();
    if (argc > 1 && strcmp(argv[1], "setidpipe") == 0) return setid_pipe_role();
    if (argc > 2 && strcmp(argv[1], "auxrandom") == 0) return auxrandom_role(argv[2]);
    if (argc > 2 && strcmp(argv[1], "canary") == 0) return canary_role(argv[2]);
    if (argc > 1 && strcmp(argv[1], "smash") == 0) return smash_role();
    if (argc > 1 && strcmp(argv[1], "arc4fork") == 0) return arc4_fork_role();
    if (argc > 1 && strcmp(argv[1], "noentropy") == 0) return no_entropy_role();
    if (argc > 1 && strcmp(argv[1], "cryptnomem") == 0) return crypt_no_memory_role();
    if (argc > 2 && strcmp(argv[1], "fdread") == 0) return fd_read(argv[2]);
    if (argc > 2 && strcmp(argv[1], "fdclosed") == 0) return fd_closed(argv[2]);
    status = argc > 1 && strcmp(argv[1], "fork") == 0 ? forked() : first();
    if (status == 0 && argc == 1) printf("posix-random: ok\n");
    return status;
}
