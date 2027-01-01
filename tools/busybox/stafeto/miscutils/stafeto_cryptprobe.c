// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//config:config CRYPT_PROBE
//config:	bool "crypt-probe"
//config:	default y
//config:	help
//config:	A probe of how the C library's crypt refuses a password and of the
//config:	account files of the image, for the guest tests:
//config:	crypt-probe crypt | accounts | newgrp.

//applet:IF_CRYPT_PROBE(APPLET_ODDNAME(crypt-probe, crypt_probe, BB_DIR_USR_BIN, BB_SUID_DROP, crypt_probe))

//kbuild:lib-$(CONFIG_CRYPT_PROBE) += stafeto_cryptprobe.o

//usage:#define crypt_probe_trivial_usage
//usage:       "crypt | accounts | newgrp"
//usage:#define crypt_probe_full_usage "\n\n"
//usage:       "Check that crypt gives no string for a key of 257 to 1024 bytes or a setting\n"
//usage:       "of a short password field, that /etc/shadow locks every account, and that\n"
//usage:       "newgrp refuses a user with a long password"

#include <crypt.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <shadow.h>
#include <sys/wait.h>
#include "libbb.h"

static int failures;

static void check(int ok, const char *what)
{
	printf("crypt-probe: %s: %s\n", what, ok ? "ok" : "FAILED");
	if (!ok)
		failures++;
}

/* A refused setting: NULL with errno EINVAL. */
static int refused(const char *key, const char *setting)
{
	errno = 0;
	return crypt(key, setting) == NULL && errno == EINVAL;
}

/* What a program that compares strings does: the password is right when
 * crypt answers a string equal to the field. */
static int accepts(const char *key, const char *field)
{
	const char *out = crypt(key, field);

	return out != NULL && strcmp(out, field) == 0;
}

/* argon2id of "pw" with the salt "somesalt", m 64, t 2, p 1 (OpenSSL's ARGON2ID). */
#define ARGON2_HASH "GYbLuujpP8d4s64Z62Nb7xCVgGhyuP5dYNeOx26Wr0E"

static void probe_crypt(void)
{
	static const size_t lengths[] = { 257, 300, 512, 1024 };
	static const char *const fields[] = { "*", "!", "x", "" };
	char key[1025], hash[256], borrowed[300];
	const char *out;
	unsigned i, j;
	int ok;

	memset(key, 'k', sizeof(key) - 1);
	key[sizeof(key) - 1] = '\0';

	out = crypt("pw", "$6$saltstring");
	check(out && strncmp(out, "$6$saltstring$", 14) == 0, "a short key hashes with $6$");
	snprintf(hash, sizeof(hash), "%s", out ? out : "");

	ok = 1;
	for (i = 0; i < ARRAY_SIZE(lengths); i++) {
		key[lengths[i]] = '\0';
		for (j = 0; j < ARRAY_SIZE(fields); j++) {
			errno = 0;
			out = crypt(key, fields[j]);
			if (out != NULL || errno != EINVAL || accepts(key, fields[j])) {
				printf("crypt-probe: key %u field \"%s\" gave %s\n",
					(unsigned)lengths[i], fields[j], out ? out : "an error without errno");
				ok = 0;
			}
		}
		/* the setting of another entry as the salt (the field is too short for one) */
		snprintf(borrowed, sizeof(borrowed), "%s", hash);
		errno = 0;
		out = crypt(key, borrowed);
		if (out != NULL || errno != EINVAL) {
			printf("crypt-probe: key %u with a $6$ salt gave %s\n",
				(unsigned)lengths[i], out ? out : "an error without errno");
			ok = 0;
		}
		for (j = 0; j < ARRAY_SIZE(fields); j++)
			if (out && strcmp(out, fields[j]) == 0)
				ok = 0;
		key[lengths[i]] = 'k';
	}
	key[sizeof(key) - 1] = '\0';
	check(ok, "a key of 257 to 1024 bytes against *, !, x, an empty field and a borrowed $6$ salt is refused");

	check(crypt("pw", "$5$saltstring") != NULL, "a short key hashes with $5$");
	check(refused(key, "$5$saltstring"), "a long key against $5$ gives NULL with EINVAL");
	check(refused("pw", "$6$\xc3\xa9"), "a $6$ salt with a byte outside ASCII gives EINVAL");
	check(refused("pw", "$1$aaaaaaa\xc3\xa9") && refused("pw", "$1$a\xc3\xa9$"),
		"a $1$ salt with a byte outside ASCII gives EINVAL");
	check(refused("pw", "$7$CCCCC\xc3\xa9" "aaaaaaaaa"), "a $7$ salt with a byte outside ASCII gives EINVAL");
	check(refused("pw", "\xff\xfe"), "a setting that is not UTF-8 gives EINVAL");
	check(refused("pw", "$9$abc"), "an unknown algorithm $9$ gives EINVAL");
	for (j = 0; j < ARRAY_SIZE(fields); j++)
		check(!accepts("pw", fields[j]) && !accepts("", fields[j]),
			"a short key against a locked field gives no string equal to it");
	/* One past each limit on the cost. */
	check(refused("pw", "$8$989680$salt"), "$8$ with 10,000,000 iterations gives EINVAL");
	check(refused("pw", "$7$G6..../....SodiumChloride"),
		"$7$ with N of 2^18 and r of 8 gives EINVAL");
	check(refused("pw", "$7$C6....//..SodiumChloride"),
		"$7$ with N of 2^14, r of 8 and p of 65 gives EINVAL");
	check(refused("pw", "$argon2id$v=19$m=4194304,t=1,p=1$c29tZXNhbHQ$" ARGON2_HASH),
		"$argon2 with 4 GiB of memory gives EINVAL");
	check(refused("pw", "$argon2id$v=19$m=64,t=4294967295,p=1$c29tZXNhbHQ$" ARGON2_HASH),
		"$argon2 with 4294967295 passes gives EINVAL");
	check(refused("pw", "$argon2id$v=19$m=65536,t=1,p=1$c29tZXNhbHQ$" ARGON2_HASH),
		"$argon2 with 64 MiB of memory gives EINVAL");
	/* bcrypt: no code here computes it. */
	check(refused("pw", "$2a$04$UuTkLRZZ6QofpDOlMz32Mu") &&
		      refused("pw", "$2b$04$UuTkLRZZ6QofpDOlMz32Mu") &&
		      refused("pw", "$2x$04$UuTkLRZZ6QofpDOlMz32Mu") &&
		      refused("pw", "$2y$04$UuTkLRZZ6QofpDOlMz32Mu"),
		"$2a$, $2b$, $2x$ and $2y$ give EINVAL");
	/* Within the limits. */
	check(crypt("pw", "$8$3e8$salt") != NULL, "$8$ with 1000 iterations hashes");
	check(crypt("pw", "$7$86..../....SodiumChloride") != NULL,
		"$7$ with N of 2^10 and r of 8 hashes");
	/* 16 MiB of work memory: a hash, or ENOMEM in a process with less room. */
	errno = 0;
	check(crypt("pw", "$7$C6..../....SodiumChloride") != NULL || errno == ENOMEM,
		"$7$ with the default cost of scrypt hashes or gives ENOMEM");
	check(accepts("pw", "$argon2id$v=19$m=64,t=2,p=1$c29tZXNhbHQ$" ARGON2_HASH),
		"$argon2id of a password verifies");
	check(refused("pw", "$6$rounds=abc$x") && refused("pw", "$6$rounds=+5000$x"),
		"rounds that do not start with a digit give EINVAL");
	check(refused("pw", "$6$a:b"), "a colon in the salt gives EINVAL");
	check(refused("pw", "$6$rounds=10000000$x"), "rounds above 9999999 give EINVAL");
	out = crypt("pw", "$6$rounds=10$x");
	check(out && strncmp(out, "$6$rounds=1000$x$", 17) == 0, "rounds below 1000 are raised to 1000");
	{
		crypt_data data;

		memset(&data, 0, sizeof(data));
		out = crypt_r("pw", "$6$saltstring", &data);
		ok = out && strcmp(out, hash) == 0;
		memset(key, 'k', 300);
		key[300] = '\0';
		ok = ok && crypt_r(key, "$6$saltstring", &data) == NULL && strcmp(data.buff, hash) == 0;
		check(ok, "crypt_r keeps its buffer when a long key fails");
	}
	check(accepts("pw", hash), "the right password is accepted");
	check(!accepts("other", hash), "another password is refused");
	snprintf(borrowed, sizeof(borrowed), "!%s", hash);
	check(!accepts("pw", borrowed), "a locked hash accepts nothing");
}

/* A lookup by name compares the whole name: a prefix of a name finds nothing,
 * and a name finds its own entry. */
static int lookups_exact(const char *name, int is_group)
{
	char prefix[64];
	size_t len = strlen(name);
	int ok = 1;

	if (len < 2 || len >= sizeof(prefix))
		return 1;
	if (is_group) {
		struct group *g = getgrnam(name);

		ok = g && strcmp(g->gr_name, name) == 0;
	} else {
		struct passwd *p = getpwnam(name);
		struct spwd *s = getspnam(name);

		ok = p && strcmp(p->pw_name, name) == 0 && s && strcmp(s->sp_namp, name) == 0;
	}
	if (!ok)
		printf("crypt-probe: the name \"%s\" does not find its own entry\n", name);
	memcpy(prefix, name, len - 1);
	prefix[len - 1] = '\0';
	if (getpwnam(prefix) || getgrnam(prefix) || getspnam(prefix)) {
		printf("crypt-probe: the prefix \"%s\" of \"%s\" finds an entry\n", prefix, name);
		ok = 0;
	}
	return ok;
}

static int names_exact(const char *path, int is_group)
{
	char line[512];
	FILE *f = fopen(path, "r");
	int rows = 0, ok = 1;

	while (f && fgets(line, sizeof(line), f)) {
		char *colon = strchr(line, ':');

		if (!colon)
			continue;
		*colon = '\0';
		rows++;
		if (!lookups_exact(line, is_group))
			ok = 0;
	}
	if (f)
		fclose(f);
	return rows >= 3 && ok;
}

static void probe_accounts(void)
{
	char line[512];
	FILE *f;
	int rows, ok;

	f = fopen("/etc/shadow", "r");
	check(f != NULL, "/etc/shadow opens");
	rows = 0;
	ok = 1;
	while (f && fgets(line, sizeof(line), f)) {
		char *pw = strchr(line, ':');

		rows++;
		if (!pw || pw[1] != '!')
			ok = 0;
	}
	if (f)
		fclose(f);
	check(rows >= 3 && ok, "every entry of /etc/shadow is locked with !");

	f = fopen("/etc/passwd", "r");
	check(f != NULL, "/etc/passwd opens");
	rows = 0;
	ok = 1;
	while (f && fgets(line, sizeof(line), f)) {
		char *pw = strchr(line, ':');

		rows++;
		if (!pw || pw[1] != 'x' || pw[2] != ':')
			ok = 0;
	}
	if (f)
		fclose(f);
	check(rows >= 3 && ok, "every password field of /etc/passwd is x");

	check(names_exact("/etc/passwd", 0),
		"a prefix of an account name finds nothing with getpwnam, getgrnam and getspnam");
	check(names_exact("/etc/group", 1),
		"a prefix of a group name finds nothing with getpwnam, getgrnam and getspnam");
	check(getpwnam("") == NULL && getgrnam("") == NULL && getspnam("") == NULL,
		"the empty name finds nothing");
}

static void probe_newgrp(void)
{
	char key[1026], text[1024];
	int fds[2], errs[2], status = 0;
	ssize_t got, used = 0;
	pid_t pid;

	memset(key, 'k', 1024);
	key[1024] = '\n';
	key[1025] = '\0';
	if (pipe(fds) != 0 || pipe(errs) != 0) {
		check(0, "pipe");
		return;
	}
	pid = fork();
	if (pid < 0) {
		check(0, "fork");
		return;
	}
	if (pid == 0) {
		int fd;

		/* user 1000 of group 100: not a member of group root */
		if (setgid(100) != 0 || setuid(1000) != 0)
			_exit(125);
		/* the user cannot read the shadow file */
		fd = open("/etc/shadow", O_RDONLY);
		if (fd >= 0 || errno != EACCES)
			_exit(124);
		dup2(fds[0], 0);
		dup2(errs[1], 1);
		dup2(errs[1], 2);
		close(fds[0]);
		close(fds[1]);
		close(errs[0]);
		close(errs[1]);
		execl("/bin/newgrp", "newgrp", "-c", "echo GRANTED", "root", (char *)NULL);
		_exit(126);
	}
	close(fds[0]);
	close(errs[1]);
	if (write(fds[1], key, 1025) != 1025)
		check(0, "the password is written");
	close(fds[1]);
	while (used < (ssize_t)sizeof(text) - 1
			&& (got = read(errs[0], text + used, sizeof(text) - 1 - used)) > 0)
		used += got;
	close(errs[0]);
	text[used] = '\0';
	check(waitpid(pid, &status, 0) == pid, "newgrp ends");
	printf("crypt-probe: newgrp status %d\n", status);
	check(!(WIFEXITED(status) && WEXITSTATUS(status) == 124), "user 1000 cannot open /etc/shadow");
	check(WIFEXITED(status) && WEXITSTATUS(status) == 1, "newgrp ends with status 1");
	check(strstr(text, "crypt failed") && strstr(text, "permission denied")
			&& !strstr(text, "setgid() failed") && !strstr(text, "GRANTED"),
		"newgrp as user refuses a password of 1024 bytes");
}

int crypt_probe_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int crypt_probe_main(int argc UNUSED_PARAM, char **argv)
{
	const char *what = argv[1];

	if (!what)
		bb_show_usage();
	if (!strcmp(what, "crypt"))
		probe_crypt();
	else if (!strcmp(what, "accounts"))
		probe_accounts();
	else if (!strcmp(what, "newgrp"))
		probe_newgrp();
	else
		bb_show_usage();
	printf("crypt-probe: %d failures\n", failures);
	return failures != 0;
}
