// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

/*
 * The checks of <stafeto/gpio.h> against the pin service with its model of the bank, where GPIO17 is
 * wired to GPIO27 (`cargo xtask gpio-probe`). /etc/gpio.conf gives 17 out, 27 in and 18 both ways. Run
 * as root; `gpio-probe crash` ends the service between two calls (its feature `crash`).
 */

#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <stafeto/gpio.h>

#define A (1u << 17)
#define B (1u << 27)
#define C (1u << 18)
#define GROUP 986

static int failures;

#define CHECK(what) do { \
	if (!(what)) { \
		printf("gpio-probe: FAIL line %d: %s, errno %d\n", __LINE__, #what, errno); \
		fflush(stdout); \
		failures++; \
	} \
} while (0)
#define REFUSED(call, error) CHECK((call) == -1 && errno == (error))

static void handler(int signal) { (void)signal; }

static uint64_t now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

static int drive(uint32_t levels)
{
	int set = stafeto_gpio_open(A);
	CHECK(set >= 0);
	CHECK(stafeto_gpio_setup(set, A, STAFETO_GPIO_OUT, levels, STAFETO_GPIO_PULL_DEFAULT) == 0);
	return set;
}

static uint32_t level_of(uint32_t pin)
{
	uint32_t levels = ~0u;
	int set = stafeto_gpio_open(pin);
	CHECK(set >= 0 && stafeto_gpio_read(set, &levels) == 0 && stafeto_gpio_close(set) == 0);
	return levels;
}

/* The exit status of a child that runs `body`. */
static int child(int (*body)(int), int word)
{
	fflush(stdout);
	pid_t pid = fork();
	if (pid == 0) {
		failures = 0;
		int code = body(word);
		fflush(stdout);
		_exit(code);
	}
	int status = -1;
	CHECK(pid > 0 && waitpid(pid, &status, 0) == pid);
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void refusals(void)
{
	REFUSED(stafeto_gpio_open(1u << 4), ENODEV);
	REFUSED(stafeto_gpio_open(0), EINVAL);
	REFUSED(stafeto_gpio_open(1u << 28), EINVAL);
	int a = stafeto_gpio_open(A | B);
	CHECK(a >= 0);
	REFUSED(stafeto_gpio_open(B), EBUSY);
	REFUSED(stafeto_gpio_setup(a, C, STAFETO_GPIO_OUT, 0, 0), EPERM);
	REFUSED(stafeto_gpio_setup(a, B, STAFETO_GPIO_OUT, 0, 0), ENODEV);
	REFUSED(stafeto_gpio_setup(a, A, 2, 0, 0), EINVAL);
	REFUSED(stafeto_gpio_setup(a, A, STAFETO_GPIO_OUT, 0, 9), EINVAL);
	REFUSED(stafeto_gpio_write(a, A | C, 0), EPERM);
	REFUSED(stafeto_gpio_write(a, A, A), EINVAL);
	REFUSED(stafeto_gpio_watch(a, C, 0, NULL), EPERM);
	REFUSED(stafeto_gpio_read(a + 1, NULL), EBADF);
	REFUSED(stafeto_gpio_read(-1, NULL), EBADF);
	REFUSED(stafeto_gpio_read(99, NULL), EBADF);
	CHECK(stafeto_gpio_close(a) == 0);
	REFUSED(stafeto_gpio_close(a), EBADF);
	puts("gpio-probe: refusals ok");
}

static void edges(void)
{
	struct stafeto_gpio_event events[STAFETO_GPIO_EVENTS];
	uint32_t levels = 0;
	int lost = -1;
	int set = stafeto_gpio_open(A | B);
	CHECK(stafeto_gpio_setup(set, A, STAFETO_GPIO_OUT, 0, STAFETO_GPIO_PULL_DEFAULT) == 0);
	CHECK(stafeto_gpio_watch(set, B, B, &levels) == 0 && (levels & B) == 0);
	/* More watches than the channel of the set has room for words of their ends. */
	for (int i = 0; i < 1500; i++)
		CHECK(stafeto_gpio_watch(set, B, B, NULL) == 0);
	CHECK(stafeto_gpio_events(set, events, &lost) == 0 && lost == 0);
	/* They leave two wakes at most: the one that stands for them and the last end. */
	for (int i = 0; i < 2; i++)
		if (stafeto_gpio_wait(set, 1000000) != 0)
			break;
	uint64_t from = now();
	REFUSED(stafeto_gpio_wait(set, 20000000), ETIMEDOUT);
	CHECK(now() - from >= 20000000);
	for (int i = 0; i < 6; i++) {
		uint32_t level = i % 2 ? 0 : A;
		from = now();
		CHECK(stafeto_gpio_exchange(set, A, level, &levels) == 0);
		CHECK(levels == (level ? A | B : 0));
		int n = 0;
		/* A wait may end by an event that was read before. */
		for (int tries = 0; n == 0 && tries < 4; tries++) {
			CHECK(stafeto_gpio_wait(set, 2000000000) == 0);
			n = stafeto_gpio_events(set, events, &lost);
		}
		CHECK(n == 1 && lost == 0);
		CHECK(events[0].rises == (level ? B : 0) && events[0].falls == (level ? 0 : B));
		CHECK((events[0].levels & B) == (level ? B : 0));
		CHECK(events[0].time_ns >= from && events[0].time_ns <= now());
	}
	/* More edges than the set keeps, a pause apart: the last level is there. */
	for (int i = 0; i < 40; i++) {
		CHECK(stafeto_gpio_write(set, A, i % 2 ? 0 : A) == 0);
		struct timespec pause = {0, 12000000};
		nanosleep(&pause, NULL);
	}
	int n = stafeto_gpio_events(set, events, &lost);
	CHECK(n == STAFETO_GPIO_EVENTS && lost == 1);
	CHECK((events[n - 1].levels & B) == 0 && events[n - 1].falls == B);
	CHECK(stafeto_gpio_close(set) == 0);
	puts("gpio-probe: edges ok");
}

static void interrupted(void)
{
	struct sigaction action = {.sa_handler = handler};
	CHECK(sigaction(SIGALRM, &action, NULL) == 0);
	int set = stafeto_gpio_open(B);
	CHECK(stafeto_gpio_watch(set, B, B, NULL) == 0);
	alarm(1);
	REFUSED(stafeto_gpio_wait(set, UINT64_MAX), EINTR);
	CHECK(stafeto_gpio_close(set) == 0);
	puts("gpio-probe: a signal ends a wait ok");
}

static int inherits(int set)
{
	REFUSED(stafeto_gpio_write(set, A, 0), EBADF);
	REFUSED(stafeto_gpio_open(A), EBUSY);
	return failures;
}

static int takes_and_stays(int word)
{
	int set = drive(A);
	(void)word;
	(void)set;
	return failures;
}

static int runs_another(int word)
{
	(void)word;
	drive(A);
	execl("/bin/gpio", "gpio", "get", "27", (char *)NULL);
	return 100;
}

static int as_user(int group)
{
	gid_t groups[1] = {(gid_t)group};
	CHECK(setgroups(group ? 1 : 0, groups) == 0 && setgid(100) == 0 && setuid(1000) == 0);
	int set = stafeto_gpio_open(A);
	int code = set >= 0 ? 10 : errno == EACCES ? 20 : 30;
	return failures ? 40 : code;
}

static void processes(void)
{
	int set = drive(A);
	CHECK(level_of(B) == B);
	CHECK(child(inherits, set) == 0);
	CHECK(level_of(B) == B);
	CHECK(stafeto_gpio_close(set) == 0);
	CHECK(level_of(B) == 0);
	/* A child ends with its pin up: the pin comes to rest. */
	CHECK(child(takes_and_stays, 0) == 0);
	CHECK(level_of(B) == 0);
	/* So it does when a program is killed. */
	fflush(stdout);
	int up[2];
	char c;
	CHECK(pipe(up) == 0);
	pid_t pid = fork();
	if (pid == 0) {
		drive(A);
		write(up[1], "u", 1);
		for (;;)
			pause();
	}
	CHECK(read(up[0], &c, 1) == 1 && level_of(B) == B);
	CHECK(kill(pid, SIGKILL) == 0 && waitpid(pid, NULL, 0) == pid);
	CHECK(level_of(B) == 0);
	/* A program that runs another lets its pins go: `27 0`. */
	CHECK(child(runs_another, 0) == 0);
	CHECK(child(as_user, 0) == 20);
	CHECK(child(as_user, GROUP) == 10);
	puts("gpio-probe: processes ok");
}

static void *waits(void *word)
{
	int set = *(int *)word;
	struct stafeto_gpio_event events[STAFETO_GPIO_EVENTS];
	/* A wait may end with no event; the end of the service ends it for good. */
	for (;;) {
		if (stafeto_gpio_wait(set, UINT64_MAX) != 0)
			return (void *)(long)errno;
		if (stafeto_gpio_events(set, events, NULL) < 0)
			return (void *)(long)errno;
	}
}

static void restart(void)
{
	int set = drive(A), watched = stafeto_gpio_open(B);
	pthread_t waiter;
	void *how = NULL;
	CHECK(stafeto_gpio_watch(watched, B, B, NULL) == 0);
	CHECK(pthread_create(&waiter, NULL, waits, &watched) == 0);
	struct timespec asleep = {0, 100000000};
	nanosleep(&asleep, NULL);
	REFUSED(stafeto_gpio_open(~0u), EIO);
	CHECK(pthread_join(waiter, &how) == 0 && (long)how == EIO);
	puts("gpio-probe: a wait ends with the service ok");
	CHECK(stafeto_gpio_close(watched) == 0);
	REFUSED(stafeto_gpio_write(set, A, 0), EIO);
	CHECK(stafeto_gpio_close(set) == 0);
	int again = -1;
	for (int i = 0; i < 100 && again < 0; i++) {
		struct timespec pause = {0, 50000000};
		nanosleep(&pause, NULL);
		again = stafeto_gpio_open(A);
	}
	CHECK(again >= 0 && stafeto_gpio_close(again) == 0);
	CHECK(level_of(B) == 0);
	puts("gpio-probe: a new instance ok");
}

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "crash") == 0) {
		restart();
	} else {
		refusals();
		edges();
		interrupted();
		processes();
	}
	printf("gpio-probe: done, %d failures\n", failures);
	return failures != 0;
}
