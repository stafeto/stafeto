// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

/*
 * The pins of the board's header from the shell (<stafeto/gpio.h>):
 *
 *   gpio get PIN...               the level of each pin, `17 1` a line
 *   gpio set PIN 0|1              drives the pin until the program ends (a signal, ^C)
 *   gpio set PIN 0|1 -- COMMAND   drives it while COMMAND runs, and ends with its status
 *   gpio watch PIN [COUNT]        a line for each edge: seconds, `rise` or `fall`, the level;
 *                                 COUNT edges at most
 *
 * A pin comes to rest when the program that holds it ends, so `gpio set` has to live as long as
 * the level is wanted.
 */

#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stafeto/gpio.h>

extern char **environ;

static int usage(void)
{
	fputs("usage: gpio get PIN... | gpio set PIN 0|1 [-- COMMAND [ARG...]] | gpio watch PIN [COUNT]\n", stderr);
	return 2;
}

/* The number in `word`, from 0 to `most`, or -1. */
static long number(const char *word, long most)
{
	char *end;
	errno = 0;
	long n = strtol(word, &end, 10);
	return errno == 0 && end != word && *end == '\0' && n >= 0 && n <= most ? n : -1;
}

static int failed(const char *what, long pin)
{
	const char *why = errno == ENODEV ? "not given by /etc/gpio.conf" : strerror(errno);
	fprintf(stderr, "gpio: %s of GPIO%ld: %s\n", what, pin, why);
	return 1;
}

static int get(int count, char **pins)
{
	for (int i = 0; i < count; i++) {
		long pin = number(pins[i], 27);
		if (pin < 0)
			return usage();
		uint32_t levels;
		int set = stafeto_gpio_open(1u << pin);
		if (set < 0 || stafeto_gpio_read(set, &levels) != 0)
			return failed("the level", pin);
		printf("%ld %d\n", pin, (int)(levels >> pin & 1));
		stafeto_gpio_close(set);
	}
	return 0;
}

static int run(char **command)
{
	pid_t child;
	int status, error = posix_spawnp(&child, command[0], NULL, NULL, command, environ);
	if (error != 0) {
		fprintf(stderr, "gpio: %s: %s\n", command[0], strerror(error));
		return 127;
	}
	while (waitpid(child, &status, 0) < 0)
		if (errno != EINTR)
			return 1;
	return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

static int set(int count, char **words)
{
	if (count < 2 || (count > 2 && (count == 3 || strcmp(words[2], "--") != 0)))
		return usage();
	long pin = number(words[0], 27), level = number(words[1], 1);
	if (pin < 0 || level < 0)
		return usage();
	int pins = stafeto_gpio_open(1u << pin);
	if (pins < 0 ||
	    stafeto_gpio_setup(pins, 1u << pin, STAFETO_GPIO_OUT, (uint32_t)level << pin,
			       STAFETO_GPIO_PULL_DEFAULT) != 0)
		return failed("the drive", pin);
	if (count > 2)
		return run(words + 3);
	printf("GPIO%ld is %ld until this program ends\n", pin, level);
	fflush(stdout);
	for (;;)
		pause();
}

static int watch(int count, char **words)
{
	long pin = count > 0 ? number(words[0], 27) : -1;
	long left = count > 1 ? number(words[1], 1000000000) : -1;
	if (pin < 0 || count > 2 || (count == 2 && left < 0))
		return usage();
	uint32_t bit = 1u << pin, levels;
	int pins = stafeto_gpio_open(bit);
	if (pins < 0 || stafeto_gpio_watch(pins, bit, bit, &levels) != 0)
		return failed("the edges", pin);
	printf("GPIO%ld is %d\n", pin, (levels & bit) != 0);
	fflush(stdout);
	while (left != 0) {
		struct stafeto_gpio_event events[STAFETO_GPIO_EVENTS];
		int lost, n;
		if (stafeto_gpio_wait(pins, UINT64_MAX) != 0 && errno != EINTR)
			return failed("the edges", pin);
		n = stafeto_gpio_events(pins, events, &lost);
		if (n < 0)
			return failed("the edges", pin);
		if (lost)
			puts("older edges were lost");
		for (int i = 0; i < n && left != 0; i++) {
			const struct stafeto_gpio_event *e = &events[i];
			const char *what = e->rises && e->falls ? "both" : e->rises ? "rise" : "fall";
			printf("%" PRIu64 ".%09" PRIu64 " %s %d\n", e->time_ns / 1000000000,
			       e->time_ns % 1000000000, what, (e->levels & bit) != 0);
			if (left > 0)
				left--;
		}
		fflush(stdout);
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc >= 3 && strcmp(argv[1], "get") == 0)
		return get(argc - 2, argv + 2);
	if (argc >= 3 && strcmp(argv[1], "set") == 0)
		return set(argc - 2, argv + 2);
	if (argc >= 3 && strcmp(argv[1], "watch") == 0)
		return watch(argc - 2, argv + 2);
	return usage();
}
