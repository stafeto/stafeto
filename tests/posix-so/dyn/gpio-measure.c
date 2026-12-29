// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

/*
 * Times of the pin service on one pin that this program drives and watches in one set, so that no wire
 * is needed: `gpio-measure [PIN [EDGES]]`, by default GPIO18 and 2000 edges 5 ms apart. The pin has to be
 * `both` in /etc/gpio.conf. The clock is read before the call that moves the pin, so each time to an edge
 * holds the way of that call to the service and of the write to the device.
 *
 *   read, write        a call of the service with one read or one write of a register
 *   edge to service    from before the call to the look of the service (`time_ns` of the event)
 *   edge to program    from before the call to the return of the wait
 *   pairs              a second edge 0 to 2 ms after the first: the last level has to come each time
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <stafeto/gpio.h>

#define MOST 20000
#define PAIRS 400

static uint64_t samples[2][MOST];

static uint64_t now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

static void rest(long ns)
{
	struct timespec t = {0, ns};
	while (nanosleep(&t, &t) != 0 && errno == EINTR)
		;
}

static void die(const char *what)
{
	printf("gpio-measure: FAIL %s: errno %d\n", what, errno);
	exit(1);
}

static int order(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return (x > y) - (x < y);
}

static void say(const char *what, uint64_t *of, int count)
{
	qsort(of, (size_t)count, sizeof *of, order);
	printf("gpio-measure: %s ns: least %llu p50 %llu p99 %llu most %llu, %d samples\n", what,
	       (unsigned long long)of[0], (unsigned long long)of[count / 2],
	       (unsigned long long)of[count * 99L / 100], (unsigned long long)of[count - 1], count);
}

/* Waits until the level of `bit` was told to be `level`; the time of the last look, or 0 after 100 ms. */
static uint64_t told(int set, uint32_t bit, int level, int *events)
{
	struct stafeto_gpio_event list[STAFETO_GPIO_EVENTS];
	uint64_t end = now() + 100000000, seen = 0;
	int last = !level;
	while (now() < end) {
		if (stafeto_gpio_wait(set, 20000000) != 0 && errno != ETIMEDOUT)
			die("wait");
		int n = stafeto_gpio_events(set, list, NULL);
		if (n < 0)
			die("events");
		*events += n;
		if (n > 0) {
			last = (list[n - 1].levels & bit) != 0;
			seen = list[n - 1].time_ns;
		}
		if (seen && last == level)
			return seen;
	}
	return 0;
}

int main(int argc, char **argv)
{
	int pin = argc > 1 ? atoi(argv[1]) : 18, edges = argc > 2 ? atoi(argv[2]) : 2000;
	if (pin < 0 || pin > 27 || edges < 1 || edges > MOST)
		return 2;
	uint32_t bit = 1u << pin, levels;
	int set = stafeto_gpio_open(bit), events = 0;
	if (set < 0)
		die("open");
	if (stafeto_gpio_setup(set, bit, STAFETO_GPIO_OUT, 0, STAFETO_GPIO_PULL_DEFAULT) != 0)
		die("setup");
	for (int i = 0; i < edges; i++) {
		uint64_t from = now();
		if (stafeto_gpio_read(set, &levels) != 0)
			die("read");
		uint64_t half = now();
		if (stafeto_gpio_write(set, bit, i % 2 ? 0 : bit) != 0)
			die("write");
		samples[0][i] = half - from;
		samples[1][i] = now() - half;
	}
	say("read", samples[0], edges);
	say("write", samples[1], edges);
	if (stafeto_gpio_write(set, bit, 0) != 0 || stafeto_gpio_watch(set, bit, bit, &levels) != 0)
		die("watch");
	rest(5000000);
	for (int i = 0; i < edges; i++) {
		int level = !(i % 2);
		uint64_t from = now();
		if (stafeto_gpio_write(set, bit, level ? bit : 0) != 0)
			die("write");
		uint64_t look = told(set, bit, level, &events), back = now();
		if (look == 0)
			die("an edge that was never told");
		samples[0][i] = look - from;
		samples[1][i] = back - from;
		/* Out of step with the timer of the system. */
		rest(4500000 + (i * 7919L) % 1000000);
	}
	say("edge to service", samples[0], edges);
	say("edge to program", samples[1], edges);
	printf("gpio-measure: %d events for %d edges\n", events, edges);
	int lost = 0;
	for (int i = 0; i < PAIRS; i++) {
		if (stafeto_gpio_write(set, bit, bit) != 0)
			die("write");
		for (uint64_t end = now() + (uint64_t)i * 5000; now() < end;)
			;
		if (stafeto_gpio_write(set, bit, 0) != 0)
			die("write");
		lost += told(set, bit, 0, &events) == 0;
		rest(5000000);
	}
	printf("gpio-measure: pairs: %d of %d last levels never told\n", lost, PAIRS);
	stafeto_gpio_close(set);
	printf("gpio-measure: done, %d failures\n", lost != 0);
	return lost != 0;
}
