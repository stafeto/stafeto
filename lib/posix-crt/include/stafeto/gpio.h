/* SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1 */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The pins of the 40-pin header of a Raspberry Pi 5: an extension of the
 * system outside POSIX, which libc.so exports. A word of pins has one bit a
 * pin, bit 17 for GPIO17.
 *
 * /etc/gpio.conf names the pins programs may use. The superuser and the
 * members of the group gpio may open them. A set of pins belongs to the
 * process that opened it: a child of fork has none of them, and after
 * stafeto_gpio_close, the end of the process or an exec its pins come to
 * rest, the output off and the resistor of the configuration on. A pin has
 * one holder at a time.
 *
 * Each function gives 0 or what it says, and -1 with errno: ENODEV for a
 * pin the configuration does not give (or a system with no pins), EBUSY for
 * one that has a holder, EPERM for a pin outside the set, EACCES for a
 * process that may not open pins, EBADF for a number that is no set, EINVAL
 * for a wrong word, ENOTSUP for edges where the interrupt does not work,
 * EMFILE when this process or the service has no room for another set (8
 * each), EIO when the service ended: its pins came to rest then, and the set
 * has to be closed and opened again. While the service starts, open may give
 * EIO, and right after an exec EBUSY for a pin the program before it held:
 * try again.
 */
#ifndef _STAFETO_GPIO_H
#define _STAFETO_GPIO_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define STAFETO_GPIO_IN 0
#define STAFETO_GPIO_OUT 1

#define STAFETO_GPIO_PULL_NONE 0
#define STAFETO_GPIO_PULL_DOWN 1
#define STAFETO_GPIO_PULL_UP 2
/* The resistor the configuration names. */
#define STAFETO_GPIO_PULL_DEFAULT 3

/* The events a set keeps: with more the oldest go. */
#define STAFETO_GPIO_EVENTS 32

/* The edges of one look of the service at the pins: the pins that rose, those
 * that fell (a pin that did both between two looks has both bits), and the
 * levels after it. `time_ns` is the time of the look on CLOCK_MONOTONIC; the
 * edge came before it. */
struct stafeto_gpio_event {
	uint64_t time_ns;
	uint32_t rises;
	uint32_t falls;
	uint32_t levels;
	uint32_t reserved;
};

/* Takes the pins and gives the number of the set. They stay at rest until
 * stafeto_gpio_setup. */
int stafeto_gpio_open(uint32_t pins);
int stafeto_gpio_close(int set);

/* Makes pins of the set inputs or outputs. An output starts at its level of
 * `levels`: the pin shows no other one before. */
int stafeto_gpio_setup(int set, uint32_t pins, int direction, uint32_t levels, int pull);

/* The outputs `pins` take their levels, all at once. */
int stafeto_gpio_write(int set, uint32_t pins, uint32_t levels);
/* The levels of the pins of the set. */
int stafeto_gpio_read(int set, uint32_t *levels);
/* stafeto_gpio_write and stafeto_gpio_read in one call. */
int stafeto_gpio_exchange(int set, uint32_t pins, uint32_t levels, uint32_t *after);

/* Wants these edges of pins of the set and no others. `*levels`, unless it is
 * null, gets the levels the edges count from. */
int stafeto_gpio_watch(int set, uint32_t rises, uint32_t falls, uint32_t *levels);
/* Waits for an event, `timeout_ns` nanoseconds at most, or without a limit for
 * UINT64_MAX: ETIMEDOUT, EINTR when a signal was handled, EBUSY while another
 * thread waits on the set, sets its watch or closes it. It may return with no
 * event left to read, and it does so when the service ended: the next call
 * gives EIO. A signal handler has to return: one that leaves the wait by
 * siglongjmp leaves the set busy. */
int stafeto_gpio_wait(int set, uint64_t timeout_ns);
/* Takes the events, at most STAFETO_GPIO_EVENTS of them, and gives their
 * number. `*lost`, unless it is null, is 1 when older events went. */
int stafeto_gpio_events(int set, struct stafeto_gpio_event events[STAFETO_GPIO_EVENTS], int *lost);

#ifdef __cplusplus
}
#endif

#endif
