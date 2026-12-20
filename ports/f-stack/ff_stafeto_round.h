/* SPDX-License-Identifier: BSD-2-Clause
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * The policy of the worker's round (default off). A round is what the program does between two
 * looks at the stack: the events one call of the kqueue returned, each answered in turn. The
 * answers of a long round leave in a clump at its end, so knobs read from the
 * environment of the worker, cut the round short:
 *
 *   STAFETO_FAST_FLUSH_EVERY=N   after every N frames put into TX the queue is published and
 *                                the switch is poked (when it polls by a timer), inside the round.
 *   STAFETO_FAST_ROUND_EVENTS=N  return at most N events even before the first timing sample.
 *   STAFETO_FAST_ROUND_US=T      one call of the kqueue returns the events that fit T
 *                                microseconds of the worker's own time per event (a running
 *                                average); the rest stay in the kqueue for the next call, which
 *                                takes the new frames and sends the answers first.
 *
 * Pure functions only, so that the host test compiles this file alone (tests/fstack-probe).
 */
#ifndef FF_STAFETO_ROUND_H
#define FF_STAFETO_ROUND_H

#include <stdint.h>
#include <stdlib.h>

/* The largest value of either knob that is taken; a larger one counts as that. */
#define ROUND_FLUSH_MAX 1024u
#define ROUND_US_MAX 10000u
#define ROUND_EVENTS_MAX 1024u

/* The value of a knob: 0 (off) for NULL, an empty text, anything but digits, and zero. */
static inline unsigned
round_parse(const char *text, unsigned max)
{
    unsigned long v = 0;

    if (text == NULL || *text == '\0')
        return 0;
    for (; *text != '\0'; text++) {
        if (*text < '0' || *text > '9')
            return 0;
        v = v * 10 + (unsigned long)(*text - '0');
        if (v > max)
            return max;
    }
    return (unsigned)v;
}

/* A group of `batch` frames is due for the early flush and poke. */
static inline int
round_group_due(unsigned batch, unsigned every)
{
    return every != 0 && batch >= every;
}

/* Apply after the time estimate so either limit can shorten a round. */
static inline int
round_limit(unsigned events, int room)
{
    return events && room > 0 && events < (unsigned)room ? (int)events : room;
}

/* The running average of the time per event: an eighth of the new sample. */
static inline uint64_t
round_average(uint64_t old, uint64_t sample)
{
    return old == 0 ? sample : old - old / 8 + sample / 8;
}

/* How many of `room` events one call of the kqueue takes: all of them with the knob off or no
 * average yet, else those that fit `budget_us`, at least one. */
static inline int
round_event_cap(unsigned budget_us, uint64_t ns_per_event, int room)
{
    uint64_t fit;

    if (budget_us == 0 || ns_per_event == 0 || room <= 1)
        return room;
    fit = (uint64_t)budget_us * 1000u / ns_per_event;
    if (fit < 1)
        fit = 1;
    return fit < (uint64_t)room ? (int)fit : room;
}

#endif
