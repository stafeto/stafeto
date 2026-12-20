/* SPDX-License-Identifier: BSD-2-Clause
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * Host test of the policy of the worker's round (ff_stafeto_round.h). A failed check prints
 * "round check failed at line N" and ends with status 1.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "ff_stafeto_round.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "round check failed at line %d\n", __LINE__); return 1; } } while (0)

/* A round of `answers` frames with the early flush every `every`: the groups it publishes, as
 * the glue counts them (tx_counted), and the frames left for the end of the round. */
static void
model(unsigned answers, unsigned every, unsigned *groups, unsigned *left)
{
    unsigned batch = 0, i;

    *groups = 0;
    for (i = 0; i < answers; i++) {
        batch++;
        if (round_group_due(batch, every)) {
            (*groups)++;
            batch = 0;
        } else if (batch >= 32)
            batch = 0;
    }
    *left = batch;
}

int
main(void)
{
    unsigned groups, left, i;
    uint64_t avg = 0;

    /* The knob: off for anything that is not a plain positive number; the largest is clamped. */
    CHECK(round_parse(NULL, 1024) == 0);
    CHECK(round_parse("", 1024) == 0);
    CHECK(round_parse("0", 1024) == 0);
    CHECK(round_parse("4", 1024) == 4);
    CHECK(round_parse("8", 1024) == 8);
    CHECK(round_parse("4x", 1024) == 0);
    CHECK(round_parse("-4", 1024) == 0);
    CHECK(round_parse("99999999999999999999", 1024) == 1024);

    /* Off: no early flush, whatever the batch. */
    for (i = 0; i < 100; i++)
        CHECK(!round_group_due(i, 0));
    /* On: due at N and above, not before. */
    CHECK(!round_group_due(3, 4));
    CHECK(round_group_due(4, 4));
    CHECK(round_group_due(5, 4));
    CHECK(!round_group_due(7, 8));
    CHECK(round_group_due(8, 8));

    /* A round of 22 answers: five groups of four and two left for the end of the round; of 8:
     * one group of eight, none left. */
    model(22, 4, &groups, &left);
    CHECK(groups == 5 && left == 2);
    model(22, 8, &groups, &left);
    CHECK(groups == 2 && left == 6);
    model(8, 8, &groups, &left);
    CHECK(groups == 1 && left == 0);
    model(22, 0, &groups, &left);
    CHECK(groups == 0 && left == 22);

    /* The cap of events: all of the room with the knob off or no average yet. */
    CHECK(round_event_cap(0, 14000, 512) == 512);
    CHECK(round_event_cap(100, 0, 512) == 512);
    /* 100 us at 14 us an event: seven; 50 us: three; a slow event leaves one; never more than
     * the room. */
    CHECK(round_event_cap(100, 14000, 512) == 7);
    CHECK(round_event_cap(50, 14000, 512) == 3);
    CHECK(round_event_cap(50, 200000, 512) == 1);
    CHECK(round_event_cap(100, 14000, 4) == 4);
    CHECK(round_event_cap(100, 14000, 1) == 1);

    /* Preserve room across partial batches and compose with the time cap. */
    CHECK(round_limit(0, 512) == 512);
    CHECK(round_limit(8, 0) == 0);
    CHECK(round_limit(8, 3) == 3);
    CHECK(round_limit(8, round_event_cap(100, 0, 512)) == 8);
    CHECK(round_limit(8, round_event_cap(100, 14000, 512)) == 7);
    CHECK(round_limit(8, round_event_cap(100, 8000, 512)) == 8);
    for (i = 64; i > 0; i -= 8)
        CHECK(round_limit(8, (int)i) == 8);

    /* The average starts from the first sample and follows later ones by an eighth. */
    avg = round_average(avg, 8000);
    CHECK(avg == 8000);
    avg = round_average(avg, 16000);
    CHECK(avg == 9000);
    for (i = 0; i < 200; i++)
        avg = round_average(avg, 16000);
    CHECK(avg > 15000 && avg <= 16000);
    printf("round: checks passed\n");
    return 0;
}
