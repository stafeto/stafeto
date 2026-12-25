#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""What ntpd takes from a sample: the C block that tools/build-busybox.py adds
to update_local_clock, compiled for the host over stand-ins of the daemon's
peers, kernel status and clocks. `cargo xtask net-ntp` runs the same block in
the daemon."""

import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
spec = importlib.util.spec_from_file_location("build_busybox", HERE / "build-busybox.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)

PROGRAM = r"""
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#define STA_PLL 1
typedef signed char smallint;
struct timex { int status; };
typedef struct peer { unsigned char reachable_bits; double filter_offset; char *p_dotted; } peer_t;
typedef struct llist { void *data; struct llist *link; } llist_t;
static struct { llist_t *ntp_peers; unsigned peer_cnt; } G;
static int kernel_status;
static unsigned uptime;
static int adjtimex(struct timex *t) { t->status = kernel_status; return 0; }
static unsigned monotonic_sec(void) { return uptime; }
static void xgettimeofday(struct timeval *t) { t->tv_sec = 1800000000; t->tv_usec = 0; }
#define bb_error_msg(...) ((void)0)
#define bb_simple_perror_msg_and_die(m) abort()

/* 0: the sample was left out; 1: it goes on to the clock. */
static int sample(peer_t *p, double offset)
{
BLOCK
    return 1;
}

static peer_t peers[8];
static llist_t links[8];

/* Arguments: the kernel's status, the seconds between the two calls, the
 * offset of the sample, then `replies:offset` for each server; the sample is
 * the first server's. Prints the answers of the two calls. */
int main(int argc, char **argv)
{
    kernel_status = atoi(argv[1]);
    unsigned wait = atoi(argv[2]);
    double offset = atof(argv[3]);
    for (int i = 4; i < argc; i++) {
        int replies = atoi(argv[i]);
        peer_t *p = &peers[G.peer_cnt];
        p->reachable_bits = (1u << replies) - 1;
        p->filter_offset = atof(strchr(argv[i], ':') + 1);
        p->p_dotted = "server";
        links[G.peer_cnt].data = p;
        links[G.peer_cnt].link = G.ntp_peers;
        G.ntp_peers = &links[G.peer_cnt++];
    }
    uptime = 100;
    int first = sample(&peers[0], offset);
    uptime += wait;
    int second = sample(&peers[0], offset);
    printf("%d %d\n", first, second);
    return 0;
}
"""


class NtpdLimitsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        source = Path(cls.directory.name) / "limits.c"
        block = builder.NTPD_LIMITS[len(builder.NTPD_ANCHOR):]
        source.write_text(PROGRAM.replace("BLOCK", block))
        cls.program = source.with_suffix("")
        subprocess.run([os.environ.get("CC", "cc"), "-fno-builtin", "-o", cls.program,
                        source, "-lm"], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def taken(self, offset, *servers, set_before=False, wait=0):
        out = subprocess.run(
            [self.program, "1" if set_before else "0", str(wait), str(offset), *servers],
            check=True, capture_output=True, text=True).stdout.split()
        return [word == "1" for word in out]

    def test_the_fastest_server_alone_does_not_set_the_clock(self):
        year = 31536000
        self.assertEqual(self.taken(year, f"2:{year}", "0:0", "1:0")[0], False)

    def test_a_majority_sets_the_clock_and_the_one_off_does_not(self):
        year = 31536000
        self.assertEqual(self.taken(year, f"2:{year}", "2:100", "2:100.5")[0], False)
        self.assertEqual(self.taken(100, "2:100", f"2:{year}", "2:100.5")[0], True)

    def test_one_server_decides_alone(self):
        self.assertEqual(self.taken(31536000, "2:31536000")[0], True)

    def test_two_that_disagree_set_nothing(self):
        self.assertEqual(self.taken(5000, "2:5000", "2:0", wait=60), [False, False])

    def test_silent_servers_are_waited_for_20_seconds(self):
        self.assertEqual(self.taken(5000, "2:5000", "0:0", "0:0", wait=19), [False, False])
        self.assertEqual(self.taken(5000, "2:5000", "0:0", "0:0", wait=20), [False, True])

    def test_a_clock_that_was_set_keeps_to_1000_seconds_after_a_restart(self):
        self.assertEqual(self.taken(5000, "2:5000", set_before=True)[0], False)
        self.assertEqual(self.taken(999, "2:999", set_before=True)[0], True)

    def test_a_time_before_2026_is_left_out(self):
        self.assertEqual(self.taken(-1000000000, "2:-1000000000")[0], False)


if __name__ == "__main__":
    unittest.main()
