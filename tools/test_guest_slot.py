# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
"""Tests of tools/guest-slot: the slots, the stale recovery, the exclusive run and the old lock."""

import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "guest-slot")


def load():
    loader = importlib.machinery.SourceFileLoader("guest_slot", TOOL)
    spec = importlib.util.spec_from_loader("guest_slot", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def start(root, *args, sleep="1"):
    env = dict(os.environ, GUEST_SLOT_DIR=root)
    return subprocess.Popen(
        [sys.executable, TOOL, "run", *args, "--", sys.executable, "-c",
         f"import time; time.sleep({sleep})"],
        env=env, stderr=subprocess.PIPE, text=True)


def wait_for(cond, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


class SlotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.mod = load()

    def tearDown(self):
        self.tmp.cleanup()

    def slot(self, n):
        return os.path.join(self.root, f"GUEST-SLOT-{n}")

    def ticket(self, p):
        return any(name.startswith("GUEST-WAIT-") and name.endswith(f"-{p.pid}")
                   for name in os.listdir(self.root))

    def test_exclusive_runs_cannot_pass_an_older_functional_waiter(self):
        first = start(self.root, "--exclusive", sleep="3")
        self.assertTrue(wait_for(lambda: os.path.isdir(self.slot(3))))
        older = start(self.root, sleep="3")
        self.assertTrue(wait_for(lambda: self.ticket(older)))
        newer = start(self.root, "--exclusive", sleep="0")
        self.assertTrue(wait_for(lambda: self.ticket(newer)))
        self.assertEqual(first.wait(timeout=10), 0)
        self.assertTrue(wait_for(lambda: any(
            (self.mod.read_owner(self.slot(i)) or {}).get("pid") == older.pid
            for i in (1, 2, 3))))
        self.assertTrue(self.ticket(newer))
        for p in (older, newer):
            self.assertEqual(p.wait(timeout=20), 0)

    def test_a_later_functional_waits_even_before_an_exclusive_has_the_gate(self):
        pause = os.path.join(self.root, "NO-GUESTS")
        open(pause, "w").close()
        older = start(self.root, sleep="1")
        self.assertTrue(wait_for(lambda: self.ticket(older)))
        barrier = start(self.root, "--exclusive", sleep="2")
        self.assertTrue(wait_for(lambda: self.ticket(barrier)))
        later = start(self.root, sleep="0")
        self.assertTrue(wait_for(lambda: self.ticket(later)))
        os.unlink(pause)
        self.assertTrue(wait_for(lambda: not self.ticket(barrier), 15))
        self.assertTrue(self.ticket(later))
        for p in (older, barrier, later):
            self.assertEqual(p.wait(timeout=20), 0)

    def test_a_killed_waiter_leaves_no_barrier(self):
        pause = os.path.join(self.root, "NO-GUESTS")
        open(pause, "w").close()
        older = start(self.root)
        self.assertTrue(wait_for(lambda: self.ticket(older)))
        older.kill()
        older.wait(timeout=10)
        os.unlink(pause)
        follower = start(self.root, "--exclusive", sleep="0")
        self.assertEqual(follower.wait(timeout=10), 0)
        self.assertFalse(self.ticket(older))

    def test_three_functional_runs_hold_three_slots_and_the_fourth_waits(self):
        procs = [start(self.root, sleep="3") for _ in range(3)]
        self.assertTrue(wait_for(lambda: all(os.path.isdir(self.slot(i)) for i in (1, 2, 3))))
        fourth = start(self.root, sleep="0")
        time.sleep(1)
        self.assertIsNone(fourth.poll(), "the fourth waits while three slots are held")
        for p in procs:
            self.assertEqual(p.wait(timeout=20), 0)
        self.assertEqual(fourth.wait(timeout=20), 0)
        self.assertFalse(any(os.path.exists(self.slot(i)) for i in (1, 2, 3)))

    def test_a_slot_of_a_dead_process_is_recovered(self):
        dead = subprocess.Popen([sys.executable, "-c", "pass"])
        dead.wait()
        os.mkdir(self.slot(1))
        with open(os.path.join(self.slot(1), "owner.json"), "w") as f:
            json.dump({"pid": dead.pid, "label": "gone", "start": time.time()}, f)
        p = start(self.root, "--slots", "1", sleep="0")
        self.assertEqual(p.wait(timeout=20), 0)

    def test_a_slot_of_a_live_process_is_kept(self):
        os.mkdir(self.slot(1))
        with open(os.path.join(self.slot(1), "owner.json"), "w") as f:
            json.dump({"pid": os.getpid(), "label": "me", "start": time.time()}, f)
        p = start(self.root, "--slots", "1", sleep="0")
        time.sleep(2.5)
        self.assertIsNone(p.poll(), "a live holder keeps its slot")
        p.terminate()
        p.wait(timeout=20)

    def test_an_exclusive_run_waits_for_every_slot_and_holds_the_old_lock(self):
        held = start(self.root, sleep="3")
        self.assertTrue(wait_for(lambda: os.path.isdir(self.slot(1))))
        exclusive = start(self.root, "--exclusive", sleep="3")
        time.sleep(1)
        later = start(self.root, sleep="0")
        # While the exclusive run waits it holds the gate, so the later functional run waits too.
        time.sleep(1)
        self.assertIsNone(later.poll())
        self.assertTrue(wait_for(lambda: os.path.isdir(os.path.join(self.root, "GUEST-LOCK")), 20))
        self.assertTrue(all(os.path.isdir(self.slot(i)) for i in (1, 2, 3)))
        for p in (held, exclusive, later):
            self.assertEqual(p.wait(timeout=30), 0)
        self.assertFalse(os.path.exists(os.path.join(self.root, "GUEST-LOCK")))

    def test_the_old_lock_of_the_protocol_stops_a_functional_run(self):
        os.mkdir(os.path.join(self.root, "GUEST-LOCK"))
        p = start(self.root, sleep="0")
        time.sleep(2.5)
        self.assertIsNone(p.poll(), "the old GUEST-LOCK is exclusive")
        os.rmdir(os.path.join(self.root, "GUEST-LOCK"))
        self.assertEqual(p.wait(timeout=20), 0)

    def test_no_guests_stops_a_start(self):
        open(os.path.join(self.root, "NO-GUESTS"), "w").close()
        p = start(self.root, sleep="0")
        time.sleep(2.5)
        self.assertIsNone(p.poll())
        os.unlink(os.path.join(self.root, "NO-GUESTS"))
        self.assertEqual(p.wait(timeout=20), 0)

    def test_a_hold_past_the_limit_warns_and_is_not_killed(self):
        p = start(self.root, "--limit", "0.02", sleep="3")
        out = p.communicate(timeout=30)[1]
        self.assertEqual(p.returncode, 0)
        self.assertIn("WARNING", out)

    def test_the_exit_code_of_the_command_is_the_exit_code_of_the_run(self):
        env = dict(os.environ, GUEST_SLOT_DIR=self.root)
        r = subprocess.run([sys.executable, TOOL, "run", "--", sys.executable, "-c", "raise SystemExit(7)"],
                           env=env, capture_output=True)
        self.assertEqual(r.returncode, 7)


if __name__ == "__main__":
    unittest.main()
