#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""The host tests of the policy of the window manager `desk` (ports/desk/policy.c):
what the manager does when a window is made or goes, a title changes, a key or the
pointer comes, and the time passes. ports/desk/policy_test.c runs every event and
compares the actions it queues; this script builds and runs it, and shows that the
tests catch faults, each planted in a changed copy of the source:

  - Super and Tab not skipping a hidden window;
  - a window dragged out of the screen at the right (the clamp too wide);
  - a drag computed from the place last asked for (two points in a batch overshoot);
  - a window dragged under the panel (the clamp has no panel);
  - SIGTERM sent after 4 s (the limit is 5);
  - the close button asking at the press (it asks at the release);
  - a window of the first revision given a frame;
  - a frame left behind when its window goes;
  - Super and Q asking the first window (the one with the focus is asked);
  - a click on the panel's cell not giving the focus back to the window;
  - the --spawn line parser (launch.c, launch_test.c): the bound on the fields (an argument
    too many wrote past argv) and the cut of an id, a path or the text;
  - a window asked for a size more than once in a period (the limit of the resize);
  - a size asked beyond the screen or beyond what the buffers hold (the clamp of the grip);
  - a window maximized without the move to the corner first, and restored with the move before
    the size (it would reach off the screen);
  - a frame that does not follow RESIZED, a restored window moved back before its frame has the
    size that goes with it (the pair would reach off the screen), and a maximized window that
    is still dragged;
  - a grip that works on a window whose buffers hold no more than its size (also with the
    lines of a page counted for a 640 point line, which takes a narrow window for one that grows);
  - a request to go back that is never forgotten, an answer taken for the one asked for (the
    size the window had when asked is the one to tell it from), and a window that never took
    the work area and is not moved back;
  - a minimized window that leaves the focus where it was, and a launcher that starts nothing;
  - the launch list's parser (launch.c): a comment taken for a program, a line with too many
    fields, an id or a path that is cut.

One real run of each: each gave a line "check failed" and exit code 1."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
PORT = HERE.parent / "ports" / "desk"
CC = shutil.which("clang") or shutil.which("cc") or "cc"


def build(port: Path, out: Path, test: str = "policy") -> Path:
    exe = out / f"{test}_test"
    sources = {"policy": ["policy.c"], "launch": ["launch.c"]}[test]
    subprocess.run([CC, "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", f"-I{port}",
                    str(port / f"{test}_test.c"), *[str(port / f) for f in sources],
                    "-o", str(exe)], check=True)
    return exe


def run(exe: Path) -> subprocess.CompletedProcess:
    return subprocess.run([str(exe)], capture_output=True, text=True)


def mutated(into: Path, name: str, old: str, new: str) -> Path:
    """A copy of the port directory with `old` replaced by `new` in `name`."""
    copy = into / "port"
    shutil.copytree(PORT, copy)
    text = (copy / name).read_text()
    assert text.count(old) == 1, f"{old!r} is not once in {name}"
    (copy / name).write_text(text.replace(old, new))
    return copy


class PolicyTests(unittest.TestCase):
    def test_the_policy_passes_its_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            done = run(build(PORT, Path(tmp)))
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertRegex(done.stdout, r"policy_test: \d+ checks passed")
        count = int(done.stdout.split()[1])
        self.assertGreater(count, 150)

    def planted(self, name: str, old: str, new: str, test: str = "policy") -> str:
        """The output of the test over a copy with the fault; it must fail."""
        with tempfile.TemporaryDirectory() as tmp:
            port = mutated(Path(tmp), name, old, new)
            done = run(build(port, Path(tmp), test))
        # A fault that writes past a buffer may stop the program by its stack
        # protector (a signal) before a check says so.
        self.assertNotEqual(done.returncode, 0, done.stdout)
        if done.returncode == 1:
            self.assertIn("check failed", done.stdout)
        return done.stdout

    def test_super_and_tab_that_do_not_skip_a_hidden_window_fail(self):
        self.planted("policy.c", "if (w->used && !w->hidden) {\n            if (w->id != p->focus)",
                     "if (w->used) {\n            if (w->id != p->focus)")

    def test_a_drag_with_no_clamp_fails(self):
        self.planted("policy.c", "    *x = clamp(*x, DESK_BORDER, p->screen_w - w - DESK_BORDER);\n",
                     "    *x = clamp(*x, DESK_BORDER, p->screen_w + w * 0 - w - DESK_BORDER + 1000);\n")

    def test_a_clamp_with_no_panel_fails(self):
        self.planted("policy.c", "clamp(*y, DESK_PANEL_H + DESK_BAR,", "clamp(*y, DESK_BAR,")

    def test_sigterm_after_four_seconds_fails(self):
        self.planted("policy.h", "#define DESK_CLOSE_MS 5000", "#define DESK_CLOSE_MS 4000")

    def test_the_close_on_the_press_fails(self):
        self.planted("policy.c", "        p->press.id = id;\n        p->press.zone = zone;\n",
                     "        p->press.id = id;\n        p->press.zone = zone;\n"
                     "        if (zone == DESK_ZONE_CLOSE) {\n            request_close(p, w);\n        }\n")

    def test_a_drag_from_the_place_last_asked_for_overshoots_and_fails(self):
        self.planted("policy.c", "int32_t nx = p->drag.base_x + (x - p->drag.grab_x);",
                     "int32_t nx = w->x + (x - p->drag.grab_x);")

    def test_a_frame_for_a_window_of_the_first_revision_fails(self):
        self.planted("policy.c", "return !legacy && w > 0", "return (legacy || legacy == 0) && w > 0")

    def test_a_frame_left_behind_fails(self):
        self.planted("policy.c", "    if (w->framed) {\n        act(p, DESK_ACT_UNFRAME, id, 0, 0);\n    }\n",
                     "")

    def test_super_and_q_that_ask_the_wrong_window_fail(self):
        self.planted("policy.c", "desk_win *w = p->focus == DESK_NO_WINDOW ? NULL : find(p, p->focus);\n        if (w) {\n            request_close",
                     "desk_win *w = p->win[0].used ? &p->win[0] : NULL;\n        if (w) {\n            request_close")

    def test_a_panel_click_that_gives_no_focus_fails(self):
        self.planted("policy.c", "    focus_to(p, w, 0);\n    act(p, DESK_ACT_FOCUS, w->id, 0, 0);\n}\n",
                     "    focus_to(p, w, 0);\n}\n")

    def test_a_size_asked_more_than_once_in_a_period_fails(self):
        self.planted("policy.c", "    if (w->asked_w != 0 && (uint32_t)(p->now_ms - w->asked_ms) < DESK_CONFIGURE_MS) {\n        return;\n    }\n",
                     "")

    def test_a_size_beyond_the_screen_fails(self):
        self.planted("policy.c", "nw = clamp(nw, DESK_MIN_W, most_w);", "nw = clamp(nw, DESK_MIN_W, 9999);")

    def test_a_size_beyond_the_buffers_fails(self):
        self.planted("policy.c", "        if (w->cap_w > 0 && w->cap_w < most_w) {\n            most_w = w->cap_w;\n        }\n",
                     "")

    def test_the_least_size_is_held(self):
        self.planted("policy.c", "nh = clamp(nh, DESK_MIN_H, most_h);", "nh = clamp(nh, 1, most_h);")

    def test_maximize_without_the_move_to_the_corner_fails(self):
        self.planted("policy.c", "    if (w->x != wx || w->y != wy) {\n        w->x = wx;", "    if (0) {\n        w->x = wx;")

    def test_restore_that_moves_before_the_size_fails(self):
        self.planted("policy.c", "        w->restore_ms = p->now_ms;\n        ask_size(p, w, w->rw, w->rh, 0);",
                     "        w->restore_ms = p->now_ms;\n        act(p, DESK_ACT_MOVE, id, w->rx, w->ry);\n        ask_size(p, w, w->rw, w->rh, 0);")

    def test_a_move_back_before_the_frame_has_its_size_fails(self):
        self.planted("policy.c", "    if (fw == ew && fh == eh) {\n        w->back_pending = 0;", "    if ((fw == ew && fh == eh) || 1) {\n        w->back_pending = 0;")

    def test_a_request_to_go_back_that_is_never_forgotten_fails(self):
        self.planted("policy.c", "if (w->restoring && (uint32_t)(p->now_ms - w->restore_ms) >= DESK_RESTORE_MS) {", "if (0) {")

    def test_an_answer_taken_for_the_one_asked_for_fails(self):
        self.planted("policy.c", "if (w != c->restore_from_w || h != c->restore_from_h) {", "if (1) {")

    def test_a_window_that_never_took_the_work_area_and_is_not_moved_back_fails(self):
        self.planted("policy.c", "        if (w->w == w->rw && w->h == w->rh) {", "        if (0) {")

    def test_a_narrow_window_taken_for_one_that_can_grow_fails(self):
        self.planted("policy.c", "(DESK_PAGE_BYTES - 1) / (4 * w->cap_w)", "(DESK_PAGE_BYTES - 1) / (4 * 640)")

    def test_a_frame_that_does_not_follow_resized_fails(self):
        self.planted("policy.c", "    if (c->framed) {\n        act(p, DESK_ACT_RESIZE_FRAME, id, w, h);\n    }\n", "")

    def test_a_maximized_window_that_is_dragged_fails(self):
        self.planted("policy.c", "(zone == DESK_ZONE_GRIP && desk_resizable(w))) &&\n            !w->maximized) {",
                     "(zone == DESK_ZONE_GRIP && desk_resizable(w))) &&\n            1) {")

    def test_a_grip_on_a_window_that_cannot_grow_fails(self):
        self.planted("policy.c", "return w->cap_w > w->w || w->cap_h - w->h > (DESK_PAGE_BYTES - 1) / (4 * w->cap_w);", "return w != NULL;")

    def test_buffers_rounded_up_to_a_page_taken_for_room_to_grow_fail(self):
        self.planted("policy.c", "w->cap_h - w->h > (DESK_PAGE_BYTES - 1) / (4 * w->cap_w)", "w->cap_h > w->h")

    def test_a_minimize_that_keeps_the_focus_fails(self):
        self.planted("policy.c", "        if (next) {\n            focus_to(p, next, 1);\n            panel_check(p);\n            return;\n        }\n",
                     "")

    def test_a_launcher_that_starts_nothing_fails(self):
        self.planted("policy.c", "        act(p, DESK_ACT_LAUNCH, 0, x / DESK_LAUNCH_W, 0);\n", "")

    def test_a_minimized_cell_that_does_not_bring_the_window_back_fails(self):
        self.planted("policy.c", "    if (w->hidden) {\n        desk_unminimize(p, w->id);\n        return;\n    }\n", "")

    def test_a_minimize_button_that_does_nothing_fails(self):
        self.planted("policy.c", "        case DESK_ZONE_MINIMIZE: desk_minimize(p, id); break;\n", "")

    def test_the_launch_list_passes_its_checks_with_comments_left_out(self):
        self.planted("launch.c", "    char *hash = strchr(to->text, '#');\n        if (hash) {\n            *hash = 0;\n        }\n".replace("    char", "        char", 1),
                     "", "launch")

    def test_the_launch_list_with_a_cut_id_fails(self):
        self.planted("launch.c", "strlen(fields[0]) > DESK_TEXT_MAX ||\n            strlen(fields[1])",
                     "strlen(fields[0]) > 1000 ||\n            strlen(fields[1])", "launch")

    def test_the_launch_list_taking_a_line_past_the_room_fails(self):
        self.planted("launch.c", "strlen(fields[1]) >= sizeof to->path || count >= max)", "strlen(fields[1]) >= sizeof to->path)", "launch")

    def test_the_spawn_line_parser_passes_its_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            done = run(build(PORT, Path(tmp), "launch"))
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertRegex(done.stdout, r"launch_test: \d+ checks passed")

    def test_a_spawn_line_with_one_argument_too_many_fails(self):
        # The bound that once let argv[10] be written.
        self.planted("launch.c", "if (count == DESK_SPAWN_ARGS + 2) {",
                     "if (count == DESK_SPAWN_ARGS + 3) {", "launch")

    def test_a_spawn_line_with_a_cut_application_id_fails(self):
        self.planted("launch.c", "count < 2 || strlen(fields[0]) > DESK_TEXT_MAX", "count < 2 || strlen(fields[0]) > 1000", "launch")

    def test_a_spawn_line_with_a_cut_path_fails(self):
        self.planted("launch.c", "strlen(fields[1]) >= sizeof out->path", "strlen(fields[1]) >= 1000", "launch")

    def test_a_spawn_line_with_a_cut_text_fails(self):
        self.planted("launch.c", "strlen(text) >= sizeof out->text", "strlen(text) >= 1000", "launch")


if __name__ == "__main__":
    unittest.main()
