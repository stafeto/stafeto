/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The host test of policy.c (tools/test_desk_port.py): every event of the
 * policy and every key, with the actions it queues compared as text. Prints
 * the number of checks that passed, or the line of the first that failed. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "policy.h"

static unsigned checks;

#define EXPECT(cond)                                                               \
    do {                                                                           \
        checks++;                                                                  \
        if (!(cond)) {                                                             \
            printf("policy_test: check failed at line %d: %s\n", __LINE__, #cond); \
            exit(1);                                                               \
        }                                                                          \
    } while (0)

/* The queued actions as one line: "KIND id a b;" with the fields the kind uses. */
static const char *drain(desk_policy *p)
{
    static char line[1024];
    char one[64];
    line[0] = 0;
    desk_action a;
    while (desk_next(p, &a)) {
        switch (a.kind) {
        case DESK_ACT_FOCUS: snprintf(one, sizeof one, "FOCUS %u;", a.id); break;
        case DESK_ACT_MOVE: snprintf(one, sizeof one, "MOVE %u %d %d;", a.id, a.a, a.b); break;
        case DESK_ACT_CLOSE: snprintf(one, sizeof one, "CLOSE %u;", a.id); break;
        case DESK_ACT_TERM: snprintf(one, sizeof one, "TERM %u;", a.id); break;
        case DESK_ACT_FRAME: snprintf(one, sizeof one, "FRAME %u;", a.id); break;
        case DESK_ACT_UNFRAME: snprintf(one, sizeof one, "UNFRAME %u;", a.id); break;
        case DESK_ACT_DRAW_FRAME: snprintf(one, sizeof one, "DRAWF %u;", a.id); break;
        case DESK_ACT_DRAW_PANEL: snprintf(one, sizeof one, "DRAWP;"); break;
        case DESK_ACT_PANEL_SHOWN: snprintf(one, sizeof one, "PANEL %d;", a.a); break;
        case DESK_ACT_QUIT: snprintf(one, sizeof one, "QUIT;"); break;
        case DESK_ACT_CONFIGURE:
            snprintf(one, sizeof one, "CONFIGURE %u %d %d %d;", a.id, a.a, a.b, a.c);
            break;
        case DESK_ACT_RESIZE_FRAME:
            snprintf(one, sizeof one, "RESIZEF %u %d %d;", a.id, a.a, a.b);
            break;
        case DESK_ACT_VISIBLE: snprintf(one, sizeof one, "VISIBLE %u %d;", a.id, a.a); break;
        case DESK_ACT_LAUNCH: snprintf(one, sizeof one, "LAUNCH %d;", a.a); break;
        default: snprintf(one, sizeof one, "?%d;", a.kind); break;
        }
        strcat(line, one);
    }
    return line;
}

static void actions_are(desk_policy *p, const char *want, int line)
{
    const char *got = drain(p);
    checks++;
    if (strcmp(got, want) != 0) {
        printf("policy_test: check failed at line %d: actions\n  got  %s\n  want %s\n", line, got, want);
#ifndef SOFT
        exit(1);
#endif
    }
}

#define ACTIONS(p, text) actions_are(p, text, __LINE__)

static void fresh(desk_policy *p)
{
    desk_init(p, 640, 400);
    desk_time(p, 1000);
}

/* A framed window of 200 by 120 at (60, 80), the id the number. */
static void make(desk_policy *p, uint32_t id, int32_t x, int32_t y)
{
    EXPECT(desk_created(p, id, x, y, 200, 120, 0) == 0);
    (void)drain(p);
}

static void key(desk_policy *p, uint16_t code, int32_t value)
{
    desk_key(p, code, value);
}

static void chord(desk_policy *p, uint16_t code)
{
    key(p, DESK_KEY_LEFTMETA, 1);
    key(p, code, 1);
    key(p, code, 0);
    key(p, DESK_KEY_LEFTMETA, 0);
}

static void geometry(void)
{
    int32_t fx, fy, fw, fh;
    desk_frame_rect(60, 80, 200, 120, &fx, &fy, &fw, &fh);
    EXPECT(fx == 56 && fy == 56 && fw == 208 && fh == 148);
    EXPECT(desk_zone(208, 148, 10, 10) == DESK_ZONE_TITLE);
    EXPECT(desk_zone(208, 148, 135, 10) == DESK_ZONE_TITLE);
    EXPECT(desk_zone(208, 148, 136, 10) == DESK_ZONE_MINIMIZE);
    EXPECT(desk_zone(208, 148, 159, 10) == DESK_ZONE_MINIMIZE);
    EXPECT(desk_zone(208, 148, 160, 10) == DESK_ZONE_MAXIMIZE);
    EXPECT(desk_zone(208, 148, 183, 10) == DESK_ZONE_MAXIMIZE);
    EXPECT(desk_zone(208, 148, 184, 0) == DESK_ZONE_CLOSE);
    EXPECT(desk_zone(208, 148, 207, 23) == DESK_ZONE_CLOSE);
    EXPECT(desk_zone(208, 148, 207, 24) == DESK_ZONE_NONE);
    EXPECT(desk_zone(208, 148, 208, 10) == DESK_ZONE_NONE);
    EXPECT(desk_zone(208, 148, -1, 10) == DESK_ZONE_NONE);
    /* The grip is the corner of the right and bottom edges, the part the client does not cover. */
    EXPECT(desk_zone(208, 148, 207, 147) == DESK_ZONE_GRIP);
    EXPECT(desk_zone(208, 148, 184, 147) == DESK_ZONE_GRIP);
    EXPECT(desk_zone(208, 148, 183, 147) == DESK_ZONE_NONE);
    EXPECT(desk_zone(208, 148, 207, 124) == DESK_ZONE_GRIP);
    EXPECT(desk_zone(208, 148, 207, 123) == DESK_ZONE_NONE);
    EXPECT(desk_zone(208, 148, 205, 140) == DESK_ZONE_GRIP);
    EXPECT(desk_zone(208, 148, 203, 140) == DESK_ZONE_NONE);
    EXPECT(desk_zone(208, 148, 203, 145) == DESK_ZONE_GRIP);
    EXPECT(desk_zone(208, 148, 203, 143) == DESK_ZONE_NONE);
    EXPECT(desk_zone(208, 148, 100, 100) == DESK_ZONE_NONE);
    desk_policy p;
    fresh(&p);
    /* The frame must fit below the panel: 632 by 372 is the biggest width and a
     * little less than the biggest height. */
    EXPECT(desk_frameable(&p, 0, 632, 348));
    EXPECT(!desk_frameable(&p, 0, 633, 100));
    EXPECT(!desk_frameable(&p, 0, 100, 349));
    EXPECT(!desk_frameable(&p, 1, 100, 100));
    EXPECT(!desk_frameable(&p, 0, 640, 400));
    EXPECT(!desk_frameable(&p, 0, 0, 100));
}

static void a_window_is_framed_and_gets_the_focus(void)
{
    desk_policy p;
    fresh(&p);
    EXPECT(desk_created(&p, 7, 60, 80, 200, 120, 0) == 0);
    ACTIONS(&p, "DRAWP;FRAME 7;FOCUS 7;");
    EXPECT(p.focus == 7 && desk_cells(&p) == 1);
    /* The second window: the first stops being the focus (its frame is drawn
     * again), the second is framed and takes it. */
    EXPECT(desk_created(&p, 9, 300, 105, 220, 140, 0) == 0);
    ACTIONS(&p, "DRAWF 7;DRAWP;FRAME 9;FOCUS 9;");
    EXPECT(p.focus == 9 && desk_cells(&p) == 2);
    /* The same window told twice is no new window. */
    EXPECT(desk_created(&p, 9, 300, 105, 220, 140, 0) == 0);
    ACTIONS(&p, "");
    EXPECT(desk_cells(&p) == 2);
}

static void a_window_whose_frame_would_not_fit_is_moved(void)
{
    desk_policy p;
    fresh(&p);
    /* At (0, 0) the frame would lie off the screen and under the panel. */
    EXPECT(desk_created(&p, 1, 0, 0, 200, 120, 0) == 0);
    ACTIONS(&p, "MOVE 1 4 48;DRAWP;FRAME 1;FOCUS 1;");
    EXPECT(desk_find(&p, 1)->x == 4 && desk_find(&p, 1)->y == 48);
    /* Too far right and down. */
    EXPECT(desk_created(&p, 2, 600, 390, 200, 120, 0) == 0);
    ACTIONS(&p, "MOVE 2 436 276;DRAWF 1;DRAWP;FRAME 2;FOCUS 2;");
}

static void windows_with_no_frame_and_the_panel(void)
{
    desk_policy p;
    fresh(&p);
    /* A window of the screen's size has no frame and hides the panel. */
    EXPECT(desk_created(&p, 1, 0, 0, 640, 400, 0) == 0);
    ACTIONS(&p, "DRAWP;PANEL 0;FOCUS 1;");
    EXPECT(!p.panel_shown);
    /* A framed window with the focus shows it again. */
    EXPECT(desk_created(&p, 2, 60, 80, 200, 120, 0) == 0);
    ACTIONS(&p, "DRAWP;PANEL 1;FRAME 2;FOCUS 2;");
    EXPECT(p.panel_shown);
    /* Going back to the big one (Super and Tab) hides it. */
    chord(&p, DESK_KEY_TAB);
    ACTIONS(&p, "DRAWF 2;DRAWP;PANEL 0;FOCUS 1;");
    /* A window of the first revision has no frame either and hides the panel
     * with the focus, however small. */
    desk_policy q;
    fresh(&q);
    EXPECT(desk_created(&q, 3, 100, 100, 100, 100, 1) == 0);
    ACTIONS(&q, "DRAWP;PANEL 0;FOCUS 3;");
    EXPECT(!desk_find(&q, 3)->framed);
    /* A window almost the screen's size but with a frame that does not fit has
     * none, and the panel stays (the window does not cover the screen). */
    desk_policy r;
    fresh(&r);
    EXPECT(desk_created(&r, 4, 4, 30, 632, 366, 0) == 0);
    ACTIONS(&r, "DRAWP;FOCUS 4;");
    EXPECT(r.panel_shown && !desk_find(&r, 4)->framed);
    /* A frame the program could not make: the window stays without one. */
    desk_policy s;
    fresh(&s);
    make(&s, 5, 60, 80);
    desk_frame_failed(&s, 5);
    ACTIONS(&s, "DRAWP;");
    EXPECT(!desk_find(&s, 5)->framed);
    /* No pointer event of a frame the window does not have. */
    desk_frame_button(&s, 5, 1, 10, 10);
    ACTIONS(&s, "");
}

static void there_is_room_for_sixteen_windows(void)
{
    desk_policy p;
    fresh(&p);
    for (uint32_t i = 1; i <= DESK_MAX_WINDOWS; i++) {
        EXPECT(desk_created(&p, i, 60, 80, 100, 100, 0) == 0);
    }
    (void)drain(&p);
    EXPECT(desk_created(&p, 99, 60, 80, 100, 100, 0) == -1);
    ACTIONS(&p, "");
    EXPECT(desk_cells(&p) == DESK_MAX_WINDOWS && desk_find(&p, 99) == NULL);
    desk_gone(&p, 3);
    (void)drain(&p);
    EXPECT(desk_created(&p, 99, 60, 80, 100, 100, 0) == 0);
}

static void a_title_redraws_the_frame_and_the_panel(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);
    make(&p, 2, 300, 105);
    desk_text(&p, 1, 1, "alpha");
    ACTIONS(&p, "DRAWF 1;DRAWP;");
    EXPECT(strcmp(desk_find(&p, 1)->title, "alpha") == 0);
    /* The same text again, the kind of the program (no title), a window that
     * is none and a text that is too long. */
    desk_text(&p, 1, 1, "alpha");
    desk_text(&p, 1, 2, "alpha-app");
    desk_text(&p, 77, 1, "x");
    desk_text(&p, 1, 3, "x");
    ACTIONS(&p, "");
    EXPECT(strcmp(desk_find(&p, 1)->app_id, "alpha-app") == 0);
    char big[200];
    memset(big, 'x', sizeof big - 1);
    big[sizeof big - 1] = 0;
    desk_text(&p, 2, 1, big);
    EXPECT(strlen(desk_find(&p, 2)->title) == DESK_TEXT_MAX);
}

static void the_focus_goes_to_the_window_that_had_it_last(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);
    make(&p, 2, 300, 105);
    make(&p, 3, 100, 230);
    /* Window 1 is clicked (the service gave it the focus), then 3 is: 3 had it
     * last, then 1. */
    desk_frame_button(&p, 1, 1, 50, 50);
    desk_frame_button(&p, 1, 0, 50, 50);
    (void)drain(&p);
    desk_gone(&p, 1);
    ACTIONS(&p, "UNFRAME 1;DRAWF 3;DRAWP;FOCUS 3;DRAWP;");
    EXPECT(p.focus == 3);
    /* A window that is not the focus goes: nothing is asked of the service. */
    desk_gone(&p, 2);
    ACTIONS(&p, "UNFRAME 2;DRAWP;");
    EXPECT(p.focus == 3);
    desk_gone(&p, 3);
    ACTIONS(&p, "UNFRAME 3;DRAWP;");
    EXPECT(p.focus == DESK_NO_WINDOW && desk_cells(&p) == 0);
    desk_gone(&p, 3);
    ACTIONS(&p, "");
}

static void super_and_tab_go_round(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);
    make(&p, 2, 300, 105);
    make(&p, 3, 100, 230);
    EXPECT(p.focus == 3);
    /* Forward, in the order the windows were made, round the end. */
    chord(&p, DESK_KEY_TAB);
    ACTIONS(&p, "DRAWF 3;DRAWF 1;DRAWP;FOCUS 1;");
    EXPECT(p.focus == 1);
    chord(&p, DESK_KEY_TAB);
    ACTIONS(&p, "DRAWF 1;DRAWF 2;DRAWP;FOCUS 2;");
    chord(&p, DESK_KEY_TAB);
    ACTIONS(&p, "DRAWF 2;DRAWF 3;DRAWP;FOCUS 3;");
    /* Backwards with Shift (pressed after Super, as the service has it). */
    key(&p, DESK_KEY_LEFTMETA, 1);
    key(&p, DESK_KEY_LEFTSHIFT, 1);
    key(&p, DESK_KEY_TAB, 1);
    key(&p, DESK_KEY_TAB, 0);
    key(&p, DESK_KEY_LEFTSHIFT, 0);
    key(&p, DESK_KEY_LEFTMETA, 0);
    ACTIONS(&p, "DRAWF 3;DRAWF 2;DRAWP;FOCUS 2;");
    /* The right Super and the right Shift too. */
    key(&p, DESK_KEY_RIGHTMETA, 1);
    key(&p, DESK_KEY_RIGHTSHIFT, 1);
    key(&p, DESK_KEY_TAB, 1);
    ACTIONS(&p, "DRAWF 2;DRAWF 1;DRAWP;FOCUS 1;");
    /* With Shift let go it goes forward again, with Super still held. */
    key(&p, DESK_KEY_RIGHTSHIFT, 0);
    key(&p, DESK_KEY_TAB, 1);
    ACTIONS(&p, "DRAWF 1;DRAWF 2;DRAWP;FOCUS 2;");
    key(&p, DESK_KEY_RIGHTMETA, 0);
    /* Backwards round the beginning. */
    key(&p, DESK_KEY_LEFTMETA, 1);
    key(&p, DESK_KEY_LEFTSHIFT, 1);
    key(&p, DESK_KEY_TAB, 1);
    (void)drain(&p);
    key(&p, DESK_KEY_TAB, 1);
    ACTIONS(&p, "DRAWF 1;DRAWF 3;DRAWP;FOCUS 3;");
    key(&p, DESK_KEY_LEFTSHIFT, 0);
    key(&p, DESK_KEY_LEFTMETA, 0);
    /* Tab with no Super is the window's: nothing here. Super alone too. */
    key(&p, DESK_KEY_TAB, 1);
    key(&p, DESK_KEY_LEFTMETA, 1);
    key(&p, DESK_KEY_LEFTMETA, 0);
    ACTIONS(&p, "");
    /* A release of Tab is no cycle. */
    key(&p, DESK_KEY_LEFTMETA, 1);
    key(&p, DESK_KEY_TAB, 0);
    key(&p, DESK_KEY_LEFTMETA, 0);
    ACTIONS(&p, "");
}

static void super_and_tab_skip_a_hidden_window(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);
    make(&p, 2, 300, 105);
    make(&p, 3, 100, 230);
    desk_set_hidden(&p, 1, 1);
    ACTIONS(&p, "DRAWP;");
    /* From 3 forward: 1 is hidden, so 2. */
    chord(&p, DESK_KEY_TAB);
    ACTIONS(&p, "DRAWF 3;DRAWF 2;DRAWP;FOCUS 2;");
    /* Backward from 2: 1 is hidden, so 3. */
    key(&p, DESK_KEY_LEFTMETA, 1);
    key(&p, DESK_KEY_LEFTSHIFT, 1);
    key(&p, DESK_KEY_TAB, 1);
    ACTIONS(&p, "DRAWF 2;DRAWF 3;DRAWP;FOCUS 3;");
    key(&p, DESK_KEY_LEFTSHIFT, 0);
    key(&p, DESK_KEY_LEFTMETA, 0);
    desk_set_hidden(&p, 1, 0);
    (void)drain(&p);
    chord(&p, DESK_KEY_TAB);
    ACTIONS(&p, "DRAWF 3;DRAWF 1;DRAWP;FOCUS 1;");
    /* One window with the focus and the rest hidden: nothing to go to. */
    desk_set_hidden(&p, 2, 1);
    desk_set_hidden(&p, 3, 1);
    (void)drain(&p);
    chord(&p, DESK_KEY_TAB);
    ACTIONS(&p, "");
    /* A hidden window does not take the focus when the focused one goes. */
    desk_gone(&p, 1);
    ACTIONS(&p, "UNFRAME 1;DRAWP;");
    EXPECT(p.focus == DESK_NO_WINDOW);
}

static void one_window_and_none_have_nowhere_to_go(void)
{
    desk_policy p;
    fresh(&p);
    chord(&p, DESK_KEY_TAB);
    ACTIONS(&p, "");
    make(&p, 1, 60, 80);
    chord(&p, DESK_KEY_TAB);
    ACTIONS(&p, "");
    /* No window has the focus (the panel's click went nowhere): Tab takes the
     * first, Shift and Tab the last. */
    desk_policy q;
    fresh(&q);
    make(&q, 1, 60, 80);
    make(&q, 2, 300, 105);
    desk_gone(&q, 2);
    desk_gone(&q, 1);
    (void)drain(&q);
    EXPECT(q.focus == DESK_NO_WINDOW);
}

static void super_and_q_ask_the_focused_window_to_close(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);
    make(&p, 2, 300, 105);
    chord(&p, DESK_KEY_Q);
    ACTIONS(&p, "CLOSE 2;");
    /* Q alone is the window's. */
    key(&p, DESK_KEY_Q, 1);
    ACTIONS(&p, "");
    /* With no window nothing happens. */
    desk_policy q;
    fresh(&q);
    chord(&q, DESK_KEY_Q);
    ACTIONS(&q, "");
}

static void a_window_that_does_not_close_gets_sigterm_after_five_seconds(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);
    make(&p, 2, 300, 105);
    EXPECT(desk_next_deadline(&p) == -1);
    desk_time(&p, 2000);
    chord(&p, DESK_KEY_Q);
    ACTIONS(&p, "CLOSE 2;");
    EXPECT(desk_next_deadline(&p) == DESK_CLOSE_MS);
    desk_time(&p, 2000 + 4999);
    desk_tick(&p);
    ACTIONS(&p, "");
    EXPECT(desk_next_deadline(&p) == 1);
    /* Asking again does not start the five seconds over. */
    chord(&p, DESK_KEY_Q);
    ACTIONS(&p, "CLOSE 2;");
    EXPECT(desk_next_deadline(&p) == 1);
    desk_time(&p, 2000 + 5000);
    desk_tick(&p);
    ACTIONS(&p, "TERM 2;");
    EXPECT(desk_next_deadline(&p) == -1);
    /* SIGTERM is sent once. */
    desk_time(&p, 2000 + 9000);
    desk_tick(&p);
    ACTIONS(&p, "");
    /* A window that closes in time is not sent one: it is gone. */
    desk_policy q;
    fresh(&q);
    make(&q, 1, 60, 80);
    desk_time(&q, 5000);
    chord(&q, DESK_KEY_Q);
    (void)drain(&q);
    desk_gone(&q, 1);
    (void)drain(&q);
    desk_time(&q, 20000);
    desk_tick(&q);
    ACTIONS(&q, "");
    EXPECT(desk_next_deadline(&q) == -1);
    /* The clock may wrap: the time since the ask is the unsigned difference. */
    desk_policy r;
    fresh(&r);
    make(&r, 1, 60, 80);
    desk_time(&r, 0xFFFFFFF0u);
    chord(&r, DESK_KEY_Q);
    (void)drain(&r);
    desk_time(&r, 4974u);   /* 4990 ms after the ask, the clock having wrapped */
    desk_tick(&r);
    ACTIONS(&r, "");
    desk_time(&r, 4984u);
    desk_tick(&r);
    ACTIONS(&r, "TERM 1;");
}

static void super_and_escape_end_the_manager(void)
{
    desk_policy p;
    fresh(&p);
    chord(&p, DESK_KEY_ESC);
    ACTIONS(&p, "QUIT;");
    key(&p, DESK_KEY_ESC, 1);
    ACTIONS(&p, "");
}

static void the_close_button_asks_when_pressed_and_let_go_on_it(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);       /* the frame is 208 wide: the button is x 184 to 207 */
    desk_frame_button(&p, 1, 1, 190, 10);
    desk_frame_button(&p, 1, 0, 190, 10);
    ACTIONS(&p, "CLOSE 1;");
    /* Pressed on it and let go elsewhere on the frame: no close. */
    desk_policy q;
    fresh(&q);
    make(&q, 1, 60, 80);
    desk_frame_button(&q, 1, 1, 190, 10);
    desk_frame_button(&q, 1, 0, 100, 10);
    ACTIONS(&q, "");
    /* Pressed on the bar and let go on the button: no close. */
    desk_frame_button(&q, 1, 1, 100, 10);
    desk_frame_button(&q, 1, 0, 190, 10);
    ACTIONS(&q, "");
    /* The edges of the button. */
    desk_frame_button(&q, 1, 1, 184, 0);
    desk_frame_button(&q, 1, 0, 207, 23);
    ACTIONS(&q, "CLOSE 1;");
    desk_frame_button(&q, 1, 1, 183, 0);
    desk_frame_button(&q, 1, 0, 183, 0);
    ACTIONS(&q, "");
    /* A release that was never pressed. */
    desk_frame_button(&q, 1, 0, 190, 10);
    ACTIONS(&q, "");
}

static void the_title_bar_drags_the_window(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);       /* the frame at (56, 56) */
    make(&p, 2, 300, 105);
    desk_frame_button(&p, 1, 1, 94, 19);   /* the press on the bar of 1: it has the focus */
    ACTIONS(&p, "DRAWF 2;DRAWF 1;DRAWP;");
    EXPECT(p.focus == 1 && p.drag.active);
    /* The pointer moves by (+50, +50) of the screen: the frame has not moved yet. */
    desk_frame_move(&p, 1, 144, 69);
    ACTIONS(&p, "MOVE 1 110 130;");
    EXPECT(desk_find(&p, 1)->x == 110 && desk_find(&p, 1)->y == 130);
    /* A second point of the pointer waiting in the same batch is in the frame
     * where it was (the service lists the new place only at the next turn), so
     * the window goes where the pointer is and no further (it once went by the
     * first distance and the second). */
    desk_frame_move(&p, 1, 154, 79);
    ACTIONS(&p, "MOVE 1 120 140;");
    /* The next turn: the service lists the window at its new place, and the
     * point of the pointer in the frame is the grab point, so no move. */
    desk_sync(&p, 1, 120, 140, 200, 120, 1);
    (void)drain(&p);
    desk_frame_move(&p, 1, 94, 19);
    ACTIONS(&p, "");
    /* Past the left edge and the top: the frame stays inside, below the panel. */
    desk_frame_move(&p, 1, -500, -500);
    ACTIONS(&p, "MOVE 1 4 48;");
    desk_sync(&p, 1, 4, 48, 200, 120, 1);
    (void)drain(&p);
    /* Past the right edge and the bottom: x is 640 - 200 - 4, y is 400 - 120 - 4. */
    desk_frame_move(&p, 1, 900, 900);
    ACTIONS(&p, "MOVE 1 436 276;");
    desk_frame_button(&p, 1, 0, 94, 19);
    ACTIONS(&p, "");
    EXPECT(!p.drag.active);
    /* After the release a move drags nothing. */
    desk_frame_move(&p, 1, 0, 0);
    ACTIONS(&p, "");
    /* A press on the body of the frame (or its edge) drags nothing. */
    desk_frame_button(&p, 1, 1, 100, 60);
    EXPECT(!p.drag.active);
    desk_frame_button(&p, 1, 0, 100, 60);
    (void)drain(&p);
    /* A move of another window's frame is no drag of this one. */
    desk_frame_button(&p, 2, 1, 50, 10);
    (void)drain(&p);
    desk_frame_move(&p, 1, 0, 0);
    ACTIONS(&p, "");
    /* The window going ends the drag. */
    desk_gone(&p, 2);
    (void)drain(&p);
    EXPECT(!p.drag.active);
}

static void the_panel_gives_the_focus_to_the_cell_clicked(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);
    make(&p, 2, 300, 105);
    make(&p, 3, 100, 230);
    EXPECT(desk_cells(&p) == 3 && desk_cell_width(&p) == 160);
    EXPECT(desk_cell(&p, 0)->id == 1 && desk_cell(&p, 2)->id == 3 && desk_cell(&p, 3) == NULL);
    desk_panel_button(&p, 1, 10, 10);
    ACTIONS(&p, "DRAWF 3;DRAWF 1;DRAWP;FOCUS 1;");
    /* The same window again: the service gave the focus to the panel, so it
     * is given back. */
    desk_panel_button(&p, 1, 150, 12);
    ACTIONS(&p, "FOCUS 1;");
    desk_panel_button(&p, 1, 160, 0);
    ACTIONS(&p, "DRAWF 1;DRAWF 2;DRAWP;FOCUS 2;");
    desk_panel_button(&p, 1, 479, 23);
    ACTIONS(&p, "DRAWF 2;DRAWF 3;DRAWP;FOCUS 3;");
    /* Past the cells, the focus goes back to the window that had it. */
    desk_panel_button(&p, 1, 480, 10);
    ACTIONS(&p, "FOCUS 3;");
    /* The release, a point below the panel and a point off it are nothing. */
    desk_panel_button(&p, 0, 10, 10);
    desk_panel_button(&p, 1, 10, 24);
    desk_panel_button(&p, 1, -1, 10);
    ACTIONS(&p, "");
    /* The cells narrow with many windows and stay 160 wide with few. */
    desk_policy q;
    fresh(&q);
    for (uint32_t i = 1; i <= 5; i++) {
        make(&q, i, 60, 80);
    }
    EXPECT(desk_cell_width(&q) == 113);   /* the clock at the right end takes 72 of the 640 */
    desk_panel_button(&q, 1, 113 * 3 + 1, 5);
    ACTIONS(&q, "DRAWF 5;DRAWF 4;DRAWP;FOCUS 4;");
    desk_policy r;
    fresh(&r);
    make(&r, 1, 60, 80);
    EXPECT(desk_cell_width(&r) == 160);
    desk_policy s;
    fresh(&s);
    EXPECT(desk_cells(&s) == 0 && desk_cell_width(&s) == DESK_CELL_MAX);
    desk_panel_button(&s, 1, 10, 10);
    ACTIONS(&s, "");
}

static void the_list_of_the_service_moves_the_model(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);
    make(&p, 2, 300, 105);
    desk_sync(&p, 1, 70, 90, 200, 120, 1);
    ACTIONS(&p, "DRAWF 2;DRAWF 1;DRAWP;");
    EXPECT(p.focus == 1 && desk_find(&p, 1)->x == 70 && desk_find(&p, 1)->y == 90);
    /* A window with no focus flag changes nothing of the focus (the panel
     * holds it for a moment after a click). */
    desk_sync(&p, 2, 300, 105, 220, 140, 0);
    ACTIONS(&p, "");
    EXPECT(p.focus == 1);
    desk_sync(&p, 99, 0, 0, 1, 1, 1);
    ACTIONS(&p, "");
}

/* A window whose buffers hold the whole screen: it can be resized and maximized. */
static void make_resizable(desk_policy *p, uint32_t id, int32_t x, int32_t y)
{
    make(p, id, x, y);
    desk_set_capacity(p, id, 640, 400);
}

static void the_grip_drags_the_size_and_asks_once_in_a_period(void)
{
    desk_policy p;
    fresh(&p);
    make_resizable(&p, 1, 60, 80);
    /* The window's frame is 208 by 148 at (56, 56): the grip is at its bottom right corner. */
    desk_frame_button(&p, 1, 1, 207, 147);
    (void)drain(&p);
    EXPECT(p.drag.active && p.drag.resize);
    /* The first move asks at once: the size is the one at the press and the pointer's distance. */
    desk_frame_move(&p, 1, 217, 157);
    ACTIONS(&p, "CONFIGURE 1 210 130 0;");
    /* More moves in the same period ask nothing; the latest is kept for the period's end. */
    desk_time(&p, 1005);
    desk_frame_move(&p, 1, 227, 167);
    desk_frame_move(&p, 1, 237, 177);
    desk_frame_move(&p, 1, 247, 187);
    ACTIONS(&p, "");
    EXPECT(desk_next_deadline(&p) == DESK_CONFIGURE_MS - 5);
    desk_tick(&p);
    ACTIONS(&p, "");
    desk_time(&p, 1000 + DESK_CONFIGURE_MS - 1);
    desk_tick(&p);
    ACTIONS(&p, "");
    desk_time(&p, 1000 + DESK_CONFIGURE_MS);
    desk_tick(&p);
    ACTIONS(&p, "CONFIGURE 1 240 160 0;");
    EXPECT(desk_next_deadline(&p) == -1);
    desk_tick(&p);
    ACTIONS(&p, "");
    /* A move that asks the size already asked for asks nothing. */
    desk_time(&p, 1100);
    desk_frame_move(&p, 1, 247, 187);
    ACTIONS(&p, "");
    /* After a quiet period the next move asks at once. */
    desk_frame_move(&p, 1, 267, 207);
    ACTIONS(&p, "CONFIGURE 1 260 180 0;");
    desk_frame_button(&p, 1, 0, 267, 207);
    EXPECT(!p.drag.active);
    desk_frame_move(&p, 1, 300, 300);
    ACTIONS(&p, "");
}

static void the_size_is_held_to_the_screen_the_buffers_and_the_least(void)
{
    desk_policy p;
    fresh(&p);
    make_resizable(&p, 1, 60, 80);
    desk_frame_button(&p, 1, 1, 207, 147);
    (void)drain(&p);
    /* The right and bottom edges stay inside the screen with the edge of the frame. */
    desk_frame_move(&p, 1, 1000, 1000);
    ACTIONS(&p, "CONFIGURE 1 576 316 0;");
    desk_time(&p, 2000);
    /* And the window is no smaller than the least. */
    desk_frame_move(&p, 1, -500, -500);
    ACTIONS(&p, "CONFIGURE 1 64 32 0;");
    /* The buffers hold less than the screen: the most is what they hold. */
    desk_frame_button(&p, 1, 0, 0, 0);
    desk_set_capacity(&p, 1, 300, 220);
    desk_sync(&p, 1, 60, 80, 64, 32, 1);
    (void)drain(&p);
    desk_frame_button(&p, 1, 1, 71, 59);
    desk_time(&p, 3000);
    desk_frame_move(&p, 1, 1000, 1000);
    ACTIONS(&p, "CONFIGURE 1 300 220 0;");
}

static void a_window_with_buffers_of_its_size_is_not_resized(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);
    /* No capacity is known yet. */
    desk_frame_button(&p, 1, 1, 207, 147);
    EXPECT(!p.drag.active);
    desk_frame_button(&p, 1, 0, 207, 147);
    /* The buffers hold what the window has: nothing to grow into. The service rounds the lines
     * of a buffer up to a page, so a few lines more are the window's own too. */
    desk_set_capacity(&p, 1, 200, 120);
    desk_frame_button(&p, 1, 1, 207, 147);
    EXPECT(!p.drag.active);
    desk_frame_button(&p, 1, 0, 207, 147);
    /* A line is 800 bytes of 200 points: a page holds 5 lines more at most. */
    desk_set_capacity(&p, 1, 200, 120 + 5);
    EXPECT(!desk_resizable(desk_find(&p, 1)));
    desk_frame_button(&p, 1, 1, 207, 147);
    EXPECT(!p.drag.active);
    desk_frame_button(&p, 1, 0, 207, 147);
    desk_set_capacity(&p, 1, 201, 120);
    EXPECT(desk_resizable(desk_find(&p, 1)));
    desk_set_capacity(&p, 1, 200, 120 + 6);
    EXPECT(desk_resizable(desk_find(&p, 1)));
    /* A narrow window: 20 points are 80 bytes a line, a page holds 51 lines more. */
    desk_win narrow = *desk_find(&p, 1);
    narrow.w = 20;
    narrow.cap_w = 20;
    narrow.cap_h = narrow.h + 51;
    EXPECT(!desk_resizable(&narrow));
    narrow.cap_h = narrow.h + 52;
    EXPECT(desk_resizable(&narrow));
    desk_set_capacity(&p, 1, 200, 120);
    (void)drain(&p);
    /* A press at the same place with room: the corner is grabbed. */
    desk_set_capacity(&p, 1, 640, 400);
    desk_frame_button(&p, 1, 1, 207, 147);
    EXPECT(p.drag.active && p.drag.resize);
}

static void a_frame_follows_the_size_the_window_took(void)
{
    desk_policy p;
    fresh(&p);
    make_resizable(&p, 1, 60, 80);
    make(&p, 2, 300, 105);
    /* The frame does not change when the size is asked for, only when the window has it. */
    desk_frame_button(&p, 1, 1, 207, 147);
    desk_frame_move(&p, 1, 227, 167);
    (void)drain(&p);
    desk_resized(&p, 1, 216, 136);
    ACTIONS(&p, "RESIZEF 1 216 136;");
    EXPECT(desk_find(&p, 1)->w == 216 && desk_find(&p, 1)->h == 136);
    /* A window with no frame has nothing to follow. */
    desk_frame_failed(&p, 2);
    (void)drain(&p);
    desk_resized(&p, 2, 100, 100);
    ACTIONS(&p, "");
    desk_resized(&p, 99, 100, 100);
    ACTIONS(&p, "");
}

static void maximize_moves_to_the_corner_then_fills_the_work_area_and_restore_goes_back(void)
{
    desk_policy p;
    fresh(&p);
    make_resizable(&p, 1, 60, 80);
    int32_t wx, wy, ww, wh;
    desk_work_area(&p, &wx, &wy, &ww, &wh);
    EXPECT(wx == 4 && wy == 48 && ww == 632 && wh == 348);
    /* The button is let go on the maximize button: 20 points from the right end of the bar. */
    desk_frame_button(&p, 1, 1, 170, 10);
    (void)drain(&p);
    desk_frame_button(&p, 1, 0, 170, 10);
    ACTIONS(&p, "MOVE 1 4 48;CONFIGURE 1 632 348 1;");
    EXPECT(desk_find(&p, 1)->maximized);
    /* The window has the size: the frame follows, and no move back. */
    desk_resized(&p, 1, 632, 348);
    ACTIONS(&p, "RESIZEF 1 632 348;");
    /* A maximized window is not dragged by its title or its grip. */
    desk_sync(&p, 1, 4, 48, 632, 348, 1);
    desk_frame_button(&p, 1, 1, 100, 10);
    EXPECT(!p.drag.active);
    desk_frame_button(&p, 1, 0, 100, 10);
    desk_frame_button(&p, 1, 1, 635, 375);
    EXPECT(!p.drag.active);
    desk_frame_button(&p, 1, 0, 635, 375);
    (void)drain(&p);
    /* The button again: the size it had is asked, and it is moved back when it has it and its
     * frame has the size that goes with it. */
    desk_time(&p, 2000);
    desk_frame_button(&p, 1, 1, 600, 10);
    (void)drain(&p);
    desk_frame_button(&p, 1, 0, 600, 10);
    ACTIONS(&p, "CONFIGURE 1 200 120 0;");
    EXPECT(desk_find(&p, 1)->restoring);
    desk_toggle_maximized(&p, 1);   /* while it is on its way: nothing */
    desk_resized(&p, 1, 200, 120);
    ACTIONS(&p, "RESIZEF 1 200 120;");
    EXPECT(desk_find(&p, 1)->maximized && !desk_find(&p, 1)->restoring);
    /* The frame is still the maximized one: no move yet (it would reach off the screen). */
    desk_frame_size(&p, 1, 640, 376);
    ACTIONS(&p, "");
    desk_toggle_maximized(&p, 1);
    ACTIONS(&p, "");
    desk_frame_size(&p, 1, 208, 148);
    ACTIONS(&p, "MOVE 1 60 80;");
    EXPECT(!desk_find(&p, 1)->maximized && !desk_find(&p, 1)->back_pending);
    desk_frame_size(&p, 1, 208, 148);
    ACTIONS(&p, "");
}

static void a_restore_is_not_taken_for_the_maximized_size_coming_late(void)
{
    desk_policy p;
    fresh(&p);
    make_resizable(&p, 1, 60, 80);
    desk_toggle_maximized(&p, 1);
    desk_resized(&p, 1, 632, 348);
    (void)drain(&p);
    desk_time(&p, 2000);
    desk_toggle_maximized(&p, 1);
    ACTIONS(&p, "CONFIGURE 1 200 120 0;");
    /* The window took the maximized size after it was asked to go back. */
    desk_resized(&p, 1, 632, 348);
    ACTIONS(&p, "RESIZEF 1 632 348;");
    EXPECT(desk_find(&p, 1)->restoring);
    desk_resized(&p, 1, 200, 120);
    ACTIONS(&p, "RESIZEF 1 200 120;");
    desk_frame_size(&p, 1, 208, 148);
    ACTIONS(&p, "MOVE 1 60 80;");
}

static void maximize_needs_buffers_for_the_work_area_and_a_frame(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);
    desk_toggle_maximized(&p, 1);   /* no capacity known */
    ACTIONS(&p, "");
    desk_set_capacity(&p, 1, 631, 400);
    desk_toggle_maximized(&p, 1);
    ACTIONS(&p, "");
    desk_set_capacity(&p, 1, 632, 347);
    desk_toggle_maximized(&p, 1);
    ACTIONS(&p, "");
    EXPECT(!desk_find(&p, 1)->maximized);
    /* A window with no frame, a window that is hidden, and one that is not there. */
    desk_set_capacity(&p, 1, 640, 400);
    desk_minimize(&p, 1);
    (void)drain(&p);
    desk_toggle_maximized(&p, 1);
    ACTIONS(&p, "");
    desk_toggle_maximized(&p, 77);
    ACTIONS(&p, "");
    make(&p, 2, 100, 100);
    desk_set_capacity(&p, 2, 640, 400);
    desk_frame_failed(&p, 2);
    (void)drain(&p);
    desk_toggle_maximized(&p, 2);
    ACTIONS(&p, "");
}

static void a_maximized_window_already_in_the_corner_is_not_moved(void)
{
    desk_policy p;
    fresh(&p);
    EXPECT(desk_created(&p, 1, 4, 48, 200, 120, 0) == 0);
    desk_set_capacity(&p, 1, 640, 400);
    (void)drain(&p);
    desk_toggle_maximized(&p, 1);
    ACTIONS(&p, "CONFIGURE 1 632 348 1;");
}

static void minimize_hides_the_window_and_the_focus_goes_back_and_the_panel_brings_it_back(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);
    make(&p, 2, 300, 105);
    make(&p, 3, 100, 230);
    /* The minimize button: 44 points from the right end of the bar of window 3 (frame 188 wide). */
    desk_frame_button(&p, 3, 1, 144, 10);
    (void)drain(&p);
    desk_frame_button(&p, 3, 0, 144, 10);
    ACTIONS(&p, "VISIBLE 3 0;DRAWF 2;DRAWP;FOCUS 2;");
    EXPECT(p.focus == 2 && desk_find(&p, 3)->hidden);
    /* Super and Tab skip it. */
    chord(&p, DESK_KEY_TAB);
    (void)drain(&p);
    EXPECT(p.focus == 1);
    chord(&p, DESK_KEY_TAB);
    (void)drain(&p);
    EXPECT(p.focus == 2);
    /* The panel's third cell brings it back with the focus. */
    desk_panel_button(&p, 1, 340, 10);
    ACTIONS(&p, "VISIBLE 3 1;DRAWF 2;DRAWF 3;DRAWP;FOCUS 3;");
    EXPECT(p.focus == 3 && !desk_find(&p, 3)->hidden);
    /* Let go outside the button: nothing is minimized. */
    desk_frame_button(&p, 3, 1, 144, 10);
    desk_frame_button(&p, 3, 0, 100, 10);
    ACTIONS(&p, "");
    EXPECT(!desk_find(&p, 3)->hidden);
}

static void minimizing_a_window_without_the_focus_leaves_the_focus_and_the_last_window_leaves_none(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);
    make(&p, 2, 300, 105);
    desk_minimize(&p, 1);
    ACTIONS(&p, "VISIBLE 1 0;DRAWP;");
    EXPECT(p.focus == 2);
    desk_minimize(&p, 1);   /* again: nothing */
    ACTIONS(&p, "");
    desk_minimize(&p, 2);
    ACTIONS(&p, "VISIBLE 2 0;DRAWP;");
    EXPECT(p.focus == DESK_NO_WINDOW);
    /* The panel's click on a cell with the window hidden brings it back. */
    desk_panel_button(&p, 1, 10, 10);
    ACTIONS(&p, "VISIBLE 1 1;DRAWF 1;DRAWP;FOCUS 1;");
    desk_unminimize(&p, 1);
    ACTIONS(&p, "");
}

static void a_minimized_window_that_was_dragged_ends_the_drag(void)
{
    desk_policy p;
    fresh(&p);
    make(&p, 1, 60, 80);
    desk_frame_button(&p, 1, 1, 10, 10);
    EXPECT(p.drag.active);
    desk_minimize(&p, 1);
    EXPECT(!p.drag.active);
}

static void the_launchers_start_programs_and_give_the_focus_back(void)
{
    desk_policy p;
    fresh(&p);
    desk_set_launchers(&p, 3);
    make(&p, 1, 60, 80);
    make(&p, 2, 300, 105);
    EXPECT(desk_cells_x(&p) == 192);
    /* 640 less the launchers (192) and the clock (72) is 376: two cells of 160. */
    EXPECT(desk_cell_width(&p) == 160);
    desk_panel_button(&p, 1, 5, 5);
    ACTIONS(&p, "LAUNCH 0;FOCUS 2;");
    desk_panel_button(&p, 1, 128, 5);
    ACTIONS(&p, "LAUNCH 2;FOCUS 2;");
    desk_panel_button(&p, 1, 191, 23);
    ACTIONS(&p, "LAUNCH 2;FOCUS 2;");
    /* The cells begin after the launchers. */
    desk_panel_button(&p, 1, 192, 5);
    ACTIONS(&p, "DRAWF 2;DRAWF 1;DRAWP;FOCUS 1;");
    desk_panel_button(&p, 1, 192 + 160, 5);
    ACTIONS(&p, "DRAWF 1;DRAWF 2;DRAWP;FOCUS 2;");
    /* The clock's end and the gap between the cells and the clock give the focus back. */
    desk_panel_button(&p, 1, 600, 5);
    ACTIONS(&p, "FOCUS 2;");
    /* With no window nothing has the focus to give back. */
    desk_policy q;
    fresh(&q);
    desk_set_launchers(&q, 2);
    desk_panel_button(&q, 1, 70, 5);
    ACTIONS(&q, "LAUNCH 1;");
    desk_set_launchers(&q, 100);
    EXPECT(q.launch_count == DESK_LAUNCH_MAX);
}

static void a_window_that_ignores_the_request_to_go_back_stays_maximized_and_asks_again(void)
{
    desk_policy p;
    fresh(&p);
    make_resizable(&p, 1, 60, 80);
    desk_toggle_maximized(&p, 1);
    desk_resized(&p, 1, 632, 348);
    (void)drain(&p);
    desk_time(&p, 2000);
    desk_toggle_maximized(&p, 1);
    ACTIONS(&p, "CONFIGURE 1 200 120 0;");
    EXPECT(desk_find(&p, 1)->restoring);
    EXPECT(desk_next_deadline(&p) == DESK_RESTORE_MS);
    /* No answer: after the time the request is forgotten, the window is still maximized. */
    desk_time(&p, 2000 + DESK_RESTORE_MS - 1);
    desk_tick(&p);
    EXPECT(desk_find(&p, 1)->restoring);
    desk_time(&p, 2000 + DESK_RESTORE_MS);
    desk_tick(&p);
    ACTIONS(&p, "");
    EXPECT(!desk_find(&p, 1)->restoring && desk_find(&p, 1)->maximized);
    EXPECT(desk_next_deadline(&p) == -1);
    /* The button asks again (a size asked twice in a row is sent again: the first is forgotten). */
    desk_toggle_maximized(&p, 1);
    ACTIONS(&p, "CONFIGURE 1 200 120 0;");
    EXPECT(desk_find(&p, 1)->restoring);
    /* The answer that came late is the answer all the same. */
    desk_tick(&p);
    desk_resized(&p, 1, 200, 120);
    ACTIONS(&p, "RESIZEF 1 200 120;");
    EXPECT(desk_find(&p, 1)->back_pending);
}

static void a_client_that_rounds_its_size_goes_back_whatever_it_answers(void)
{
    desk_policy p;
    fresh(&p);
    make_resizable(&p, 1, 60, 80);
    desk_toggle_maximized(&p, 1);
    /* Asked for 632 by 348, the client took 632 by 344. */
    desk_resized(&p, 1, 632, 344);
    (void)drain(&p);
    desk_time(&p, 2000);
    desk_toggle_maximized(&p, 1);
    ACTIONS(&p, "CONFIGURE 1 200 120 0;");
    /* The answer that was asked is not the work area's: any other size than the one it had
     * is the answer. */
    desk_resized(&p, 1, 200, 120);
    ACTIONS(&p, "RESIZEF 1 200 120;");
    EXPECT(desk_find(&p, 1)->back_pending);
    desk_frame_size(&p, 1, 208, 148);
    ACTIONS(&p, "MOVE 1 60 80;");
}

static void a_window_that_never_took_the_work_area_goes_back_to_its_place_at_once(void)
{
    desk_policy p;
    fresh(&p);
    make_resizable(&p, 1, 60, 80);
    desk_toggle_maximized(&p, 1);
    ACTIONS(&p, "MOVE 1 4 48;CONFIGURE 1 632 348 1;");
    /* It ignored the request: the size is the old one, the place is the corner's. */
    desk_time(&p, 2000);
    desk_toggle_maximized(&p, 1);
    ACTIONS(&p, "");
    EXPECT(!desk_find(&p, 1)->restoring && desk_find(&p, 1)->back_pending);
    desk_frame_size(&p, 1, 208, 148);
    ACTIONS(&p, "MOVE 1 60 80;");
}

int main(void)
{
    geometry();
    a_window_is_framed_and_gets_the_focus();
    a_window_whose_frame_would_not_fit_is_moved();
    windows_with_no_frame_and_the_panel();
    there_is_room_for_sixteen_windows();
    a_title_redraws_the_frame_and_the_panel();
    the_focus_goes_to_the_window_that_had_it_last();
    super_and_tab_go_round();
    super_and_tab_skip_a_hidden_window();
    one_window_and_none_have_nowhere_to_go();
    super_and_q_ask_the_focused_window_to_close();
    a_window_that_does_not_close_gets_sigterm_after_five_seconds();
    super_and_escape_end_the_manager();
    the_close_button_asks_when_pressed_and_let_go_on_it();
    the_title_bar_drags_the_window();
    the_panel_gives_the_focus_to_the_cell_clicked();
    the_list_of_the_service_moves_the_model();
    the_grip_drags_the_size_and_asks_once_in_a_period();
    the_size_is_held_to_the_screen_the_buffers_and_the_least();
    a_window_with_buffers_of_its_size_is_not_resized();
    a_frame_follows_the_size_the_window_took();
    maximize_moves_to_the_corner_then_fills_the_work_area_and_restore_goes_back();
    a_restore_is_not_taken_for_the_maximized_size_coming_late();
    maximize_needs_buffers_for_the_work_area_and_a_frame();
    a_maximized_window_already_in_the_corner_is_not_moved();
    minimize_hides_the_window_and_the_focus_goes_back_and_the_panel_brings_it_back();
    minimizing_a_window_without_the_focus_leaves_the_focus_and_the_last_window_leaves_none();
    a_minimized_window_that_was_dragged_ends_the_drag();
    the_launchers_start_programs_and_give_the_focus_back();
    a_window_that_ignores_the_request_to_go_back_stays_maximized_and_asks_again();
    a_client_that_rounds_its_size_goes_back_whatever_it_answers();
    a_window_that_never_took_the_work_area_goes_back_to_its_place_at_once();
    printf("policy_test: %u checks passed\n", checks);
    return 0;
}
