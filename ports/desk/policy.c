/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

#include "policy.h"

#include <string.h>

void desk_init(desk_policy *p, int32_t screen_w, int32_t screen_h)
{
    memset(p, 0, sizeof *p);
    p->screen_w = screen_w;
    p->screen_h = screen_h;
    p->focus = DESK_NO_WINDOW;
    p->panel_shown = 1;
    p->drag.id = DESK_NO_WINDOW;
    p->press.id = DESK_NO_WINDOW;
}

void desk_time(desk_policy *p, uint32_t now_ms)
{
    p->now_ms = now_ms;
}

/* ---- the queue ---- */

static void act_c(desk_policy *p, int kind, uint32_t id, int32_t a, int32_t b, int32_t c)
{
    if (p->queued - p->taken >= DESK_ACTIONS_MAX) {
        return;   /* the program takes the actions after each event; this does not happen */
    }
    if (p->queued == DESK_ACTIONS_MAX) {
        /* Compact: the taken ones go. */
        memmove(p->queue, p->queue + p->taken, (p->queued - p->taken) * sizeof p->queue[0]);
        p->queued -= p->taken;
        p->taken = 0;
    }
    p->queue[p->queued++] = (desk_action){kind, id, a, b, c};
}

static void act(desk_policy *p, int kind, uint32_t id, int32_t a, int32_t b)
{
    act_c(p, kind, id, a, b, 0);
}

int desk_next(desk_policy *p, desk_action *out)
{
    if (p->taken == p->queued) {
        p->taken = p->queued = 0;
        return 0;
    }
    *out = p->queue[p->taken++];
    return 1;
}

/* ---- the windows ---- */

static desk_win *find(desk_policy *p, uint32_t id)
{
    for (int i = 0; i < DESK_MAX_WINDOWS; i++) {
        if (p->win[i].used && p->win[i].id == id) {
            return &p->win[i];
        }
    }
    return NULL;
}

const desk_win *desk_find(const desk_policy *p, uint32_t id)
{
    return find((desk_policy *)p, id);
}

int desk_frameable(const desk_policy *p, int legacy, int32_t w, int32_t h)
{
    return !legacy && w > 0 && h > 0 && w + 2 * DESK_BORDER <= p->screen_w &&
           h + DESK_BAR + DESK_BORDER <= p->screen_h - DESK_PANEL_H;
}

void desk_frame_rect(int32_t x, int32_t y, int32_t w, int32_t h, int32_t *fx, int32_t *fy,
                     int32_t *fw, int32_t *fh)
{
    *fx = x - DESK_BORDER;
    *fy = y - DESK_BAR;
    *fw = w + 2 * DESK_BORDER;
    *fh = h + DESK_BAR + DESK_BORDER;
}

int desk_zone(int32_t fw, int32_t fh, int32_t x, int32_t y)
{
    if (x < 0 || y < 0 || x >= fw || y >= fh) {
        return DESK_ZONE_NONE;
    }
    if (y < DESK_BAR) {
        int32_t from_right = fw - x;   /* 1 at the last point */
        if (from_right <= DESK_BUTTON_W) {
            return DESK_ZONE_CLOSE;
        }
        if (from_right <= 2 * DESK_BUTTON_W) {
            return DESK_ZONE_MAXIMIZE;
        }
        if (from_right <= DESK_BUTTONS * DESK_BUTTON_W) {
            return DESK_ZONE_MINIMIZE;
        }
        return DESK_ZONE_TITLE;
    }
    if ((x >= fw - DESK_GRIP && y >= fh - DESK_BORDER) ||
        (x >= fw - DESK_BORDER && y >= fh - DESK_GRIP)) {
        return DESK_ZONE_GRIP;
    }
    return DESK_ZONE_NONE;
}

void desk_work_area(const desk_policy *p, int32_t *x, int32_t *y, int32_t *w, int32_t *h)
{
    *x = DESK_BORDER;
    *y = DESK_PANEL_H + DESK_BAR;
    *w = p->screen_w - 2 * DESK_BORDER;
    *h = p->screen_h - DESK_PANEL_H - DESK_BAR - DESK_BORDER;
}

static int32_t clamp(int32_t v, int32_t lo, int32_t hi)
{
    if (hi < lo) {
        hi = lo;
    }
    return v < lo ? lo : v > hi ? hi : v;
}

/* The place nearest to (x, y) where the frame of a w by h window is inside the
 * screen and below the panel. */
static void keep_frame_inside(const desk_policy *p, int32_t w, int32_t h, int32_t *x, int32_t *y)
{
    *x = clamp(*x, DESK_BORDER, p->screen_w - w - DESK_BORDER);
    *y = clamp(*y, DESK_PANEL_H + DESK_BAR, p->screen_h - h - DESK_BORDER);
}

/* Whether the panel is shown with the focus where it is: it is hidden while a
 * window with no frame has the focus and covers the screen or is of the first
 * revision. */
static void panel_check(desk_policy *p)
{
    const desk_win *f = p->focus == DESK_NO_WINDOW ? NULL : find(p, p->focus);
    int hide = f && !f->framed && (f->legacy || (f->w >= p->screen_w && f->h >= p->screen_h));
    int want = !hide;
    if (want != p->panel_shown) {
        p->panel_shown = want;
        act(p, DESK_ACT_PANEL_SHOWN, 0, want, 0);
    }
}

static void draw_frame(desk_policy *p, const desk_win *w)
{
    if (w && w->framed) {
        act(p, DESK_ACT_DRAW_FRAME, w->id, 0, 0);
    }
}

/* The window has the focus from now on (the service has given it, or the
 * action FOCUS follows). */
static void focus_to(desk_policy *p, desk_win *w, int give)
{
    if (p->focus != w->id) {
        draw_frame(p, p->focus == DESK_NO_WINDOW ? NULL : find(p, p->focus));
        p->focus = w->id;
        w->stamp = ++p->stamp;
        draw_frame(p, w);
        act(p, DESK_ACT_DRAW_PANEL, 0, 0, 0);
        panel_check(p);
    }
    if (give) {
        act(p, DESK_ACT_FOCUS, w->id, 0, 0);
    }
}

int desk_created(desk_policy *p, uint32_t id, int32_t x, int32_t y, int32_t w, int32_t h,
                 int legacy)
{
    if (find(p, id)) {
        return 0;
    }
    /* The windows are kept in the order they were made, with no hole. */
    unsigned count = desk_cells(p);
    if (count >= DESK_MAX_WINDOWS) {
        return -1;
    }
    desk_win *n = &p->win[count];
    memset(n, 0, sizeof *n);
    n->used = 1;
    n->id = id;
    n->x = x;
    n->y = y;
    n->w = w;
    n->h = h;
    n->legacy = legacy;
    int frame = desk_frameable(p, legacy, w, h);
    if (frame) {
        int32_t nx = x, ny = y;
        keep_frame_inside(p, w, h, &nx, &ny);
        if (nx != x || ny != y) {
            act(p, DESK_ACT_MOVE, id, nx, ny);
            n->x = nx;
            n->y = ny;
        }
    }
    /* The focus first, while the window has no frame to draw yet: the frame is
     * drawn when it is made, with the focus it has by then. */
    focus_to(p, n, 0);
    if (frame) {
        n->framed = 1;
        act(p, DESK_ACT_FRAME, id, 0, 0);
    }
    act(p, DESK_ACT_FOCUS, id, 0, 0);
    return 0;
}

void desk_frame_failed(desk_policy *p, uint32_t id)
{
    desk_win *w = find(p, id);
    if (w && w->framed) {
        w->framed = 0;
        act(p, DESK_ACT_DRAW_PANEL, 0, 0, 0);
        panel_check(p);
    }
}

void desk_gone(desk_policy *p, uint32_t id)
{
    desk_win *w = find(p, id);
    if (!w) {
        return;
    }
    if (w->framed) {
        act(p, DESK_ACT_UNFRAME, id, 0, 0);
    }
    if (p->drag.active && p->drag.id == id) {
        p->drag.active = 0;
        p->drag.resize = 0;
        p->drag.id = DESK_NO_WINDOW;
    }
    if (p->press.id == id) {
        p->press.id = DESK_NO_WINDOW;
    }
    int had_focus = p->focus == id;
    int at = (int)(w - p->win);
    memmove(&p->win[at], &p->win[at + 1], (size_t)(DESK_MAX_WINDOWS - at - 1) * sizeof p->win[0]);
    memset(&p->win[DESK_MAX_WINDOWS - 1], 0, sizeof p->win[0]);
    if (had_focus) {
        p->focus = DESK_NO_WINDOW;
        desk_win *next = NULL;
        for (int i = 0; i < DESK_MAX_WINDOWS; i++) {
            desk_win *c = &p->win[i];
            if (c->used && !c->hidden && (!next || c->stamp >= next->stamp)) {
                next = c;
            }
        }
        if (next) {
            focus_to(p, next, 1);
        }
    }
    act(p, DESK_ACT_DRAW_PANEL, 0, 0, 0);
    panel_check(p);
}

void desk_text(desk_policy *p, uint32_t id, int which, const char *text)
{
    desk_win *w = find(p, id);
    if (!w) {
        return;
    }
    char *to = which == 1 ? w->title : which == 2 ? w->app_id : NULL;
    if (!to) {
        return;
    }
    size_t n = strlen(text);
    if (n > DESK_TEXT_MAX) {
        n = DESK_TEXT_MAX;
    }
    if (strlen(to) == n && memcmp(to, text, n) == 0) {
        return;
    }
    memcpy(to, text, n);
    to[n] = 0;
    if (which == 1) {
        draw_frame(p, w);
        act(p, DESK_ACT_DRAW_PANEL, 0, 0, 0);
    }
}

void desk_sync(desk_policy *p, uint32_t id, int32_t x, int32_t y, int32_t w, int32_t h,
               int focused)
{
    desk_win *c = find(p, id);
    if (!c) {
        return;
    }
    c->x = x;
    c->y = y;
    c->w = w;
    c->h = h;
    if (p->drag.active && p->drag.id == id) {
        p->drag.base_x = x;
        p->drag.base_y = y;
    }
    if (focused && p->focus != id) {
        focus_to(p, c, 0);
    }
}

void desk_set_hidden(desk_policy *p, uint32_t id, int hidden)
{
    desk_win *w = find(p, id);
    if (w && w->hidden != !!hidden) {
        w->hidden = !!hidden;
        act(p, DESK_ACT_DRAW_PANEL, 0, 0, 0);
    }
}

/* ---- closing ---- */

static void request_close(desk_policy *p, desk_win *w)
{
    if (!w->close_asked) {
        w->close_asked = 1;
        w->close_at_ms = p->now_ms;
    }
    act(p, DESK_ACT_CLOSE, w->id, 0, 0);
}

/* Sends the size the window wants when the period since the last ask has passed. */
static void flush_size(desk_policy *p, desk_win *w)
{
    if (!w->want_pending) {
        return;
    }
    if (w->asked_w != 0 && (uint32_t)(p->now_ms - w->asked_ms) < DESK_CONFIGURE_MS) {
        return;
    }
    act_c(p, DESK_ACT_CONFIGURE, w->id, w->want_w, w->want_h, w->want_states);
    w->asked_w = w->want_w;
    w->asked_h = w->want_h;
    w->asked_states = w->want_states;
    w->asked_ms = p->now_ms;
    w->want_pending = 0;
}

/* The window is to be asked for nw by nh and the states: at once when the last ask is a period
 * old, else when the period has passed (desk_tick), and only the latest wish is sent. */
static void ask_size(desk_policy *p, desk_win *w, int32_t nw, int32_t nh, int states)
{
    if (nw == w->asked_w && nh == w->asked_h && states == w->asked_states) {
        w->want_pending = 0;
        return;
    }
    w->want_w = nw;
    w->want_h = nh;
    w->want_states = states;
    w->want_pending = 1;
    flush_size(p, w);
}

void desk_tick(desk_policy *p)
{
    for (int i = 0; i < DESK_MAX_WINDOWS; i++) {
        desk_win *w = &p->win[i];
        if (!w->used) {
            continue;
        }
        if (w->close_asked && !w->termed &&
            (uint32_t)(p->now_ms - w->close_at_ms) >= DESK_CLOSE_MS) {
            w->termed = 1;
            act(p, DESK_ACT_TERM, w->id, 0, 0);
        }
        flush_size(p, w);
        if (w->restoring && (uint32_t)(p->now_ms - w->restore_ms) >= DESK_RESTORE_MS) {
            w->restoring = 0;   /* no answer: it stays maximized, and the button asks again */
            w->asked_w = 0;     /* the ask is forgotten: the same size is sent again */
        }
    }
}

int desk_next_deadline(const desk_policy *p)
{
    int best = -1;
    for (int i = 0; i < DESK_MAX_WINDOWS; i++) {
        const desk_win *w = &p->win[i];
        if (!w->used) {
            continue;
        }
        if (w->close_asked && !w->termed) {
            uint32_t spent = p->now_ms - w->close_at_ms;
            int left = spent >= DESK_CLOSE_MS ? 0 : (int)(DESK_CLOSE_MS - spent);
            if (best < 0 || left < best) {
                best = left;
            }
        }
        if (w->restoring) {
            uint32_t spent = p->now_ms - w->restore_ms;
            int left = spent >= DESK_RESTORE_MS ? 0 : (int)(DESK_RESTORE_MS - spent);
            if (best < 0 || left < best) {
                best = left;
            }
        }
        if (w->want_pending) {
            uint32_t spent = p->now_ms - w->asked_ms;
            int left = spent >= DESK_CONFIGURE_MS ? 0 : (int)(DESK_CONFIGURE_MS - spent);
            if (best < 0 || left < best) {
                best = left;
            }
        }
    }
    return best;
}

/* ---- the keys ---- */

/* Super and Tab: the window after the one with the focus in the order the
 * windows were made (before it with Shift), the hidden ones skipped. */
static void cycle(desk_policy *p, int backwards)
{
    int start = -1;
    for (int i = 0; i < DESK_MAX_WINDOWS; i++) {
        if (p->win[i].used && p->win[i].id == p->focus) {
            start = i;
        }
    }
    int step = backwards ? DESK_MAX_WINDOWS - 1 : 1;
    int at = start;
    if (start < 0) {
        /* No window has the focus: the first, or the last going back. */
        at = backwards ? 0 : DESK_MAX_WINDOWS - 1;
    }
    for (int tried = 0; tried < DESK_MAX_WINDOWS; tried++) {
        at = (at + step) % DESK_MAX_WINDOWS;
        desk_win *w = &p->win[at];
        if (w->used && !w->hidden) {
            if (w->id != p->focus) {
                focus_to(p, w, 1);
            }
            return;
        }
    }
}

void desk_key(desk_policy *p, uint16_t code, int32_t value)
{
    unsigned *mask = NULL;
    unsigned bit = 0;
    switch (code) {
    case DESK_KEY_LEFTMETA: mask = &p->super_keys; bit = 1; break;
    case DESK_KEY_RIGHTMETA: mask = &p->super_keys; bit = 2; break;
    case DESK_KEY_LEFTSHIFT: mask = &p->shift_keys; bit = 1; break;
    case DESK_KEY_RIGHTSHIFT: mask = &p->shift_keys; bit = 2; break;
    default: break;
    }
    if (mask) {
        if (value) {
            *mask |= bit;
        } else {
            *mask &= ~bit;
        }
        return;
    }
    if (value != 1 || !p->super_keys) {
        return;
    }
    switch (code) {
    case DESK_KEY_TAB:
        cycle(p, p->shift_keys != 0);
        break;
    case DESK_KEY_Q: {
        desk_win *w = p->focus == DESK_NO_WINDOW ? NULL : find(p, p->focus);
        if (w) {
            request_close(p, w);
        }
        break;
    }
    case DESK_KEY_ESC:
        act(p, DESK_ACT_QUIT, 0, 0, 0);
        break;
    default:
        break;
    }
}

/* ---- the pointer ---- */

int desk_resizable(const desk_win *w)
{
    if (w->cap_w <= 0 || w->cap_h <= 0) {
        return 0;
    }
    /* The lines a page holds beyond the window's own are the service's rounding. */
    return w->cap_w > w->w || w->cap_h - w->h > (DESK_PAGE_BYTES - 1) / (4 * w->cap_w);
}

static void end_drag(desk_policy *p, uint32_t id)
{
    if (p->drag.active && p->drag.id == id) {
        p->drag.active = 0;
        p->drag.resize = 0;
        p->drag.id = DESK_NO_WINDOW;
    }
}

void desk_frame_button(desk_policy *p, uint32_t id, int down, int32_t x, int32_t y)
{
    desk_win *w = find(p, id);
    if (!w || !w->framed) {
        return;
    }
    int zone = desk_zone(w->w + 2 * DESK_BORDER, w->h + DESK_BAR + DESK_BORDER, x, y);
    if (down) {
        p->press.id = id;
        p->press.zone = zone;
        if ((zone == DESK_ZONE_TITLE || (zone == DESK_ZONE_GRIP && desk_resizable(w))) &&
            !w->maximized) {
            p->drag.active = 1;
            p->drag.resize = zone == DESK_ZONE_GRIP;
            p->drag.id = id;
            p->drag.grab_x = x;
            p->drag.grab_y = y;
            p->drag.base_x = w->x;
            p->drag.base_y = w->y;
            p->drag.base_w = w->w;
            p->drag.base_h = w->h;
        }
        /* The press gave the window the focus (the service did, with the top place). */
        focus_to(p, w, 0);
        return;
    }
    if (p->press.id == id && p->press.zone == zone) {
        switch (zone) {
        case DESK_ZONE_CLOSE: request_close(p, w); break;
        case DESK_ZONE_MAXIMIZE: desk_toggle_maximized(p, id); break;
        case DESK_ZONE_MINIMIZE: desk_minimize(p, id); break;
        default: break;
        }
    }
    p->press.id = DESK_NO_WINDOW;
    end_drag(p, id);
}

void desk_frame_move(desk_policy *p, uint32_t id, int32_t x, int32_t y)
{
    if (!p->drag.active || p->drag.id != id) {
        return;
    }
    desk_win *w = find(p, id);
    if (!w) {
        return;
    }
    if (p->drag.resize) {
        /* The corner follows the pointer: the size is what it was at the press and the pointer's
         * distance from the press, held to what the buffers hold and the screen has room for
         * at the window's place. */
        int32_t nw = p->drag.base_w + (x - p->drag.grab_x);
        int32_t nh = p->drag.base_h + (y - p->drag.grab_y);
        int32_t most_w = p->screen_w - DESK_BORDER - w->x;
        int32_t most_h = p->screen_h - DESK_BORDER - w->y;
        if (w->cap_w > 0 && w->cap_w < most_w) {
            most_w = w->cap_w;
        }
        if (w->cap_h > 0 && w->cap_h < most_h) {
            most_h = w->cap_h;
        }
        nw = clamp(nw, DESK_MIN_W, most_w);
        nh = clamp(nh, DESK_MIN_H, most_h);
        ask_size(p, w, nw, nh, 0);
        return;
    }
    /* From the place the service listed (the one last asked for may be ahead of it): the points
     * of the pointer waiting in a batch are in the frame where it was then. */
    int32_t nx = p->drag.base_x + (x - p->drag.grab_x);
    int32_t ny = p->drag.base_y + (y - p->drag.grab_y);
    keep_frame_inside(p, w->w, w->h, &nx, &ny);
    if (nx != w->x || ny != w->y) {
        w->x = nx;
        w->y = ny;
        act(p, DESK_ACT_MOVE, id, nx, ny);
    }
}

/* ---- the size, maximized and minimized ---- */

void desk_set_capacity(desk_policy *p, uint32_t id, int32_t cap_w, int32_t cap_h)
{
    desk_win *w = find(p, id);
    if (w) {
        w->cap_w = cap_w;
        w->cap_h = cap_h;
    }
}

void desk_resized(desk_policy *p, uint32_t id, int32_t w, int32_t h)
{
    desk_win *c = find(p, id);
    if (!c) {
        return;
    }
    c->w = w;
    c->h = h;
    if (c->framed) {
        act(p, DESK_ACT_RESIZE_FRAME, id, w, h);
    }
    if (c->restoring) {
        /* Another size than the one the window had when it was asked to go back: the answer
         * (the maximized size may still be on its way; a client may round the size it is asked
         * for). */
        if (w != c->restore_from_w || h != c->restore_from_h) {
            c->restoring = 0;
            c->back_pending = 1;
        }
    } else if (c->maximized && !c->back_pending && w == c->rw && h == c->rh) {
        /* The answer to a request that was given up came late. */
        c->back_pending = 1;
    }
}

void desk_frame_size(desk_policy *p, uint32_t id, int32_t fw, int32_t fh)
{
    desk_win *w = find(p, id);
    if (!w || !w->back_pending) {
        return;
    }
    int32_t x, y, ew, eh;
    desk_frame_rect(0, 0, w->w, w->h, &x, &y, &ew, &eh);
    if (fw == ew && fh == eh) {
        w->back_pending = 0;
        w->maximized = 0;
        w->x = w->rx;
        w->y = w->ry;
        act(p, DESK_ACT_MOVE, id, w->rx, w->ry);
    }
}

void desk_toggle_maximized(desk_policy *p, uint32_t id)
{
    desk_win *w = find(p, id);
    if (!w || !w->framed || w->hidden || w->restoring) {
        return;
    }
    if (w->maximized) {
        /* The size first (the window keeps its place and shrinks at its right and bottom); it is
         * moved back when it has the size, for in its place now it would reach off the screen. */
        if (w->w == w->rw && w->h == w->rh) {
            /* The window never took the work area (it ignored the request): only the place. */
            w->back_pending = 1;
            return;
        }
        w->restoring = 1;
        w->restore_from_w = w->w;
        w->restore_from_h = w->h;
        w->restore_ms = p->now_ms;
        ask_size(p, w, w->rw, w->rh, 0);
        return;
    }
    int32_t wx, wy, ww, wh;
    desk_work_area(p, &wx, &wy, &ww, &wh);
    if (w->cap_w < ww || w->cap_h < wh) {
        return;   /* its buffers do not hold the work area */
    }
    w->maximized = 1;
    w->rx = w->x;
    w->ry = w->y;
    w->rw = w->w;
    w->rh = w->h;
    /* The place first, while the size it has fits there; then the size. */
    if (w->x != wx || w->y != wy) {
        w->x = wx;
        w->y = wy;
        act(p, DESK_ACT_MOVE, id, wx, wy);
    }
    ask_size(p, w, ww, wh, DESK_STATE_MAXIMIZED);
}

void desk_minimize(desk_policy *p, uint32_t id)
{
    desk_win *w = find(p, id);
    if (!w || w->hidden) {
        return;
    }
    w->hidden = 1;
    end_drag(p, id);
    act(p, DESK_ACT_VISIBLE, id, 0, 0);
    if (p->focus == id) {
        p->focus = DESK_NO_WINDOW;
        desk_win *next = NULL;
        for (int i = 0; i < DESK_MAX_WINDOWS; i++) {
            desk_win *c = &p->win[i];
            if (c->used && !c->hidden && (!next || c->stamp >= next->stamp)) {
                next = c;
            }
        }
        if (next) {
            focus_to(p, next, 1);
            panel_check(p);
            return;
        }
    }
    act(p, DESK_ACT_DRAW_PANEL, 0, 0, 0);
    panel_check(p);
}

void desk_unminimize(desk_policy *p, uint32_t id)
{
    desk_win *w = find(p, id);
    if (!w || !w->hidden) {
        return;
    }
    w->hidden = 0;
    act(p, DESK_ACT_VISIBLE, id, 1, 0);
    int had = p->focus == id;
    focus_to(p, w, 1);
    if (had) {
        act(p, DESK_ACT_DRAW_PANEL, 0, 0, 0);
    }
}

/* ---- the panel ---- */

unsigned desk_cells(const desk_policy *p)
{
    unsigned n = 0;
    for (int i = 0; i < DESK_MAX_WINDOWS; i++) {
        n += p->win[i].used != 0;
    }
    return n;
}

void desk_set_launchers(desk_policy *p, unsigned count)
{
    p->launch_count = count > DESK_LAUNCH_MAX ? DESK_LAUNCH_MAX : (int)count;
}

int32_t desk_cells_x(const desk_policy *p)
{
    return p->launch_count * DESK_LAUNCH_W;
}

int32_t desk_cell_width(const desk_policy *p)
{
    unsigned n = desk_cells(p);
    int32_t room = p->screen_w - DESK_CLOCK_W - desk_cells_x(p);
    int32_t w = n ? room / (int32_t)n : DESK_CELL_MAX;
    return w < DESK_CELL_MAX ? w : DESK_CELL_MAX;
}

const desk_win *desk_cell(const desk_policy *p, unsigned i)
{
    return i < DESK_MAX_WINDOWS && p->win[i].used ? &p->win[i] : NULL;
}

void desk_panel_button(desk_policy *p, int down, int32_t x, int32_t y)
{
    if (!down || y < 0 || y >= DESK_PANEL_H || x < 0) {
        return;
    }
    /* The press gave the focus to the panel's window; a cell names the window
     * to give it to, and anywhere else on the panel it goes back. */
    int32_t first = desk_cells_x(p);
    int32_t cell = desk_cell_width(p);
    if (x < first) {
        act(p, DESK_ACT_LAUNCH, 0, x / DESK_LAUNCH_W, 0);
    }
    desk_win *w = NULL;
    if (x >= first && cell > 0 && (x - first) / cell < (int32_t)desk_cells(p)) {
        w = (desk_win *)desk_cell(p, (unsigned)((x - first) / cell));
    }
    if (!w && p->focus != DESK_NO_WINDOW) {
        w = find(p, p->focus);
    }
    if (!w) {
        return;
    }
    if (w->hidden) {
        desk_unminimize(p, w->id);
        return;
    }
    focus_to(p, w, 0);
    act(p, DESK_ACT_FOCUS, w->id, 0, 0);
}
