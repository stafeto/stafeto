/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The window manager `desk`: a process of POSIX with the manager's mark that
 * puts a frame of its own around the windows of the programs and a panel at
 * the top of the screen (<stafeto/manager.h>, LVGL for the drawing).
 *
 *   desk [--trace] [--fixed-clock] [--spawn APPID,PATH[,ARG...]]...
 *
 * The manager subscribes, lists the windows (those already open get a frame
 * as the new ones do), and then decides on what comes: the events of its ring
 * (a window made or gone, a title, the keys under Super), the pointer on the
 * frames and the panel (events of the windows it made for them), and the time.
 * The decisions are those of policy.c, which has no call to the service; this
 * file carries them out. A frame is a window of the manager's own tied to the
 * client's window by stafeto_manager_link, so the service moves, raises and
 * hides the two as one in a frame of its own.
 *
 * Each --spawn starts a program once, when the manager finds no window of
 * a client at its start (a manager that restarts finds the windows of the
 * first run and starts nothing): APPID is the application id the program gives
 * its window, which names the process for SIGTERM, PATH the file, and the
 * rest the arguments. The next program starts when the one before has a window.
 *
 * The launch list is the file /etc/desk.conf (a line `NAME PATH [ARG...]` for each program,
 * launch.h): the panel has a launcher for each, and a click on it starts the program with
 * posix_spawn as an ordinary program. A frame has a corner to resize the
 * window by (CONFIGURE at most once in a period, the frame follows RESIZED), a button to
 * maximize it and to go back, and one to minimize it (the panel's cell brings it back). The
 * panel's right end has the clock; --fixed-clock shows 12:00 whatever the time is, which the
 * probe's screenshots need.
 *
 * With --trace the manager prints a line for each change of what the service
 * lists: the windows from the lowest, each with its place, size and flags
 * (s shown, f focus), and a line for each change of the panel (its launchers, its cells
 * and the clock), the probe reads them. */
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/resource.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "lvgl.h"

#include <stafeto/manager.h>
#include <stafeto/window.h>

#include "desk_io.h"
#include "draw.h"
#include "policy.h"
#include "launch.h"

extern char **environ;

/* The memory of the layer's heap, from the Rust side of the program. */
extern unsigned long desk_heap_bytes(void);
extern unsigned long desk_own_pages(void);

#define FONT_PATH "/usr/share/fonts/LiberationSans-Regular.ttf"
#define FONT_PX 14
/* The longest the manager sleeps without looking at the list: it learns of a
 * click on a window with no frame (the focus moves) only from the list. */
#define POLL_MS 500
#define SPAWN_MAX 8
#define SPAWN_WAIT_MS 15000
/* The address space a program the manager starts may have, in bytes: its own
 * quota (a child gets the manager's quota, which holds the manager's windows;
 * the limit is set in the manager for the spawn and put back). */
#define SPAWN_LIMIT_BYTES (6ull << 20)
#define MS 1000000ull
#define CONF_PATH "/etc/desk.conf"
#define CONF_MAX 2048
/* The manager's own POSIX priority (SCHED_RR): its top level is 30, and the level of
 * priority 24 under it is level 23 (`posix_thread::levels`; the plan of M1, R21). The programs it starts
 * are ordinary ones (SCHED_OTHER), below it. */
#define MANAGER_PRIORITY 24
#define FIXED_CLOCK "12:00"
/* How long a frame made before its window's buffers were attached asks what they hold. */
#define CAP_WAIT_MS 300

static desk_policy policy;
static desk_surface surfaces[STAFETO_WINDOWS_MAX];
static int trace_on;
static int fixed_clock;
static int running = 1;
static lv_font_t *font;
static int32_t screen_w, screen_h;

/* The programs the manager started: the process of a window is the first one
 * whose application id is the window's that no window has claimed. */
struct child {
    pid_t pid;
    char app_id[DESK_TEXT_MAX + 1];
    uint32_t window;   /* DESK_NO_WINDOW until a window claims it */
};
static struct child children[SPAWN_MAX];

static desk_spawn specs[SPAWN_MAX];
static unsigned spec_count, spawned;
static long spawned_at_ms;

/* The launch list: a launcher in the panel for each. */
static desk_spawn launch_list[DESK_LAUNCH_MAX];
static const char *launch_names[DESK_LAUNCH_MAX];
static unsigned launch_count;
static char clock_text[16];

static long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *fmt, ...)
{
    /* One line, in one write: the console is shared with the programs the manager starts, and a
     * line printed in pieces gets their text in the middle of it. */
    char line[2400];
    int at = snprintf(line, sizeof line, "desk: ");
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line + at, sizeof line - (size_t)at - 1, fmt, ap);
    va_end(ap);
    if (n < 0) {
        return;
    }
    size_t len = (size_t)at + (size_t)n;
    if (len > sizeof line - 2) {
        len = sizeof line - 2;
    }
    line[len++] = '\n';
    if (write(STDOUT_FILENO, line, len) < 0) {
        return;
    }
}

/* ---- the surfaces ---- */

static desk_surface *surface_of_window(uint32_t id)
{
    for (int i = 0; i < STAFETO_WINDOWS_MAX; i++) {
        if (surfaces[i].kind != DESK_SURFACE_NONE && surfaces[i].id == id) {
            return &surfaces[i];
        }
    }
    return NULL;
}

static desk_surface *frame_of(uint32_t client)
{
    for (int i = 0; i < STAFETO_WINDOWS_MAX; i++) {
        if (surfaces[i].kind == DESK_SURFACE_FRAME && surfaces[i].client == client) {
            return &surfaces[i];
        }
    }
    return NULL;
}

static desk_surface *panel(void)
{
    for (int i = 0; i < STAFETO_WINDOWS_MAX; i++) {
        if (surfaces[i].kind == DESK_SURFACE_PANEL) {
            return &surfaces[i];
        }
    }
    return NULL;
}

static const char *title_of(const desk_win *w)
{
    return w->title[0] ? w->title : w->app_id[0] ? w->app_id : "?";
}

/* The frame of the client window `id` gets the title and the focus. */
static void set_frame_view(desk_surface *f)
{
    const desk_win *w = desk_find(&policy, f->client);
    if (w) {
        desk_frame_view_set(&f->frame, f->display, title_of(w), policy.focus == f->client);
    }
}

/* Reads what the window's buffers hold (they are not attached the moment the window is made) and
 * tells the policy. */
static void refresh_cap(uint32_t id)
{
    struct stafeto_manager_info info;
    if (stafeto_manager_info(id, &info) == 0) {
        desk_set_capacity(&policy, id, (int32_t)info.cap_w, (int32_t)info.cap_h);
    }
}

static void make_frame(uint32_t client)
{
    const desk_win *w = desk_find(&policy, client);
    if (!w || frame_of(client)) {
        return;
    }
    /* A window is made before its buffers are attached, so what they hold may be unknown now.
     * The frame is made at the window's size at once (no wait here: a client that makes windows
     * and attaches nothing must not hold the manager up); check_caps asks again for a short
     * while and makes the frame again with buffers for the whole screen when the window turns
     * out to be one that can grow. */
    refresh_cap(client);
    int32_t fx, fy, fw, fh;
    desk_frame_rect(w->x, w->y, w->w, w->h, &fx, &fy, &fw, &fh);
    /* A window that can be asked for more gets a frame that can grow with it: buffers of the
     * whole screen (when the memory has room for them; else the size it has). */
    int grows = desk_resizable(w);
    desk_surface s;
    int made = grows ? desk_surface_open(&s, DESK_SURFACE_FRAME, fx, fy, fw, fh,
                                         STAFETO_WINDOW_RESIZABLE)
                     : -1;
    int opened_grows = made == 0;
    if (made != 0) {
        made = desk_surface_open(&s, DESK_SURFACE_FRAME, fx, fy, fw, fh, 0);
    }
    if (made != 0) {
        say("no frame for a window: errno %d", errno);
        desk_frame_failed(&policy, client);
        return;
    }
    s.client = client;
    s.grows = opened_grows;
    if (w->cap_w <= 0) {
        s.cap_wait = 1;
        s.cap_until = (uint32_t)now_ms() + CAP_WAIT_MS;
    }
    /* Linked first: the frame is under its window from the start, and drawn
     * (shown) only after that. */
    if (stafeto_manager_link(client, s.id) != 0) {
        say("no link for a frame: errno %d", errno);
        desk_surface_close(&s);
        desk_frame_failed(&policy, client);
        return;
    }
    desk_frame_view_init(&s.frame, s.display, font, fw, fh);
    set_frame_view(&s);
    desk_surface_refresh(&s);
    surfaces[s.win] = s;
    /* The display keeps a pointer to the surface that was on the stack. */
    lv_display_set_user_data(s.display, &surfaces[s.win]);
    if (trace_on) {
        say("memory heap-bytes %lu own-pages %lu", desk_heap_bytes(), desk_own_pages());
    }
}

static void drop_frame(uint32_t client)
{
    desk_surface *f = frame_of(client);
    if (f) {
        desk_surface_close(f);
    }
}

/* The window `client` has the size w by h: its frame takes the size that goes with it. The frame
 * is drawn again whole on a display of the new size. A frame whose buffers do not hold the size
 * is made again. */
static void resize_frame(uint32_t client, int32_t w, int32_t h)
{
    desk_surface *f = frame_of(client);
    if (!f) {
        return;
    }
    int32_t fx, fy, fw, fh;
    desk_frame_rect(0, 0, w, h, &fx, &fy, &fw, &fh);
    if (fw == f->frame.w && fh == f->frame.h) {
        return;
    }
    if (desk_surface_resize(f, fw, fh) != 0) {
        say("the frame is made again for %dx%d: errno %d", w, h, errno);
        drop_frame(client);
        make_frame(client);
        return;
    }
    desk_frame_view_init(&f->frame, f->display, font, fw, fh);
    set_frame_view(f);
    desk_surface_refresh(f);
    f->dirty = 0;
    f->resized_ms = (uint32_t)now_ms() ? (uint32_t)now_ms() : 1u;
}

/* The frames take the size of their windows (the size the service lists, which RESIZED also
 * tells), at most once in a period each: a window that changes its size by itself, at every
 * frame, would have the manager draw its frame whole each time. A RESIZED that was lost (the
 * ring drops the oldest events when it is full) is made good here too. Returns whether a
 * frame waits for its period. */
static int follow_frames(void)
{
    int waiting = 0;
    uint32_t now = (uint32_t)now_ms();
    for (int i = 0; i < STAFETO_WINDOWS_MAX; i++) {
        desk_surface *f = &surfaces[i];
        if (f->kind != DESK_SURFACE_FRAME) {
            continue;
        }
        const desk_win *w = desk_find(&policy, f->client);
        if (!w) {
            continue;
        }
        int32_t fx, fy, fw, fh;
        desk_frame_rect(0, 0, w->w, w->h, &fx, &fy, &fw, &fh);
        if (fw == f->frame.w && fh == f->frame.h) {
            continue;
        }
        if (f->resized_ms != 0 && now - f->resized_ms < DESK_CONFIGURE_MS) {
            waiting = 1;
            continue;
        }
        resize_frame(f->client, w->w, w->h);
    }
    return waiting;
}

/* The frames made before their windows' buffers were attached ask what the buffers hold for a
 * short while. A window that turns out to be one that can grow gets its frame again with buffers
 * for the whole screen. Returns whether a frame still waits. */
static int check_caps(void)
{
    int waiting = 0;
    uint32_t now = (uint32_t)now_ms();
    for (int i = 0; i < STAFETO_WINDOWS_MAX; i++) {
        desk_surface *s = &surfaces[i];
        if (s->kind != DESK_SURFACE_FRAME || !s->cap_wait) {
            continue;
        }
        uint32_t client = s->client;
        refresh_cap(client);
        const desk_win *w = desk_find(&policy, client);
        if (!w) {
            s->cap_wait = 0;
        } else if (desk_resizable(w) && !s->grows) {
            drop_frame(client);
            make_frame(client);
        } else if (w->cap_w > 0 || (int32_t)(now - s->cap_until) >= 0) {
            s->cap_wait = 0;
        } else {
            waiting = 1;
        }
    }
    return waiting;
}

static void draw_dirty(void)
{
    for (int i = 0; i < STAFETO_WINDOWS_MAX; i++) {
        desk_surface *s = &surfaces[i];
        if (s->kind == DESK_SURFACE_NONE || !s->dirty) {
            continue;
        }
        s->dirty = 0;
        if (s->kind == DESK_SURFACE_FRAME) {
            set_frame_view(s);
        } else {
            desk_panel_view_set(&s->panel, &policy, launch_names, clock_text);
        }
        desk_surface_refresh(s);
    }
}

/* ---- the programs ---- */

static void claim_child(uint32_t window, const char *app_id)
{
    for (unsigned i = 0; i < SPAWN_MAX; i++) {
        struct child *c = &children[i];
        if (c->pid && c->window == DESK_NO_WINDOW && strcmp(c->app_id, app_id) == 0) {
            c->window = window;
            return;
        }
    }
}

static void reap(void)
{
    int status;
    pid_t pid;
    while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
        for (unsigned i = 0; i < SPAWN_MAX; i++) {
            if (children[i].pid == pid) {
                memset(&children[i], 0, sizeof children[i]);
            }
        }
    }
}

/* Starts the program of `sp` with the limit of address space and the scheduling of a child
 * (SCHED_OTHER: without the attribute a child takes the manager's). Returns 0, or the errno. */
static int start_program(const desk_spawn *sp)
{
    for (unsigned i = 0; i < SPAWN_MAX; i++) {
        if (children[i].pid != 0) {
            continue;
        }
        pid_t pid = 0;
        struct rlimit before, limited;
        int have = getrlimit(RLIMIT_AS, &before) == 0;
        if (have) {
            limited = before;
            if (limited.rlim_cur > SPAWN_LIMIT_BYTES) {
                limited.rlim_cur = SPAWN_LIMIT_BYTES;
            }
            setrlimit(RLIMIT_AS, &limited);
        }
        posix_spawnattr_t attr;
        struct sched_param param = {.sched_priority = 0};
        int err = posix_spawnattr_init(&attr);
        if (err == 0) {
            err = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSCHEDULER);
        }
        if (err == 0) {
            err = posix_spawnattr_setschedpolicy(&attr, SCHED_OTHER);
        }
        if (err == 0) {
            err = posix_spawnattr_setschedparam(&attr, &param);
        }
        if (err == 0) {
            err = posix_spawn(&pid, sp->path, NULL, &attr, (char *const *)sp->argv, environ);
        }
        posix_spawnattr_destroy(&attr);
        if (have) {
            setrlimit(RLIMIT_AS, &before);
        }
        if (err != 0) {
            return err;
        }
        children[i].pid = pid;
        children[i].window = DESK_NO_WINDOW;
        snprintf(children[i].app_id, sizeof children[i].app_id, "%s", sp->app_id);
        say("started %s", sp->app_id);
        return 0;
    }
    return EAGAIN;
}

static void spawn_next(void)
{
    desk_spawn *sp = &specs[spawned];
    int err = start_program(sp);
    if (err != 0) {
        say("cannot start %s: errno %d", sp->path, err);
    }
    spawned++;
    spawned_at_ms = now_ms();
}

/* A click on the launcher `index`: the program of the launch list starts. */
static void launch(unsigned index)
{
    if (index >= launch_count) {
        return;
    }
    int err = start_program(&launch_list[index]);
    if (err != 0) {
        say("cannot start %s: errno %d", launch_list[index].path, err);
    }
}

/* Reads /etc/desk.conf into the launch list (none when there is no file). */
static void load_launch_list(void)
{
    FILE *f = fopen(CONF_PATH, "r");
    if (!f) {
        return;
    }
    static char text[CONF_MAX];
    size_t n = fread(text, 1, sizeof text - 1, f);
    int more = n == sizeof text - 1 && fgetc(f) != EOF;
    fclose(f);
    text[n] = 0;
    if (more) {
        say("%s is longer than %d bytes: the rest is left out", CONF_PATH, CONF_MAX - 1);
    }
    unsigned bad = 0;
    launch_count = desk_conf_parse(text, launch_list, DESK_LAUNCH_MAX, &bad);
    for (unsigned i = 0; i < launch_count; i++) {
        launch_names[i] = launch_list[i].app_id;
    }
    desk_set_launchers(&policy, launch_count);
    if (bad) {
        say("bad lines in %s: %u", CONF_PATH, bad);
    }
}

/* The clock's text: HH:MM of UTC, or the fixed one. */
static void update_clock(void)
{
    if (fixed_clock) {
        snprintf(clock_text, sizeof clock_text, "%s", FIXED_CLOCK);
        return;
    }
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    long day = (long)(t.tv_sec % 86400);
    snprintf(clock_text, sizeof clock_text, "%02ld:%02ld", day / 3600, day / 60 % 60);
}

/* ---- the windows ---- */

static void learn_text(uint32_t id, int which, const char *text)
{
    desk_text(&policy, id, which, text);
    if (which == STAFETO_MANAGER_APP_ID) {
        claim_child(id, text);
    }
}

/* A window of a client the policy does not know yet. */
static void adopt(const struct stafeto_manager_window *l)
{
    struct stafeto_manager_info info;
    if (stafeto_manager_info(l->id, &info) != 0) {
        return;   /* gone already */
    }
    if (info.flags & STAFETO_MANAGER_INFO_OWN) {
        return;
    }
    int legacy = (info.flags & STAFETO_MANAGER_INFO_LEGACY) != 0;
    if (desk_created(&policy, l->id, (int32_t)l->x, (int32_t)l->y, (int32_t)l->w, (int32_t)l->h,
                     legacy) != 0) {
        say("no room for another window");
        return;
    }
    desk_set_capacity(&policy, l->id, (int32_t)info.cap_w, (int32_t)info.cap_h);
    /* A window a manager that ended had minimized is still hidden in the service, and the list
     * says shown only for a window that is visible and has posted: whatever the list says, the
     * windows start shown. */
    stafeto_manager_visible(l->id, 1);
    if (info.title[0]) {
        learn_text(l->id, STAFETO_MANAGER_TITLE, info.title);
    }
    if (info.app_id[0]) {
        learn_text(l->id, STAFETO_MANAGER_APP_ID, info.app_id);
    }
}

/* The service's list against the policy's windows: the new ones are adopted,
 * the ones that went are dropped, and the place and the focus of the others are
 * taken from the list. */
static int sync_list(struct stafeto_manager_window *list)
{
    int n = stafeto_manager_list(list, STAFETO_MANAGER_WINDOWS_MAX);
    if (n < 0) {
        return -1;
    }
    for (int i = 0; i < n; i++) {
        const desk_surface *own = surface_of_window(list[i].id);
        if (own) {
            if (own->kind == DESK_SURFACE_FRAME) {
                desk_frame_size(&policy, own->client, (int32_t)list[i].w, (int32_t)list[i].h);
            }
            continue;
        }
        if (desk_find(&policy, list[i].id)) {
            desk_sync(&policy, list[i].id, (int32_t)list[i].x, (int32_t)list[i].y,
                      (int32_t)list[i].w, (int32_t)list[i].h,
                      (list[i].flags & STAFETO_MANAGER_FOCUSED) != 0);
        } else {
            adopt(&list[i]);
        }
    }
    for (unsigned i = 0; i < desk_cells(&policy);) {
        uint32_t id = desk_cell(&policy, i)->id;
        int there = 0;
        for (int k = 0; k < n; k++) {
            there |= list[k].id == id;
        }
        if (there) {
            i++;
        } else {
            desk_gone(&policy, id);
        }
    }
    return n;
}

/* ---- the events ---- */

static void ring_event(const struct stafeto_window_event *e)
{
    struct stafeto_manager_info info;
    switch (e->kind) {
    case STAFETO_MANAGER_EVENT_TITLE:
        if (stafeto_manager_info((uint32_t)e->value, &info) == 0 && desk_find(&policy, (uint32_t)e->value)) {
            if (e->x == STAFETO_MANAGER_TITLE) {
                learn_text((uint32_t)e->value, STAFETO_MANAGER_TITLE, info.title);
            } else if (e->x == STAFETO_MANAGER_APP_ID) {
                learn_text((uint32_t)e->value, STAFETO_MANAGER_APP_ID, info.app_id);
            }
        }
        break;
    case STAFETO_MANAGER_EVENT_CLOSE:
        desk_gone(&policy, (uint32_t)e->value);
        break;
    case STAFETO_MANAGER_EVENT_RESIZED:
        desk_resized(&policy, (uint32_t)e->value, e->x, e->y);
        break;
    case STAFETO_WINDOW_EVENT_KEY:
        desk_key(&policy, e->code, e->value);
        break;
    default:
        /* CREATE comes with the list; the other kinds are for later steps. */
        break;
    }
}

/* The events of a window of the manager's own: the pointer on a frame or on the
 * panel. The moves of one batch are one: the last (the policy moves the
 * window by the pointer's distance from where the press was, so the moves
 * between add nothing). */
static void surface_events(desk_surface *s)
{
    struct stafeto_window_event e[STAFETO_WINDOW_EVENTS_MAX];
    int pending = 0;
    int32_t mx = 0, my = 0;
    for (;;) {
        int n = stafeto_window_events(s->win, e, STAFETO_WINDOW_EVENTS_MAX, NULL);
        if (n < 0) {
            if (errno == ENODEV) {
                s->gone = 1;
            }
            return;
        }
        for (int i = 0; i < n; i++) {
            if (e[i].kind == STAFETO_WINDOW_EVENT_MOVE) {
                if (s->kind == DESK_SURFACE_FRAME && policy.drag.resize) {
                    /* Each point of a resize is the policy's: it asks for a size at most once
                     * in a period and keeps the latest for the period's end. */
                    desk_frame_move(&policy, s->client, e[i].x, e[i].y);
                    continue;
                }
                pending = 1;
                mx = e[i].x;
                my = e[i].y;
            } else if (e[i].kind == STAFETO_WINDOW_EVENT_BUTTON && e[i].code == 0x110) {
                if (pending && s->kind == DESK_SURFACE_FRAME) {
                    desk_frame_move(&policy, s->client, mx, my);
                }
                pending = 0;
                if (s->kind == DESK_SURFACE_FRAME) {
                    if (e[i].value != 0) {
                        /* The window's buffers may have been attached since it was made. */
                        refresh_cap(s->client);
                    }
                    desk_frame_button(&policy, s->client, e[i].value != 0, e[i].x, e[i].y);
                } else {
                    desk_panel_button(&policy, e[i].value != 0, e[i].x, e[i].y);
                }
            }
        }
        if (n < STAFETO_WINDOW_EVENTS_MAX) {
            break;
        }
    }
    if (pending && s->kind == DESK_SURFACE_FRAME) {
        desk_frame_move(&policy, s->client, mx, my);
    }
}

/* ---- the actions ---- */

static void term(uint32_t id)
{
    for (unsigned i = 0; i < SPAWN_MAX; i++) {
        if (children[i].pid && children[i].window == id) {
            const desk_win *w = desk_find(&policy, id);
            say("SIGTERM to %s after %u ms", w ? title_of(w) : "?",
                w ? (unsigned)(policy.now_ms - w->close_at_ms) : 0u);
            kill(children[i].pid, SIGTERM);
            return;
        }
    }
    say("no process of ours has the window that did not close");
}

static unsigned run_actions(void)
{
    desk_action a;
    unsigned count = 0;
    while (desk_next(&policy, &a)) {
        count++;
        desk_surface *s;
        switch (a.kind) {
        case DESK_ACT_FOCUS:
            stafeto_manager_focus(a.id);
            break;
        case DESK_ACT_MOVE:
            stafeto_manager_move(a.id, (uint32_t)a.a, (uint32_t)a.b);
            break;
        case DESK_ACT_CLOSE: {
            const desk_win *w = desk_find(&policy, a.id);
            if (stafeto_manager_close(a.id) == 0) {
                say("closing %s", w ? title_of(w) : "?");
            }
            break;
        }
        case DESK_ACT_TERM:
            term(a.id);
            break;
        case DESK_ACT_FRAME:
            make_frame(a.id);
            break;
        case DESK_ACT_UNFRAME:
            drop_frame(a.id);
            break;
        case DESK_ACT_DRAW_FRAME:
            s = frame_of(a.id);
            if (s) {
                s->dirty = 1;
            }
            break;
        case DESK_ACT_DRAW_PANEL:
            s = panel();
            if (s) {
                s->dirty = 1;
            }
            break;
        case DESK_ACT_CONFIGURE: {
            const desk_win *w = desk_find(&policy, a.id);
            if (stafeto_manager_configure(a.id, (uint32_t)a.a, (uint32_t)a.b, (uint32_t)a.c) == 0) {
                say("configure %s %dx%d states %d period %u at %u ms", w ? title_of(w) : "?", a.a,
                    a.b, a.c, (unsigned)(policy.now_ms / DESK_CONFIGURE_MS),
                    (unsigned)policy.now_ms);
            } else {
                say("cannot configure: errno %d", errno);
            }
            break;
        }
        case DESK_ACT_RESIZE_FRAME:
            break;   /* follow_frames takes the size, at most once in a period */
        case DESK_ACT_VISIBLE:
            stafeto_manager_visible(a.id, a.a);
            break;
        case DESK_ACT_LAUNCH:
            launch((unsigned)a.a);
            break;
        case DESK_ACT_PANEL_SHOWN:
            s = panel();
            if (s) {
                stafeto_manager_visible(s->id, a.a);
            }
            break;
        case DESK_ACT_QUIT:
            running = 0;
            break;
        default:
            break;
        }
    }
    return count;
}

/* ---- the trace ---- */

/* The panel as the manager has it: the clock, the launchers, and the cells in the order the windows
 * were made (each title, `:f` for the window with the focus, `:h` for a minimized one). The
 * probe's reference program draws the panel from this line. */
static void trace_panel(int again)
{
    static char last[1024];
    char line[1024];
    size_t at = 0;
    int wrote = snprintf(line, sizeof line, "clock=%s launch=", clock_text);
    at = wrote > 0 ? (size_t)wrote : 0;
    for (unsigned i = 0; i < launch_count && at < sizeof line; i++) {
        wrote = snprintf(line + at, sizeof line - at, "%s%s", i ? "," : "", launch_names[i]);
        at += wrote > 0 ? (size_t)wrote : 0;
    }
    if (at < sizeof line) {
        wrote = snprintf(line + at, sizeof line - at, " cells=");
        at += wrote > 0 ? (size_t)wrote : 0;
    }
    for (unsigned i = 0; i < desk_cells(&policy) && at < sizeof line; i++) {
        const desk_win *w = desk_cell(&policy, i);
        wrote = snprintf(line + at, sizeof line - at, "%s%s%s%s", i ? "," : "", title_of(w),
                         w->id == policy.focus ? ":f" : "", w->hidden ? ":h" : "");
        at += wrote > 0 ? (size_t)wrote : 0;
    }
    if (again || strcmp(line, last) != 0) {
        snprintf(last, sizeof last, "%s", line);
        say("panel %s", line);
    }
}

/* The console is one stream of bytes shared with the other programs, and a line of the manager may
 * come with another program's text before or in the middle of it (the long lines of the list most
 * of all). The probe reads whole lines and reads only changes, so a change that was cut would be
 * lost for good: the manager says its panel and its list again once a second while nothing changes. */
#define TRACE_AGAIN_MS 1000

static void trace(const struct stafeto_manager_window *list, int n)
{
    static long said_at_ms;
    long now = now_ms();
    int again = now - said_at_ms >= TRACE_AGAIN_MS;
    trace_panel(again);
    static char last[2048];
    char line[2048];
    size_t at = 0;
    line[0] = 0;
    for (int i = 0; i < n; i++) {
        const desk_surface *s = surface_of_window(list[i].id);
        char name[2 * DESK_TEXT_MAX + 16];
        if (s && s->kind == DESK_SURFACE_PANEL) {
            snprintf(name, sizeof name, "panel");
        } else if (s) {
            const desk_win *w = desk_find(&policy, s->client);
            snprintf(name, sizeof name, "frame(%s)", w ? title_of(w) : "?");
        } else {
            const desk_win *w = desk_find(&policy, list[i].id);
            snprintf(name, sizeof name, "%s", w ? title_of(w) : "?");
        }
        int wrote = snprintf(line + at, sizeof line - at, "%s%s@%u,%u/%ux%u/%s%s", i ? "; " : "",
                             name, list[i].x, list[i].y, list[i].w, list[i].h,
                             list[i].flags & STAFETO_MANAGER_SHOWN ? "s" : "",
                             list[i].flags & STAFETO_MANAGER_FOCUSED ? "f" : "");
        if (wrote < 0 || (size_t)wrote >= sizeof line - at) {
            break;
        }
        at += (size_t)wrote;
    }
    if (again || strcmp(line, last) != 0) {
        snprintf(last, sizeof last, "%s", line);
        say("state %s", n ? line : "(no windows)");
        said_at_ms = now;
    }
}

/* ---- the start ---- */

static int parse_spawn(const char *text)
{
    if (spec_count >= SPAWN_MAX || desk_spawn_parse(&specs[spec_count], text) != 0) {
        return -1;
    }
    spec_count++;
    return 0;
}

static int subscribe(void)
{
    /* A manager that restarts gets EBUSY until the service has seen the old
     * session go. */
    long end = now_ms() + 30000;
    for (;;) {
        if (stafeto_manager_subscribe() == 0) {
            return 0;
        }
        if (errno != EBUSY || now_ms() > end) {
            say("cannot subscribe: errno %d", errno);
            return -1;
        }
        struct timespec t = {0, 100 * 1000000};
        nanosleep(&t, NULL);
    }
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--trace") == 0) {
            trace_on = 1;
        } else if (strcmp(argv[i], "--fixed-clock") == 0) {
            fixed_clock = 1;
        } else if (strcmp(argv[i], "--spawn") == 0 && i + 1 < argc) {
            if (parse_spawn(argv[++i]) != 0) {
                say("bad --spawn %s", argv[i]);
                return 2;
            }
        } else {
            fprintf(stderr, "usage: desk [--trace] [--fixed-clock] [--spawn APPID,PATH[,ARG...]]...\n");
            return 2;
        }
    }
    /* Before the first thread of the libraries, which takes it over. */
    struct sched_param manager = {.sched_priority = MANAGER_PRIORITY};
    if (sched_setscheduler(0, SCHED_RR, &manager) != 0) {
        say("no real-time priority: errno %d", errno);
        return 1;
    }
    struct stafeto_screen screen;
    if (stafeto_screen_describe(&screen) != 0) {
        say("no screen: errno %d", errno);
        return 1;
    }
    screen_w = (int32_t)screen.width;
    screen_h = (int32_t)screen.height;
    if (subscribe() != 0) {
        return 1;
    }
    desk_io_init();
    lv_init();
    font = lv_freetype_font_create(FONT_PATH, LV_FREETYPE_FONT_RENDER_MODE_BITMAP, FONT_PX,
                                   LV_FREETYPE_FONT_STYLE_NORMAL);
    if (!font) {
        say("no font %s: the built-in one is used", FONT_PATH);
        font = (lv_font_t *)&lv_font_montserrat_16;
    } else {
        font->fallback = &lv_font_montserrat_16;
    }
    /* The manager's own files (the font among them) are not for the programs it starts. */
    for (int fd = 3; fd < 64; fd++) {
        int flags = fcntl(fd, F_GETFD);
        if (flags >= 0) {
            fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
        }
    }
    desk_init(&policy, screen_w, screen_h);
    load_launch_list();
    update_clock();
    for (unsigned i = 0; i < SPAWN_MAX; i++) {
        children[i].window = DESK_NO_WINDOW;
    }

    /* The windows of clients that are open now (a manager that restarts) are
     * framed like the new ones; with none, the programs of the list start. */
    struct stafeto_manager_window list[STAFETO_MANAGER_WINDOWS_MAX];
    int existing = stafeto_manager_list(list, STAFETO_MANAGER_WINDOWS_MAX);
    if (existing < 0) {
        say("cannot list: errno %d", errno);
        return 1;
    }
    unsigned start_spawn = existing == 0 ? 0 : spec_count;
    spawned = start_spawn;

    desk_surface *pn = &surfaces[0];
    if (desk_surface_open(pn, DESK_SURFACE_PANEL, 0, 0, screen_w, DESK_PANEL_H, 0) != 0) {
        say("no panel: errno %d", errno);
        return 1;
    }
    /* The first window of the process is the library's window 0, the slot of the
     * table that holds it (a frame is held at the slot of its number too). */
    if (pn->win != 0) {
        say("the panel is window %d", pn->win);
        return 1;
    }
    desk_panel_view_init(&pn->panel, pn->display, font, screen_w);
    desk_panel_view_set(&pn->panel, &policy, launch_names, clock_text);
    desk_surface_refresh(pn);
    say("ready %ux%u", (unsigned)screen_w, (unsigned)screen_h);
    say("memory heap-bytes %lu own-pages %lu", desk_heap_bytes(), desk_own_pages());

    int frames_waiting = 0, caps_waiting = 0;
    while (running) {
        /* The programs of the list, one after the other. */
        if (spawned < spec_count &&
            (spawned == start_spawn || desk_cells(&policy) >= spawned - start_spawn ||
             now_ms() - spawned_at_ms > SPAWN_WAIT_MS)) {
            spawn_next();
        }
        desk_time(&policy, (uint32_t)now_ms());
        int wait_ms = POLL_MS;
        int deadline = desk_next_deadline(&policy);
        if (deadline >= 0 && deadline < wait_ms) {
            wait_ms = deadline + 1;
        }
        if (spawned < spec_count && wait_ms > 100) {
            wait_ms = 100;
        }
        if (frames_waiting && wait_ms > DESK_CONFIGURE_MS) {
            wait_ms = DESK_CONFIGURE_MS;
        }
        if (caps_waiting && wait_ms > 10) {
            wait_ms = 10;
        }
        uint32_t bits[STAFETO_WINDOWS_MAX] = {0};
        int mask = stafeto_windows_wait((uint64_t)wait_ms * MS, bits);
        if (mask == -1) {
            if (errno == ETIMEDOUT || errno == EINTR) {
                mask = 0;
            } else {
                say("the wait ended: errno %d", errno);
                return 1;
            }
        }
        desk_time(&policy, (uint32_t)now_ms());
        reap();
        int n = sync_list(list);
        if (n < 0) {
            say("the service ended: errno %d", errno);
            return 1;
        }
        /* The ring: the keys, the titles, the windows that went. */
        unsigned work = 0;
        for (;;) {
            struct stafeto_window_event e[STAFETO_WINDOW_EVENTS_MAX];
            uint32_t lost = 0;
            int got = stafeto_manager_events(e, STAFETO_WINDOW_EVENTS_MAX, &lost);
            if (lost & STAFETO_WINDOW_EVENTS_LOST) {
                /* The list and follow_frames make good what the events would have told. */
                say("the ring dropped events");
            }
            if (got < 0) {
                say("the ring ended: errno %d", errno);
                return 1;
            }
            for (int i = 0; i < got; i++) {
                ring_event(&e[i]);
            }
            work += (unsigned)got;
            if (got < STAFETO_WINDOW_EVENTS_MAX) {
                break;
            }
        }
        for (int i = 0; i < STAFETO_WINDOWS_MAX; i++) {
            if (surfaces[i].kind == DESK_SURFACE_NONE) {
                continue;
            }
            if (bits[i] & STAFETO_WINDOW_GONE) {
                surfaces[i].gone = 1;
            }
            if (mask > 0 && (mask & (1 << i))) {
                surface_events(&surfaces[i]);
                work++;
            }
        }
        desk_tick(&policy);
        {
            char before[sizeof clock_text];
            memcpy(before, clock_text, sizeof before);
            update_clock();
            desk_surface *pnl = panel();
            if (pnl && strcmp(before, clock_text) != 0) {
                pnl->dirty = 1;
            }
        }
        work += run_actions();
        frames_waiting = follow_frames();
        caps_waiting = check_caps();
        draw_dirty();
        if (trace_on) {
            /* The list of the start of the turn is still the service's when nothing
             * happened since (a wait that ran out): one call to the service a turn. */
            if (work != 0) {
                n = stafeto_manager_list(list, STAFETO_MANAGER_WINDOWS_MAX);
            }
            if (n >= 0) {
                trace(list, n);
            }
        }
    }
    say("memory heap-bytes %lu own-pages %lu", desk_heap_bytes(), desk_own_pages());
    say("quit");
    return 0;
}
