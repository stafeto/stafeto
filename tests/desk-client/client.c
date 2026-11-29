/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * A client of the desk (the probe of the manager `desk`): one window with a
 * title and an application id, a pattern of its colour, and the answers a
 * client gives the manager.
 *
 *   desk-client NAME X Y W H RRGGBB [stubborn] [resizable] [qN] [x]
 *
 * NAME is the window's title and application id, (X, Y) its place, W by H its
 * size and RRGGBB its colour in hexadecimal. A CLOSE_REQUEST closes the window
 * and ends the program with code 0; with `stubborn` the request is ignored,
 * so the manager's SIGTERM ends the program. With `resizable` the window has
 * buffers for the whole screen and answers a CONFIGURE with the size asked; with `qN` (a number
 * N) it answers with the size asked rounded down to a multiple of N, which the probe uses to
 * tell the size the window took from the size it was asked for. With `x` the
 * program has a second window of the same place and size, drawn once.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sched.h>
#include <stdarg.h>
#include <unistd.h>
#include <sys/resource.h>

#include <stafeto/window.h>

#include "pattern.h"

#define MS 1000000ull
#define SECOND (1000 * MS)

/* One line, in one write: the console of the image is shared with the other programs, and a line
 * printed in pieces gets their text in the middle of it (the probe reads whole lines). */
static void say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *fmt, ...)
{
    char line[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t len = (size_t)n < sizeof line ? (size_t)n : sizeof line - 1;
        if (write(1, line, len) < 0) {
            return;
        }
    }
}

static int draw(int win, unsigned *current, uint32_t w, uint32_t h, uint32_t colour)
{
    struct stafeto_window info;
    unsigned next = 1 - *current;
    uint32_t free_mask = 0;
    if (stafeto_window_info(win, &info) != 0) {
        return -1;
    }
    if (stafeto_window_wait_free(win, 1u << next, 60 * SECOND, &free_mask) != 0) {
        return -1;
    }
    pattern_fill((uint32_t *)info.pixels[next], info.stride / 4, w, h, colour);
    if (stafeto_window_post(win, next, NULL, 0) != 0) {
        return -1;
    }
    *current = next;
    return 0;
}

/* The kernel level of this thread's base (the Rust side, src/main.rs). */
extern int desk_client_level(void);

int main(int argc, char **argv)
{
    int stubborn = 0, resizable = 0, extra = 0;
    uint32_t quantum = 1;
    if (argc < 7) {
        fprintf(stderr, "usage: desk-client NAME X Y W H RRGGBB [stubborn] [resizable] [x]\n");
        return 2;
    }
    for (int i = 7; i < argc; i++) {
        stubborn |= strcmp(argv[i], "stubborn") == 0;
        resizable |= strcmp(argv[i], "resizable") == 0;
        extra |= strcmp(argv[i], "x") == 0;
        if (argv[i][0] == 'q' && atoi(argv[i] + 1) > 0) {
            quantum = (uint32_t)atoi(argv[i] + 1);
        }
    }
    const char *name = argv[1];
    int x = atoi(argv[2]), y = atoi(argv[3]);
    uint32_t w = (uint32_t)atoi(argv[4]), h = (uint32_t)atoi(argv[5]);
    uint32_t colour = (uint32_t)strtoul(argv[6], NULL, 16);
    struct stafeto_window win;
    int number = stafeto_window_open(x, y, (int)w, (int)h, STAFETO_WINDOW_XRGB8888, 2,
                                     resizable ? STAFETO_WINDOW_RESIZABLE : 0, &win);
    if (number < 0) {
        say("desk-client %s: cannot open the window: errno %d\n", name, errno);
        return 1;
    }
    unsigned current = 1;
    if (stafeto_window_set_title(number, name) != 0 || stafeto_window_set_app_id(number, name) != 0 ||
        draw(number, &current, w, h, colour) != 0) {
        say("desk-client %s: cannot set up the window: errno %d\n", name, errno);
        return 1;
    }
    if (extra) {
        struct stafeto_window second;
        int other = stafeto_window_open(x, y, (int)w, (int)h, STAFETO_WINDOW_XRGB8888, 2, 0, &second);
        unsigned drawn = 1;
        if (other < 0 || stafeto_window_set_title(other, "second") != 0 ||
            stafeto_window_set_app_id(other, "second") != 0 ||
            draw(other, &drawn, w, h, colour) != 0) {
            say("desk-client %s: cannot open the second window: errno %d\n", name, errno);
            return 1;
        }
    }
    struct rlimit limit;
    if (getrlimit(RLIMIT_AS, &limit) != 0) {
        limit.rlim_cur = 0;
    }
    /* What the manager that started the program gave it: the limit and the scheduling. */
    struct sched_param param = {0};
    int policy = sched_getscheduler(0);
    if (sched_getparam(0, &param) != 0) {
        param.sched_priority = -1;
    }
    char up[200];
    snprintf(up, sizeof up, "desk-client %s: up, address space limit %llu, policy %d priority %d level %d\n",
             name, (unsigned long long)limit.rlim_cur, policy, param.sched_priority,
             desk_client_level());
    say("%s", up);
    /* The console is one line of bytes shared with the other programs, and a line of this one may
     * get their text in the middle of it: the line is said again at the first three quiet turns,
     * and the probe wants one of them whole. */
    int again = 3;
    for (;;) {
        struct stafeto_window_event e[STAFETO_WINDOW_EVENTS_MAX];
        uint32_t bits = 0;
        int waited = stafeto_window_wait(number, 500 * MS, &bits);
        if (waited != 0 && errno == ETIMEDOUT && again > 0) {
            again--;
            say("%s", up);
        }
        if (waited != 0 && errno != ETIMEDOUT &&
            errno != EINTR) {
            say("desk-client %s: the display ended: errno %d\n", name, errno);
            return 1;
        }
        int n = stafeto_window_events(number, e, STAFETO_WINDOW_EVENTS_MAX, NULL);
        for (int i = 0; i < n; i++) {
            switch (e[i].kind) {
            case STAFETO_WINDOW_EVENT_CLOSE_REQUEST:
                if (stubborn) {
                    say("desk-client %s: close request ignored\n", name);
                                    break;
                }
                stafeto_window_close(number);
                say("desk-client %s: closed\n", name);
                            return 0;
            case STAFETO_WINDOW_EVENT_CONFIGURE:
                if (resizable && e[i].x > 0 && e[i].y > 0) {
                    w = (uint32_t)e[i].x / quantum * quantum;
                    h = (uint32_t)e[i].y / quantum * quantum;
                    if (w == 0 || h == 0) {
                        break;
                    }
                    if (stafeto_window_resize(number, w, h, (uint32_t)e[i].value) == 0) {
                        draw(number, &current, w, h, colour);
                    }
                }
                break;
            default:
                break;
            }
        }
    }
}
