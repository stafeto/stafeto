/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The reference program of the desk on the host: it draws the frames and the panel of the window
 * manager with the same code the guest runs (ports/desk/draw.c, with the host's LVGL and
 * FreeType, tools/build-lvgl.py --host), the patterns of the probe's clients with the same code
 * as the clients (tests/desk-client/pattern.c), lays the windows on a black screen of 640 by
 * 400 points in the order of the manager's lines, and prints the CRC-32 of the red, green and
 * blue bytes of the screen, which is what the probe computes of QEMU's screendump.
 *
 *   desk-ref --state LIST --panel PANEL [--colour NAME=RRGGBB]... [--out FILE.ppm] FONT
 *
 * LIST is the text after `desk: state ` in the manager's trace line (the windows from the
 * lowest, each `name@x,y/WxH/flags`, flags `s` shown and `f` focus; `frame(NAME)` is the frame
 * of the window above it, `panel` the panel), PANEL the text after `desk: panel ` (`clock=TEXT
 * launch=A,B cells=T1:f,T2,T3:h`, a cell's `:f` marks the focus, `:h` a minimized window). A
 * window that is neither a frame nor the panel is a client: its pattern needs `--colour`.
 * A window with no `s` is not shown. The output is the line `desk-ref: crc XXXXXXXX`. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lvgl.h"

#include "draw.h"
#include "pattern.h"
#include "policy.h"

#define SCREEN_W 640
#define SCREEN_H 400
#define FONT_PX 14
#define MAX_ENTRIES 40
#define MAX_COLOURS 24

struct entry {
    char name[160];
    int x, y, w, h;
    int shown, focus;
};

struct colour {
    char name[64];
    uint32_t rgb;
};

static uint32_t screen[SCREEN_W * SCREEN_H];
static struct entry entries[MAX_ENTRIES];
static unsigned entry_count;
static struct colour colours[MAX_COLOURS];
static unsigned colour_count;

static void flush_cb(lv_display_t *disp, const lv_area_t *area, uint8_t *px_map)
{
    (void)area;
    (void)px_map;
    lv_display_flush_ready(disp);
}

/* An LVGL display over `buffer`, w by h points. */
static lv_display_t *make_display(uint32_t *buffer, int w, int h)
{
    lv_display_t *d = lv_display_create(w, h);
    lv_display_set_color_format(d, LV_COLOR_FORMAT_XRGB8888);
    lv_display_set_buffers_with_stride(d, buffer, NULL, (uint32_t)(w * h * 4), (uint32_t)(w * 4),
                                       LV_DISPLAY_RENDER_MODE_DIRECT);
    lv_display_set_flush_cb(d, flush_cb);
    return d;
}

static void put(const uint32_t *px, int x, int y, int w, int h)
{
    for (int row = 0; row < h; row++) {
        for (int col = 0; col < w; col++) {
            int sx = x + col, sy = y + row;
            if (sx >= 0 && sx < SCREEN_W && sy >= 0 && sy < SCREEN_H) {
                screen[sy * SCREEN_W + sx] = px[row * w + col] & 0x00FFFFFFu;
            }
        }
    }
}

static int parse_entries(char *list)
{
    for (char *e = strtok(list, ";"); e; e = strtok(NULL, ";")) {
        while (*e == ' ') {
            e++;
        }
        if (entry_count == MAX_ENTRIES) {
            return -1;
        }
        struct entry *n = &entries[entry_count];
        char *at = strrchr(e, '@');
        if (!at) {
            return -1;
        }
        *at = 0;
        snprintf(n->name, sizeof n->name, "%s", e);
        char flags[8] = "";
        if (sscanf(at + 1, "%d,%d/%dx%d/%7s", &n->x, &n->y, &n->w, &n->h, flags) < 4) {
            return -1;
        }
        n->shown = strchr(flags, 's') != NULL;
        n->focus = strchr(flags, 'f') != NULL;
        entry_count++;
    }
    return 0;
}

static const struct colour *colour_of(const char *name)
{
    for (unsigned i = 0; i < colour_count; i++) {
        if (strcmp(colours[i].name, name) == 0) {
            return &colours[i];
        }
    }
    return NULL;
}

/* The panel's policy from the panel line: the cells in the order the windows were made. */
static int parse_panel(char *line, desk_policy *p, char *launch_text, size_t launch_size,
                       const char **launch_names, char *clock, size_t clock_size)
{
    desk_init(p, SCREEN_W, SCREEN_H);
    char *clock_at = strstr(line, "clock=");
    char *launch_at = strstr(line, " launch=");
    char *cells_at = strstr(line, " cells=");
    if (!clock_at || !launch_at || !cells_at) {
        return -1;
    }
    *launch_at = 0;
    *cells_at = 0;
    snprintf(clock, clock_size, "%s", clock_at + 6);
    snprintf(launch_text, launch_size, "%s", launch_at + 8);
    unsigned launchers = 0;
    if (launch_text[0]) {
        for (char *t = strtok(launch_text, ","); t && launchers < DESK_LAUNCH_MAX; t = strtok(NULL, ",")) {
            launch_names[launchers++] = t;
        }
    }
    desk_set_launchers(p, launchers);
    unsigned count = 0;
    char *cells = cells_at + 7;
    if (cells[0]) {
        for (char *t = strtok(cells, ","); t && count < DESK_MAX_WINDOWS; t = strtok(NULL, ",")) {
            desk_win *w = &p->win[count];
            w->used = 1;
            w->id = count + 1;
            int focus = 0, hidden = 0;
            for (;;) {
                size_t n = strlen(t);
                if (n >= 2 && t[n - 2] == ':' && t[n - 1] == 'f') {
                    focus = 1;
                    t[n - 2] = 0;
                } else if (n >= 2 && t[n - 2] == ':' && t[n - 1] == 'h') {
                    hidden = 1;
                    t[n - 2] = 0;
                } else {
                    break;
                }
            }
            snprintf(w->title, sizeof w->title, "%s", t);
            w->hidden = hidden;
            if (focus) {
                p->focus = w->id;
            }
            count++;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    char *state = NULL, *panel_line = NULL;
    const char *out = NULL, *font_path = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--state") && i + 1 < argc) {
            state = strdup(argv[++i]);
        } else if (!strcmp(argv[i], "--panel") && i + 1 < argc) {
            panel_line = strdup(argv[++i]);
        } else if (!strcmp(argv[i], "--colour") && i + 1 < argc) {
            char *spec = argv[++i];
            char *eq = strchr(spec, '=');
            if (!eq || colour_count == MAX_COLOURS) {
                fprintf(stderr, "desk-ref: bad --colour %s\n", spec);
                return 2;
            }
            *eq = 0;
            snprintf(colours[colour_count].name, sizeof colours[0].name, "%s", spec);
            colours[colour_count].rgb = (uint32_t)strtoul(eq + 1, NULL, 16);
            colour_count++;
        } else if (!strcmp(argv[i], "--out") && i + 1 < argc) {
            out = argv[++i];
        } else {
            font_path = argv[i];
        }
    }
    if (!state || !panel_line || !font_path) {
        fprintf(stderr, "usage: desk-ref --state LIST --panel PANEL [--colour NAME=RRGGBB]... "
                        "[--out FILE.ppm] FONT\n");
        return 2;
    }
    if (parse_entries(state) != 0) {
        fprintf(stderr, "desk-ref: bad list\n");
        return 2;
    }
    desk_policy policy;
    char launch_text[256], clock[32];
    const char *launch_names[DESK_LAUNCH_MAX] = {0};
    if (parse_panel(panel_line, &policy, launch_text, sizeof launch_text, launch_names, clock,
                    sizeof clock) != 0) {
        fprintf(stderr, "desk-ref: bad panel line\n");
        return 2;
    }

    lv_init();
    lv_font_t *font = lv_freetype_font_create(font_path, LV_FREETYPE_FONT_RENDER_MODE_BITMAP,
                                              FONT_PX, LV_FREETYPE_FONT_STYLE_NORMAL);
    if (!font) {
        fprintf(stderr, "desk-ref: no font %s\n", font_path);
        return 1;
    }
    font->fallback = &lv_font_montserrat_16;

    static uint32_t buffer[SCREEN_W * SCREEN_H];
    for (unsigned i = 0; i < entry_count; i++) {
        const struct entry *e = &entries[i];
        if (!e->shown || e->w <= 0 || e->h <= 0 || e->w > SCREEN_W || e->h > SCREEN_H) {
            continue;
        }
        if (strcmp(e->name, "panel") == 0) {
            lv_display_t *d = make_display(buffer, e->w, e->h);
            desk_panel_view v;
            desk_panel_view_init(&v, d, font, e->w);
            desk_panel_view_set(&v, &policy, launch_names, clock);
            lv_refr_now(d);
            lv_display_delete(d);
        } else if (strncmp(e->name, "frame(", 6) == 0) {
            char title[160];
            snprintf(title, sizeof title, "%s", e->name + 6);
            size_t n = strlen(title);
            if (n > 0 && title[n - 1] == ')') {
                title[n - 1] = 0;
            }
            /* The frame lies directly below its window, which has the focus or not. */
            int focused = i + 1 < entry_count && entries[i + 1].focus;
            lv_display_t *d = make_display(buffer, e->w, e->h);
            desk_frame_view v;
            desk_frame_view_init(&v, d, font, e->w, e->h);
            desk_frame_view_set(&v, d, title, focused);
            lv_refr_now(d);
            lv_display_delete(d);
        } else {
            const struct colour *c = colour_of(e->name);
            if (!c) {
                fprintf(stderr, "desk-ref: no colour for the window %s\n", e->name);
                return 2;
            }
            pattern_fill(buffer, (uint32_t)e->w, (uint32_t)e->w, (uint32_t)e->h, c->rgb);
        }
        put(buffer, e->x, e->y, e->w, e->h);
    }

    uint32_t crc = 0xFFFFFFFFu;
    for (int i = 0; i < SCREEN_W * SCREEN_H; i++) {
        uint8_t rgb[3] = {(uint8_t)(screen[i] >> 16), (uint8_t)(screen[i] >> 8), (uint8_t)screen[i]};
        for (int k = 0; k < 3; k++) {
            crc ^= rgb[k];
            for (int b = 0; b < 8; b++) {
                crc = (crc & 1) ? 0xEDB88320u ^ (crc >> 1) : crc >> 1;
            }
        }
    }
    crc = ~crc;
    if (out) {
        FILE *f = fopen(out, "wb");
        if (f) {
            fprintf(f, "P6\n%d %d\n255\n", SCREEN_W, SCREEN_H);
            for (int i = 0; i < SCREEN_W * SCREEN_H; i++) {
                uint8_t rgb[3] = {(uint8_t)(screen[i] >> 16), (uint8_t)(screen[i] >> 8),
                                  (uint8_t)screen[i]};
                fwrite(rgb, 1, 3, f);
            }
            fclose(f);
        }
    }
    printf("desk-ref: crc %08X\n", (unsigned)crc);
    return 0;
}
