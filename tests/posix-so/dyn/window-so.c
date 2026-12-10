/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The window library (<stafeto/window.h>) in a dynamic program on libc.so: the names come from
 * the shared library, so a libc.so without them leaves the program unloaded. Started by
 * display-run ("window"). Built with -fno-builtin; every result is compared.
 *
 * S1  a window opens, its description is the one open gave, it closes and its number names nothing.
 * S2  a post frees the replaced buffer by the service's bit.
 * S3  the screen is described: the mode of the driver, XRGB8888.
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <stafeto/window.h>

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            printf("window-so: check failed at line %d: %s (errno %d)\n", __LINE__,    \
                   #cond, errno);                                                      \
            return 20;                                                                 \
        }                                                                              \
    } while (0)

#define SECOND 1000000000ull
#define WITHIN (30 * SECOND)

int main(void) {
    struct stafeto_screen s;
    struct stafeto_window w, again;
    uint32_t free_mask = 0;

    /* S1 */
    memset(&w, 0xAA, sizeof w);
    CHECK(stafeto_window_open(100, 50, 200, 100, STAFETO_WINDOW_XRGB8888, 2, 0, &w) == 0);
    CHECK(w.width == 200 && w.height == 100 && w.stride == 800 && w.buffers == 2);
    CHECK(w.pixels[0] != NULL && w.pixels[1] != NULL && w.pixels[2] == NULL);
    memset(&again, 0x55, sizeof again);
    CHECK(stafeto_window_info(0, &again) == 0);
    CHECK(memcmp(&again, &w, sizeof again) == 0);
    printf("window-so: S1 a window of 200 by 100 with two buffers opens and info repeats open\n");

    /* S2 */
    for (unsigned k = 0; k < 2; k++) {
        uint32_t *p = (uint32_t *)w.pixels[k];
        for (unsigned i = 0; i < w.width * w.height; i++) p[i] = 0x00FF0000u >> (8 * k);
    }
    CHECK(stafeto_window_post(0, 0, NULL, 0) == 0);
    CHECK(stafeto_window_shown(0, WITHIN) == 0);
    CHECK(stafeto_window_post(0, 1, NULL, 0) == 0);
    CHECK(stafeto_window_shown(0, WITHIN) == 0);
    CHECK(stafeto_window_wait_free(0, STAFETO_WINDOW_BUFFER(0), WITHIN, &free_mask) == 0);
    CHECK(free_mask & STAFETO_WINDOW_BUFFER(0));
    CHECK(stafeto_window_free_buffers(0) == STAFETO_WINDOW_BUFFER(0));
    printf("window-so: S2 a post frees the replaced buffer by the bit of the service\n");

    /* S3 */
    memset(&s, 0xAA, sizeof s);
    CHECK(stafeto_screen_describe(&s) == 0);
    CHECK(s.width == 640 && s.height == 400 && s.format == STAFETO_WINDOW_XRGB8888);
    CHECK(s.flags == 0 && s.reserved[0] == 0);
    printf("window-so: S3 the screen is %ux%u, XRGB8888\n", s.width, s.height);

    CHECK(stafeto_window_close(0) == 0);
    errno = 0;
    CHECK(stafeto_window_close(0) == -1 && errno == EBADF);
    printf("window-so: ok\n");
    return 0;
}
