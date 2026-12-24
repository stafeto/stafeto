/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* A bad program: the build writes an alignment that is no power of two into
 * its PT_TLS header (tools/build-libc-so.py). The loader refuses it. */
#include <stdio.h>

static _Thread_local int counter = 5;

int main(void) {
    counter++;
    printf("bad-tls: ran %d\n", counter);
    return 0;
}
