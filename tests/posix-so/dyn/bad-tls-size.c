/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* A template of thread-local storage one byte above the loader's 16 MiB:
 * refused with ENOEXEC before main. */
#include <stdio.h>

_Thread_local char huge[(16 << 20) + 1];

int main(void) {
    huge[0] = 1;
    puts("bad-tls-size: ran");
    return huge[0];
}
