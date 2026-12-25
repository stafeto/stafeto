// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

// A program on libc.so that leaves a core (cargo xtask core-probe): the
// debugger names its own frames and those of the library.

#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

__attribute__((noinline)) static void so_abort(void) {
    abort();
}

// With `stay` it only holds the library: the pages of libc.so count against
// the first process that has it, whose quota then has no room for a dump.
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "stay") == 0) {
        for (;;) {
            pause();
        }
    }
    struct rlimit limit = {RLIM_INFINITY, RLIM_INFINITY};
    if (setrlimit(RLIMIT_CORE, &limit) != 0) {
        return 1;
    }
    so_abort();
    return 0;
}
