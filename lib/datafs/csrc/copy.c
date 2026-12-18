// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

// The copy littlefs and the glue use on the target (`string.h` names it `memcpy`). The routine of
// the Rust runtime copies a source that is not aligned to 8 bytes by building each word from bytes,
// 27 instructions for 8 bytes. The memory is normal memory, where an access that is not aligned is
// allowed, so each step loads and stores four words, then one, then the bytes that are left. Built
// with -fno-builtin, so no loop here turns into a call to memcpy.
#include <stddef.h>
#include <stdint.h>

typedef uint64_t __attribute__((may_alias, aligned(1))) word_t;

void *datafs_memcpy(void *dest, const void *src, size_t n)
{
    unsigned char *d = dest;
    const unsigned char *s = src;
    while (n >= 32) {
        word_t a = ((const word_t *)s)[0];
        word_t b = ((const word_t *)s)[1];
        word_t c = ((const word_t *)s)[2];
        word_t e = ((const word_t *)s)[3];
        ((word_t *)d)[0] = a;
        ((word_t *)d)[1] = b;
        ((word_t *)d)[2] = c;
        ((word_t *)d)[3] = e;
        d += 32;
        s += 32;
        n -= 32;
    }
    while (n >= 8) {
        *(word_t *)d = *(const word_t *)s;
        d += 8;
        s += 8;
        n -= 8;
    }
#ifndef DATAFS_BREAK_COPY_TAIL
    while (n > 0) {
        *d++ = *s++;
        n--;
    }
#endif
    return dest;
}
