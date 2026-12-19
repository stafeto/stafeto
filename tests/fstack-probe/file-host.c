/* SPDX-License-Identifier: BSD-2-Clause
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * Host allocator for the guest ownership fixture. A separate shared
 * counter represents the embedded reference in the original mbuf.
 */
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>

#define STAFETO_FILE_TEST 1
#define STAFETO_FAST_SENDFILE 1
#define MCLBYTES 2048
#define M_RDONLY 8
#define mtod(m, type) ((type)(m)->data)
#define m_getcl(...) allocate()
#define m_gethdr(...) allocate()
#define m_get(...) allocate()
#define ff_os_errno(e) (errno = (e))

struct mbuf {
    struct mbuf *m_next;
    int m_len, m_flags;
    struct { int len; } m_pkthdr;
    struct { void *ext_arg1; void (*ext_arg2)(unsigned); } m_ext;
    char *data;
    char bytes[MCLBYTES];
    unsigned *refs;
    void (*done)(struct mbuf *);
};
static int allocated;

static struct mbuf *
allocate(void)
{
    struct mbuf *m = calloc(1, sizeof(*m));
    assert(m);
    m->data = m->bytes;
    allocated++;
    return m;
}

#define MEXTADD(m, buf, size, cb, arg, release, flags, type) do { \
    (m)->data = (char *)(buf); \
    (m)->refs = malloc(sizeof(unsigned)); \
    *(m)->refs = 1; \
    (m)->done = cb; \
    (m)->m_ext.ext_arg1 = arg; \
    (m)->m_ext.ext_arg2 = release; \
    (m)->m_flags = flags; \
} while (0)

static struct mbuf *
m_copym(struct mbuf *m, int offset, int len, int wait)
{
    (void)wait;
    while (offset >= m->m_len) {
        offset -= m->m_len;
        m = m->m_next;
    }
    assert(m->refs && offset + len <= m->m_len);
    struct mbuf *copy = allocate();
    *copy = *m;
    copy->data += offset;
    copy->m_len = len;
    ++*copy->refs;
    return copy;
}

static void
m_freem(struct mbuf *m)
{
    while (m) {
        struct mbuf *next = m->m_next;
        if (m->refs && --*m->refs == 0) {
            m->done(m);
            free(m->refs);
        }
        free(m);
        allocated--;
        m = next;
    }
}

static int ff_zc_send(int fd, struct mbuf *m, size_t bytes)
{
    assert(fd == -1 && bytes != 0);
    m_freem(m);
    errno = EBADF;
    return -1;
}

#define M_NOWAIT 0
#include "ff_stafeto_file.h"
#include "ff_stafeto_file_test.h"

static int stats_on, copied;
static uint64_t file_sends, last_request, owned;
static uint64_t stafeto_file_count(int which) { return which ? 1 : file_pins; }
static int stafeto_file_retain(const void *data, size_t len)
{
    assert(data == generation && len == sizeof(generation) && file_pins == 1);
    file_pins++;
    return 71;
}
static void stafeto_file_release(unsigned token) { file_release(token); }
static ssize_t ff_writev(int fd, const struct iovec *v, int n)
{
    assert(fd == -2 && n == 2 && file_pins == 1);
    assert(!memcmp(v[0].iov_base, "HDR", 3));
    for (size_t j = 0; j < v[1].iov_len; j++)
        assert(((char *)v[1].iov_base)[j] == 'A');
    copied++;
    return 7; /* short write: header and four bytes */
}

#include "writev.inc"

int main(void)
{
    int error = ff_stafeto_file_test();
    if (error) {
        fprintf(stderr, "ownership check failed at line %d\n", error);
        return 1;
    }
    assert(allocated == 0);
    struct iovec v[] = { { "HDR", 3 }, { generation, sizeof(generation) } };
    for (file_fault = NO_HEAD; file_fault <= BEFORE_SUBMIT; file_fault++) {
        memset(generation, 'A', sizeof(generation));
        file_pins = 1;
        file_releases = copied = 0;
        if (glue_writev(-2, v, 2) != 7 || copied != 1 || file_releases != 1 ||
            file_pins != 1 || allocated != 0) {
            fprintf(stderr, "partial fallback failed at fault %d\n", file_fault);
            return 1;
        }
        file_pins--;
    }
    return 0;
}
