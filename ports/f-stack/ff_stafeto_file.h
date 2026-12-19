/* SPDX-License-Identifier: BSD-2-Clause
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 */

#ifdef STAFETO_FILE_TEST
enum file_fault { NORMAL_SEND, NO_HEAD, NO_BODY, BEFORE_SUBMIT, BAD_SOCKET, RETRY_DROP };
static enum file_fault file_fault;
static struct mbuf *captured;
#endif

static void
stafeto_file_done(struct mbuf *m)
{
    void (*release)(unsigned) = m->m_ext.ext_arg2;
    release((unsigned)(uintptr_t)m->m_ext.ext_arg1);
}

ssize_t ff_stafeto_send_file(int, const void *, unsigned, const void *,
    unsigned, unsigned, void (*)(unsigned));

/* The caller transfers one pin, including on allocation failure. */
ssize_t
ff_stafeto_send_file(int fd, const void *prefix, unsigned hlen,
    const void *data, unsigned len, unsigned token, void (*release)(unsigned))
{
    struct mbuf *head, *body;

#ifdef STAFETO_FILE_TEST
    if (file_fault == NO_HEAD)
        head = NULL;
    else
#endif
    head = hlen ? m_getcl(M_NOWAIT, MT_DATA, M_PKTHDR)
                : m_gethdr(M_NOWAIT, MT_DATA);
    if (head == NULL || hlen > MCLBYTES) {
        if (head != NULL)
            m_freem(head);
        release(token);
        ff_os_errno(ENOBUFS);
        return (-1);
    }
#ifdef STAFETO_FILE_TEST
    if (file_fault == NO_BODY)
        body = NULL;
    else
#endif
    body = hlen ? m_get(M_NOWAIT, MT_DATA) : head;
    if (body == NULL) {
        m_freem(head);
        release(token);
        ff_os_errno(ENOBUFS);
        return (-1);
    }
    if (hlen) {
        memcpy(mtod(head, void *), prefix, hlen);
        head->m_len = hlen;
        head->m_next = body;
    }
    MEXTADD(body, data, len, stafeto_file_done, (void *)(uintptr_t)token,
        release, M_RDONLY, EXT_MOD_TYPE);
    body->m_len = len;
    head->m_pkthdr.len = hlen + len;
#ifdef STAFETO_FILE_TEST
    if (fd == -2) {
        if (file_fault == BEFORE_SUBMIT) {
            m_freem(head);
            ff_os_errno(ENOBUFS);
            return (-1);
        }
        captured = head;
        return hlen + len;
    }
#endif
    return ff_zc_send(fd, head, hlen + len);
}
