/* SPDX-License-Identifier: BSD-2-Clause
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * The guest uses FreeBSD's allocator, external storage and m_copym.
 * We schedule socket and request events at the submission boundary.
 */

#define FILE_CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)

static unsigned file_pins, file_releases;
static char generation[32];

static void
file_release(unsigned token)
{
    if (token != 71 || ++file_releases != 1) {
        file_pins = 99;
        return;
    }
    if (--file_pins == 0)
        memset(generation, 'B', sizeof(generation));
}

enum file_event { ACK_FILE, RESET_FILE, TX_DONE, RETRY_DONE, CLEANUP, EVENTS };

static int
file_case(unsigned header, enum file_fault fault, const unsigned *order)
{
    struct mbuf *chains[3];
    unsigned live = 0, request = 1;
    int sent;

    captured = NULL;
    file_fault = fault;
    file_pins = 2; /* request and one transferred reader */
    file_releases = 0;
    memset(generation, 'A', sizeof(generation));
    sent = ff_stafeto_send_file(fault == BAD_SOCKET ? -1 : -2,
        "HDR", header, generation, sizeof(generation),
        71, file_release);
    file_fault = NORMAL_SEND;
    if (fault >= NO_HEAD && fault <= BAD_SOCKET) {
        FILE_CHECK(sent == -1 && captured == NULL);
        FILE_CHECK(file_releases == 1 && file_pins == 1);
        for (unsigned j = 0; j < sizeof(generation); j++)
            FILE_CHECK(generation[j] == 'A');
        file_pins--;
        FILE_CHECK(file_pins == 0);
        return 0;
    }
    FILE_CHECK(sent == (int)(header + sizeof(generation)) && captured != NULL);
    FILE_CHECK(captured->m_pkthdr.len == sent);
    if (header)
        FILE_CHECK(memcmp(mtod(captured, char *), "HDR", header) == 0);
    chains[0] = captured;
    chains[1] = m_copym(captured, header, sizeof(generation), M_NOWAIT);
    FILE_CHECK(chains[1] != NULL);
    /* A retransmission can clone a subrange of an existing clone. */
    chains[2] = m_copym(chains[1], 4, 15, M_NOWAIT);
    FILE_CHECK(chains[2] != NULL);
    live = 3;
    if (fault == RETRY_DROP) {
        /* kern_zc_sendit rejects a partial clone without a packet header
         * and consumes only that reference. */
        FILE_CHECK(ff_zc_send(-1, chains[2], 15) == -1);
        chains[2] = NULL;
        live--;
        FILE_CHECK(file_pins == 2 && file_releases == 0);
    }
    for (unsigned i = 0; i < EVENTS; i++) {
        unsigned event = order[i];
        if (event == CLEANUP) {
            request = 0;
            if (--file_pins == 0)
                memset(generation, 'B', sizeof(generation));
        } else {
            /* ACK and reset compete for the same socket reference. */
            unsigned slot = event <= RESET_FILE ? 0 : event - 1;
            if (chains[slot]) {
                m_freem(chains[slot]);
                chains[slot] = NULL;
                live--;
            }
        }
        FILE_CHECK(file_pins == request + (live != 0));
        FILE_CHECK(file_releases == (live == 0));
        for (unsigned j = 0; j < 3; j++) {
            struct mbuf *m = chains[j];
            if (!m)
                continue;
            if (j == 0 && header)
                m = m->m_next;
            FILE_CHECK(m && (m->m_flags & M_RDONLY));
            FILE_CHECK(mtod(m, char *) == generation + (j == 2 ? 4 : 0));
            FILE_CHECK(m->m_len == (j == 2 ? 15 : 32));
            for (int k = 0; k < m->m_len; k++)
                FILE_CHECK(mtod(m, char *)[k] == 'A');
        }
    }
    FILE_CHECK(file_pins == 0 && file_releases == 1 && generation[0] == 'B');
    return 0;
}

int ff_stafeto_file_test(void);

int
ff_stafeto_file_test(void)
{
    unsigned order[EVENTS];
    for (unsigned header = 0; header <= 3; header += 3) {
        for (unsigned fault = NO_HEAD; fault <= BAD_SOCKET; fault++) {
            if (!header && fault == NO_BODY)
                continue;
            int error = file_case(header, fault, NULL);
            if (error)
                return error;
        }
        /* Factorial digits select each remaining event exactly once. */
        for (unsigned rank = 0; rank < 120; rank++) {
            unsigned left[] = { ACK_FILE, RESET_FILE, TX_DONE, RETRY_DONE, CLEANUP };
            unsigned code = rank;
            for (unsigned n = EVENTS; n; n--) {
                unsigned at = code % n;
                code /= n;
                order[EVENTS - n] = left[at];
                left[at] = left[n - 1];
            }
            int error = file_case(header, NORMAL_SEND, order);
            if (!error)
                error = file_case(header, RETRY_DROP, order);
            if (error)
                return error;
        }
    }
    return 0;
}
