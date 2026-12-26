/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * The table through which the POSIX layer of stafeto (libc.so) reaches the
 * TCP/IP stack of F-Stack inside the process (<stafeto/fast.h>). A program
 * that links the stack (libfstack.a, with libvirtio_net.a) links this file
 * too: its constructor registers the table, and from then on the layer turns
 * every socket(AF_INET, SOCK_STREAM, ...) of the process into a socket of the
 * stack. libc.so names nothing of the program; the table is the one way.
 *
 * Each function answers a count not below zero or the negated errno of
 * Linux: F-Stack translates the errno of FreeBSD to relibc's, and the
 * function reads it right after the call.
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include <stafeto/fast.h>
#include <vnet.h>

#include "ff_api.h"
#include "ff_stafeto.h"
#include "ff_stafeto_round.h"

#define CONF "/etc/fstack.ini"

void ff_stafeto_counters(uint64_t *dropped, uint64_t *ticks, uint64_t *pass_count);

_Static_assert(sizeof(struct kevent) == 64, "struct kevent of FreeBSD");

/* The flags of a message: Linux's from the layer, FreeBSD's for the stack. */
#define LINUX_MSG_PEEK 0x2
#define LINUX_MSG_DONTWAIT 0x40
#define LINUX_MSG_WAITALL 0x100
#define LINUX_MSG_NOSIGNAL 0x4000
#define BSD_MSG_PEEK 0x2
#define BSD_MSG_WAITALL 0x40
#define BSD_MSG_DONTWAIT 0x80
#define BSD_MSG_NOSIGNAL 0x20000

/* The requests that may fail the process refused (stafeto.patch, ff_glue.c). */
extern unsigned long ff_stafeto_refused;

static long
done(long r)
{
    return r < 0 ? -(long)errno : r;
}

/* -1 for a flag the layer does not pass (it refuses those itself). */
static int
flags_of(int linux_flags)
{
    int r = 0;

    if (linux_flags & ~(LINUX_MSG_PEEK | LINUX_MSG_DONTWAIT | LINUX_MSG_WAITALL | LINUX_MSG_NOSIGNAL))
        return -1;
    if (linux_flags & LINUX_MSG_PEEK)
        r |= BSD_MSG_PEEK;
    if (linux_flags & LINUX_MSG_DONTWAIT)
        r |= BSD_MSG_DONTWAIT;
    if (linux_flags & LINUX_MSG_WAITALL)
        r |= BSD_MSG_WAITALL;
    if (linux_flags & LINUX_MSG_NOSIGNAL)
        r |= BSD_MSG_NOSIGNAL;
    return r;
}

/*
 * With STAFETO_FAST_STATS in the environment the process says every 500 ticks
 * of the stack's clock (5 s) how often the device's notifications woke the
 * stack and how many steps it made, in totals (the probes subtract two lines
 * and divide by the time between them). A process that ends by exit() runs
 * no handler of the library here, so the totals are said as they stand.
 */
static int stats_on;
#ifdef STAFETO_FAST_SENDFILE
extern uint64_t stafeto_file_count(int);
static uint64_t file_sends, last_request, owned;
#endif
static uint64_t stats_said;

/*
 * With STAFETO_FAST_WAKES in the environment the process says every 100 ticks
 * (1 s) one line of the totals of its sleeps by what ended them (`fast:
 * wakes`, in the layer's order and the stack's count of the sleeps that ended
 * by the deadline with a frame waiting). It prints nothing else: the probe
 * reads two lines and subtracts them.
 */
static int wakes_on;
static uint64_t wakes_said;

/* A number of the stack's sysctl tree (4 or 8 bytes), -1 when it has none. */
static long long
sysctl_number(const char *name)
{
    int mib[24];
    int query[2] = { 0, 3 };
    size_t len = sizeof(mib);
    union { int32_t i; int64_t l; } value = { 0 };
    size_t size = sizeof(value);

    if (ff_sysctl(query, 2, mib, &len, name, strlen(name)) != 0)
        return -1;
    if (ff_sysctl(mib, (unsigned)(len / sizeof(int)), &value, &size, NULL, 0) != 0)
        return -1;
    return size == sizeof(value.i) ? value.i : size == sizeof(value.l) ? value.l : -1;
}

/* Sets a number of the stack's sysctl tree (an int); 0, or -1. */
static int
sysctl_set_int(const char *name, int value)
{
    int mib[24];
    int query[2] = { 0, 3 };
    size_t len = sizeof(mib);

    if (ff_sysctl(query, 2, mib, &len, name, strlen(name)) != 0)
        return -1;
    return ff_sysctl(mib, (unsigned)(len / sizeof(int)), NULL, NULL, &value, sizeof(value));
}

/* The ephemeral ports of a consumer of the switch are the block its attach
 * gave (the switch refuses a SYN from any other port): `first` then
 * `last`, for the low and the high ranges both, so that the choice of a
 * port of any program of the stack stays inside the block. */
static int
set_port_block(unsigned first, unsigned count)
{
    int bad = 0;
    int last = (int)(first + count - 1);

    bad |= sysctl_set_int("net.inet.ip.portrange.first", (int)first);
    bad |= sysctl_set_int("net.inet.ip.portrange.last", last);
    bad |= sysctl_set_int("net.inet.ip.portrange.hifirst", (int)first);
    bad |= sysctl_set_int("net.inet.ip.portrange.hilast", last);
    return bad;
}

static uint64_t
monotonic_ns(void)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000ull + (uint64_t)now.tv_nsec;
}

/* The longest step of the stack and the longest gap between two steps since
 * the last line of `fast: scale`, in microseconds. */
static uint64_t pass_longest_us, gap_longest_us, pass_ended_ns;

/* The limits the stack runs under, said once at the start: the settings
 * of fstack.ini are the ones the image wants, and these are the ones the
 * stack took. */
static void
glue_limits(void)
{
    static const char *const names[] = {
        "kern.ipc.maxsockets", "kern.maxfiles", "kern.maxfilesperproc",
        "net.inet.tcp.tcbhashsize", "net.inet.tcp.syncache.hashsize",
        "net.inet.tcp.syncache.bucketlimit",
        "kern.ipc.somaxconn", "kern.ipc.nmbclusters", "kern.ipc.nmbufs",
        "kern.ncallout", "net.inet.tcp.sendspace", "net.inet.tcp.recvspace",
    };

    fprintf(stderr, "fast: start");
    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        fprintf(stderr, " %s=%lld", names[i], sysctl_number(names[i]));
    fprintf(stderr, "\n");
    fflush(stderr);
}

/*
 * The state of the stack's memory and of the process's, beside `fast:
 * stats`: the open sockets, for the zones that hold a connection their item
 * size and items (the sysctl tree of UMA), the quota and what the
 * process uses, the heap of the layer (pages of the room unbacked, free,
 * user and own, the places of the kernel's table the layer's map holds and
 * the entries it does not show, the chunks taken and the longest time one
 * held the heap's lock) and the longest step and gap of the stack.
 */
static void
glue_scale(void)
{
    static const char *const zones[] = { "socket", "tcp_inpcb", "mbuf", "mbuf_cluster", "KNOTE", "Files" };
    uint64_t memory[STAFETO_FAST_MEMORY_WORDS] = { 0 };
    char name[96];
    struct rlimit data;
    int tight;

    /* A sysctl of the stack takes memory that may not be refused, and a
     * process within a megabyte of its data limit or its quota ends in it:
     * the line then holds the heap alone. */
    /* A count below the four stable words, or a quota the kernel did not tell, is tight. */
    tight = stafeto_fast_memory(memory, STAFETO_FAST_MEMORY_WORDS) < 4 ||
            memory[STAFETO_FAST_MEMORY_QUOTA] == 0 ||
            memory[STAFETO_FAST_MEMORY_USED] > memory[STAFETO_FAST_MEMORY_QUOTA] ||
            memory[STAFETO_FAST_MEMORY_QUOTA] - memory[STAFETO_FAST_MEMORY_USED] < (1u << 20);
    if (getrlimit(RLIMIT_DATA, &data) == 0 && data.rlim_cur != RLIM_INFINITY &&
        (memory[STAFETO_FAST_MEMORY_USER_PAGES] + memory[STAFETO_FAST_MEMORY_OWN_PAGES]) * 4096 +
                (1u << 20) >
            data.rlim_cur)
        tight = 1;
    fprintf(stderr, "fast: scale sockets=%lld", tight ? -1 : sysctl_number("kern.ipc.numopensockets"));
    for (unsigned i = 0; i < sizeof(zones) / sizeof(zones[0]) && !tight; i++) {
        long long size, items;

        snprintf(name, sizeof(name), "vm.uma.%s.size", zones[i]);
        size = sysctl_number(name);
        snprintf(name, sizeof(name), "vm.uma.%s.stats.current", zones[i]);
        items = sysctl_number(name);
        fprintf(stderr, " %s=%lld/%lld", zones[i], size, items);
    }
    fprintf(stderr,
        " refused=%lu quota=%llu used=%llu room=%llu unbacked=%llu free=%llu user=%llu own=%llu places=%llu hidden=%llu grows=%llu grow_longest_us=%llu pass_longest_us=%llu gap_longest_us=%llu\n",
        ff_stafeto_refused, (unsigned long long)memory[STAFETO_FAST_MEMORY_QUOTA],
        (unsigned long long)memory[STAFETO_FAST_MEMORY_USED],
        (unsigned long long)memory[STAFETO_FAST_MEMORY_ROOM_PAGES],
        (unsigned long long)memory[STAFETO_FAST_MEMORY_UNBACKED_PAGES],
        (unsigned long long)memory[STAFETO_FAST_MEMORY_FREE_PAGES],
        (unsigned long long)memory[STAFETO_FAST_MEMORY_USER_PAGES],
        (unsigned long long)memory[STAFETO_FAST_MEMORY_OWN_PAGES],
        (unsigned long long)memory[STAFETO_FAST_MEMORY_PLACES],
        (unsigned long long)memory[STAFETO_FAST_MEMORY_HIDDEN],
        (unsigned long long)memory[STAFETO_FAST_MEMORY_GROWS],
        (unsigned long long)(memory[STAFETO_FAST_MEMORY_GROW_LONGEST_NS] / 1000),
        (unsigned long long)pass_longest_us, (unsigned long long)gap_longest_us);
    pass_longest_us = gap_longest_us = 0;
}

/*
 * The policy of the round (ff_stafeto_round.h), off by default. STAFETO_FAST_ROUND_US
 * caps the events one call of the kqueue returns by the running average of the worker's time per
 * event; the counters are `rounds` (calls that returned events), `round_events` and
 * `round_capped` (calls that stopped short of the room for the budget). The break
 * STAFETO_FAST_BREAK_ROUND_IGNORED reads the knobs and drops them: the probe sees no
 * early flushes and no capped rounds.
 */
static unsigned round_us, round_max_events;
static uint64_t round_ns_per_event, round_left_ns;
static int round_left_events;
static uint64_t rounds, round_events, round_capped;

/*
 * With STAFETO_FAST_EXIT_IN_PASS=N the process ends with status 1 inside its
 * Nth step of the stack, as the stack's ff_mmap does when mmap fails: the
 * probe of the layer checks that an exit from inside a call of the table
 * completes (the layer must not enter the stack again from its end).
 */
static long exit_in_pass;

/* Counters of the stack's TCP (struct tcpstat of tcp_var.h, all of 64 bits):
 * segments of data sent, retransmission timeouts, segments sent again and
 * tail loss probes; -1 when the tree gives none. */
static void
glue_tcp_counts(long long out[4])
{
    static const unsigned char index[4] = { 18, 11, 20, 120 };
    static uint64_t all[256];
    int mib[24];
    int query[2] = { 0, 3 };
    size_t len = sizeof(mib);
    size_t size = sizeof(all);
    int got = ff_sysctl(query, 2, mib, &len, "net.inet.tcp.stats", strlen("net.inet.tcp.stats")) == 0 &&
        ff_sysctl(mib, (unsigned)(len / sizeof(int)), all, &size, NULL, 0) == 0;

    for (unsigned i = 0; i < 4; i++)
        out[i] = got && size >= (index[i] + 1u) * sizeof(all[0]) ? (long long)all[index[i]] : -1;
}

static void
glue_stats(void)
{
    struct ff_stafeto_device_stats st;
    uint64_t dropped, ticks, passes;
    long long tcp[4];

    ff_stafeto_counters(&dropped, &ticks, &passes);
#ifdef STAFETO_FAST_SENDFILE
    /* Report a release promptly, independently of the five-second stats interval. */
    static uint64_t last_sample;
    if (ticks >= last_sample + 10) {
        last_sample = ticks;
        fprintf(stderr, "fast: file request %llu external %llu owner %llu held %llu pins %llu\n",
            (unsigned long long)stafeto_file_count(1),
            (unsigned long long)file_sends, (unsigned long long)last_request,
            (unsigned long long)owned,
            (unsigned long long)stafeto_file_count(0));
    }
#endif
    if (ticks < stats_said + 500)
        return;
    stats_said = ticks;
    ff_stafeto_device_stats(&st);
    glue_tcp_counts(tcp);
    fprintf(stderr,
        "fast: stats ticks=%llu notifications=%llu kicks=%llu sleeps=%llu found_work=%llu passes=%llu rx=%llu tx=%llu bell_rx_passes=%llu bell_rx=%llu bell_tx=%llu sum_tx=%llu sum_rx=%llu tso_tx=%llu rx_layer_ticks=%llu rx_input_ticks=%llu tx_send_ticks=%llu tx_rounds=%llu round_pokes=%llu rounds=%llu round_events=%llu round_capped=%llu group_flushes=%llu group_answers=%llu group_pokes=%llu tx_full=%llu tx_full_data=%llu tx_waited=%llu tcp_sent=%lld tcp_rto=%lld tcp_resent=%lld tcp_probes=%lld\n",
        (unsigned long long)ticks, (unsigned long long)st.notifications,
        (unsigned long long)st.kicks, (unsigned long long)st.sleeps,
        (unsigned long long)st.sleeps_found_work, (unsigned long long)passes,
        (unsigned long long)st.rx_frames, (unsigned long long)st.tx_frames,
        (unsigned long long)st.bell_rx_passes, (unsigned long long)st.bell_rx,
        (unsigned long long)st.bell_tx, (unsigned long long)st.tx_sum,
        (unsigned long long)st.rx_sum_ok, (unsigned long long)st.tx_tso,
        (unsigned long long)st.rx_layer_ticks, (unsigned long long)st.rx_input_ticks,
        (unsigned long long)st.tx_send_ticks, (unsigned long long)st.tx_rounds,
        (unsigned long long)st.round_pokes, (unsigned long long)rounds,
        (unsigned long long)round_events, (unsigned long long)round_capped,
        (unsigned long long)st.group_flushes, (unsigned long long)st.group_answers,
        (unsigned long long)st.group_pokes, (unsigned long long)st.tx_full,
        (unsigned long long)st.tx_full_data,
        (unsigned long long)st.tx_waited, tcp[0], tcp[1], tcp[2], tcp[3]);
    glue_scale();
    fflush(stderr);
}

static void
glue_wakes(void)
{
    struct ff_stafeto_device_stats st;
    uint64_t dropped, ticks, passes, wakes[4];

    ff_stafeto_counters(&dropped, &ticks, &passes);
    if (ticks < wakes_said + 100)
        return;
    wakes_said = ticks;
    ff_stafeto_device_stats(&st);
    stafeto_fast_wake_counts(wakes);
    fprintf(stderr,
        "fast: wakes sleeps=%llu bell=%llu deadline=%llu other=%llu deadline_found=%llu poked=%llu rounds=%llu round_points=%llu group_flushes=%llu group_answers=%llu round_capped=%llu\n",
        (unsigned long long)wakes[0], (unsigned long long)wakes[1],
        (unsigned long long)wakes[2], (unsigned long long)wakes[3],
        (unsigned long long)st.deadline_found, (unsigned long long)st.sleeps,
        (unsigned long long)st.tx_rounds, (unsigned long long)st.round_points,
        (unsigned long long)st.group_flushes, (unsigned long long)st.group_answers,
        (unsigned long long)round_capped);
}

static int
glue_start(const struct stafeto_fast_claim *claim)
{
    char *args[] = { "stafeto-fast", "--conf", CONF, NULL };

    if (ff_stafeto_attach(claim) != 0)
        return -EINVAL;
    if (ff_init(3, args) != 0)
        return -EIO;
    if (claim->kind == STAFETO_FAST_PORT && set_port_block(claim->snapshot[4], claim->snapshot[5]) != 0) {
        fprintf(stderr, "fast: the block of ephemeral ports %u+%u was not taken\n",
            claim->snapshot[4], claim->snapshot[5]);
        return -EIO;
    }
    fprintf(stderr, "fast: the stack is up on %u.%u.%u.%u/%u\n", claim->config.address[0],
        claim->config.address[1], claim->config.address[2], claim->config.address[3],
        claim->config.prefix);
    fflush(stderr);
    glue_limits();
    stats_on = getenv("STAFETO_FAST_STATS") != NULL;
    wakes_on = getenv("STAFETO_FAST_WAKES") != NULL;
    {
        unsigned every = round_parse(getenv("STAFETO_FAST_FLUSH_EVERY"), ROUND_FLUSH_MAX);
        unsigned us = round_parse(getenv("STAFETO_FAST_ROUND_US"), ROUND_US_MAX);
        unsigned limit = round_parse(getenv("STAFETO_FAST_ROUND_EVENTS"), ROUND_EVENTS_MAX);

        /* The deliberate break of the probe: the knobs are read and dropped. */
        if (getenv("STAFETO_FAST_BREAK_ROUND_IGNORED") != NULL)
            every = us = limit = 0;
        ff_stafeto_set_flush_every(every);
        round_us = us;
        round_max_events = limit;
        if (limit != 0)
            fprintf(stderr, "fast: round policy max_events=%u\n", limit);
        if (every != 0 || us != 0)
            fprintf(stderr, "fast: round policy flush_every=%u round_us=%u\n", every, us);
    }
    if (getenv("STAFETO_FAST_EXIT_IN_PASS") != NULL)
        exit_in_pass = atol(getenv("STAFETO_FAST_EXIT_IN_PASS"));
    return 0;
}

static int
glue_pass(void)
{
    uint64_t began = stats_on ? monotonic_ns() : 0;
    int work = ff_stafeto_pass();

    if (stats_on) {
        uint64_t ended = monotonic_ns();

        if (pass_ended_ns != 0 && (began - pass_ended_ns) / 1000 > gap_longest_us)
            gap_longest_us = (began - pass_ended_ns) / 1000;
        if ((ended - began) / 1000 > pass_longest_us)
            pass_longest_us = (ended - began) / 1000;
        pass_ended_ns = ended;
    }
    if (exit_in_pass > 0 && --exit_in_pass == 0)
        exit(1);
    if (stats_on)
        glue_stats();
    if (wakes_on)
        glue_wakes();
    return work;
}

static uint64_t
glue_next_tick_ns(void)
{
    return ff_stafeto_next_tick_ns();
}

static void
glue_notify(int on)
{
    ff_stafeto_notify(on);
}

static void
glue_absorb(uint32_t bits)
{
    ff_stafeto_absorb(bits);
}

static int
glue_socket(int domain, int type, int protocol)
{
    return (int)done(ff_socket(domain, type, protocol));
}

static int
glue_bind(int s, const void *addr, uint32_t len)
{
    return (int)done(ff_bind(s, (const struct linux_sockaddr *)addr, len));
}

static int
glue_listen(int s, int backlog)
{
    return (int)done(ff_listen(s, backlog));
}

static int
glue_accept4(int s, void *addr, uint32_t *len, int flags)
{
    return (int)done(ff_accept4(s, (struct linux_sockaddr *)addr, len, flags));
}

static int
glue_connect(int s, const void *addr, uint32_t len)
{
    return (int)done(ff_connect(s, (const struct linux_sockaddr *)addr, len));
}

static long
glue_read(int s, void *buf, size_t n)
{
    return done(ff_read(s, buf, n));
}

static long
glue_write(int s, const void *buf, size_t n)
{
    return done(ff_write(s, buf, n));
}

static long
glue_readv(int s, const void *iov, int count)
{
    return done(ff_readv(s, (const struct iovec *)iov, count));
}

#ifdef STAFETO_FAST_SENDFILE
extern int stafeto_file_retain(const void *, size_t);
extern void stafeto_file_release(unsigned);
extern ssize_t ff_stafeto_send_file(int, const void *, unsigned,
    const void *, unsigned, unsigned, void (*)(unsigned));
#endif

static long
glue_writev(int s, const void *iov, int count)
{
#ifdef STAFETO_FAST_SENDFILE
    /* One optional HTTP header and a range of the request's pinned file. */
    const struct iovec *v = iov;
    if (count == 1 || (count == 2 && v[0].iov_len <= 2048)) {
        const struct iovec *file = &v[count - 1];
        size_t n = file->iov_len;
        size_t header = count == 2 ? v[0].iov_len : 0;
        /* Prebuilt chains are atomic. Keep the whole vector within
         * fstack.ini's sendspace and preserve partial-write readiness. */
        int token = header < STAFETO_SENDSPACE && n <= STAFETO_SENDSPACE - header
            ? stafeto_file_retain(file->iov_base, n) : -1;
        if (token >= 0) {
            long sent = done(ff_stafeto_send_file(s, v[0].iov_base,
                count == 2 ? v[0].iov_len : 0, file->iov_base, n,
                (unsigned)token, stafeto_file_release));
            if (sent > 0 && stats_on) {
                file_sends++;
                last_request = stafeto_file_count(1);
                /* The stack lock excludes ACK processing during submission. */
                owned = stafeto_file_count(0);
            }
            if (sent != -EAGAIN && sent != -EMSGSIZE && sent != -ENOBUFS)
                return sent;
        }
    }
#endif
    return done(ff_writev(s, (const struct iovec *)iov, count));
}

static long
glue_recvfrom(int s, void *buf, size_t n, int flags, void *from, uint32_t *from_len)
{
    int f = flags_of(flags);

    if (f < 0)
        return -EOPNOTSUPP;
    return done(ff_recvfrom(s, buf, n, f, (struct linux_sockaddr *)from, from_len));
}

static long
glue_sendto(int s, const void *buf, size_t n, int flags, const void *to, uint32_t to_len)
{
    int f = flags_of(flags);

    if (f < 0)
        return -EOPNOTSUPP;
    return done(ff_sendto(s, buf, n, f, (const struct linux_sockaddr *)to, to_len));
}

static long
glue_recvmsg(int s, void *msg, int flags)
{
    int f = flags_of(flags);

    if (f < 0)
        return -EOPNOTSUPP;
    return done(ff_recvmsg(s, (struct msghdr *)msg, f));
}

static long
glue_sendmsg(int s, const void *msg, int flags)
{
    int f = flags_of(flags);

    if (f < 0)
        return -EOPNOTSUPP;
    return done(ff_sendmsg(s, (const struct msghdr *)msg, f));
}

static int
glue_close(int s)
{
    return (int)done(ff_close(s));
}

static int
glue_shutdown(int s, int how)
{
    return (int)done(ff_shutdown(s, how));
}

static int
glue_getsockopt(int s, int level, int name, void *value, uint32_t *len)
{
    return (int)done(ff_getsockopt(s, level, name, value, len));
}

static int
glue_setsockopt(int s, int level, int name, const void *value, uint32_t len)
{
    return (int)done(ff_setsockopt(s, level, name, value, len));
}

static int
glue_getsockname(int s, void *addr, uint32_t *len)
{
    return (int)done(ff_getsockname(s, (struct linux_sockaddr *)addr, len));
}

static int
glue_getpeername(int s, void *addr, uint32_t *len)
{
    return (int)done(ff_getpeername(s, (struct linux_sockaddr *)addr, len));
}

static int
glue_ioctl(int s, unsigned long request, void *argument)
{
    return (int)done(ff_ioctl(s, request, argument));
}

static int
glue_kqueue(void)
{
    return (int)done(ff_kqueue());
}

/*
 * The time is always zero: the layer's loop looks, and sleeps elsewhere. With STAFETO_FAST_ROUND_US
 * the call takes only the events that fit the budget (the time between two calls is the worker's
 * own time on the events of the first), so the next call, which runs a step of the stack first,
 * takes the frames that came meanwhile and publishes the answers.
 */
static int
glue_kevent(int kq, const void *changes, int n_changes, void *events, int n_events)
{
    struct timespec zero = { 0, 0 };
    int room = n_events, got;

    if (round_us != 0 && n_events > 0) {
        uint64_t now = monotonic_ns();

        if (round_left_events > 0 && round_left_ns != 0 && now > round_left_ns)
            round_ns_per_event = round_average(round_ns_per_event,
                (now - round_left_ns) / (uint64_t)round_left_events);
        room = round_event_cap(round_us, round_ns_per_event, n_events);
    }
    /* A change list can need a receipt per change. Limit polls only. */
    if (n_changes == 0)
        room = round_limit(round_max_events, room);
    got = (int)done(ff_kevent(kq, (const struct kevent *)changes, n_changes,
        (struct kevent *)events, room, &zero));
    if (got > 0) {
        rounds++;
        round_events += (uint64_t)got;
        if (room < n_events && got == room)
            round_capped++;
    }
    if (round_us != 0) {
        round_left_events = got > 0 ? got : 0;
        round_left_ns = got > 0 ? monotonic_ns() : 0;
    }
    return got;
}

static const struct stafeto_fast_table table = {
    .version = STAFETO_FAST_TABLE_VERSION,
    .flags = STAFETO_FAST_EXIT_ON_LOSS,
    .start = glue_start,
    .pass = glue_pass,
    .next_tick_ns = glue_next_tick_ns,
    .notify = glue_notify,
    .absorb = glue_absorb,
    .socket = glue_socket,
    .bind = glue_bind,
    .listen = glue_listen,
    .accept4 = glue_accept4,
    .connect = glue_connect,
    .read = glue_read,
    .write = glue_write,
    .readv = glue_readv,
    .writev = glue_writev,
    .recvfrom = glue_recvfrom,
    .sendto = glue_sendto,
    .recvmsg = glue_recvmsg,
    .sendmsg = glue_sendmsg,
    .close = glue_close,
    .shutdown = glue_shutdown,
    .getsockopt = glue_getsockopt,
    .setsockopt = glue_setsockopt,
    .getsockname = glue_getsockname,
    .getpeername = glue_getpeername,
    .ioctl = glue_ioctl,
    .kqueue = glue_kqueue,
    .kevent = glue_kevent,
};

/*
 * The constructors of libc.so run before those of the program, so the layer
 * is ready. The constructor only registers: it takes no memory and calls
 * nothing of the stack. Without the table the program's sockets would go to
 * the network service on the same second address, so a refusal ends it.
 */
__attribute__((constructor)) static void
glue_register(void)
{
    if (stafeto_fast_register(&table) != 0) {
        fprintf(stderr, "fast: the layer refused the table of the stack (errno %d)\n", errno);
        fflush(stderr);
        _exit(1);
    }
}
