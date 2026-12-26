/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The program: init starts it at each boot; it ends at once unless the instance has a role and
 * the user data carries the opt-in block (or /etc/cwrelay.conf exists). With the block it keeps
 * the three kinds of CloudWatch data going: its own console lines (the console reader of #1012
 * T3 joins later), its own counters as metrics, and the span batches of `traced`, which come
 * through the channel init gives both programs (relay_wait). */

#include "relay.h"
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* The calls of the Rust side (src/main.rs). */
extern int relay_bind_budget(void);
extern void relay_started(void);
extern void relay_say(const char *line);
#ifdef RELAY_TEST
extern void relay_say_level(int who);
#endif
extern int relay_open(void);
extern unsigned relay_config_pause(unsigned tries);
extern int relay_wait(unsigned timeout_ms, uint32_t *number, uint32_t *length);
extern const uint8_t *relay_buffer(void);
extern uint64_t relay_memory_kb(void);
extern int relay_console_on(void);
extern void relay_console_poll(uint64_t unix_ms, int (*offer)(void *, uint64_t, const uint8_t *, size_t),
                               void *context);
extern void relay_console_counts(uint64_t out[4]);
extern void relay_reply(uint32_t number, uint32_t outcome);
/* src/system.rs: the figures of the system and the request of metrics with the counters of the
 * program (`own`, the order of otlp_metrics::names::OWN). */
struct report {
    const uint8_t *body;
    size_t length;
    uint64_t collect_us, processes, source_errors;
};
extern void relay_metrics(const uint64_t own[RELAY_OWN], const char *instance, const char *region,
                          uint64_t unix_ns, struct report *);
extern size_t relay_partial_reason(const char *body, size_t length, char *out, size_t capacity);

enum {
    /* proto_init::relay outcomes. */
    BATCH_SENT = 0,
    BATCH_REFUSED = 1,
    BATCH_RETRY = 2,
    /* How long the program waits at the start for the network and the metadata service. */
    BOOT_WAIT_S = 120,
    TICK_MS = 200,
};

static struct relay relay;
static struct logs queue;
static int enabled, console;

/* The console line `text` and, once the program is on, a log event of the same text. */
static void say(const char *format, ...)
{
    char line[LOG_LINE + 1];
    va_list ap;
    va_start(ap, format);
    int n = vsnprintf(line, sizeof line, format, ap);
    va_end(ap);
    if (n <= 0)
        return;
    if ((size_t)n >= sizeof line)
        n = sizeof line - 1;
    relay_say(line);
    /* With the console feed on, the line comes back through the mirror: it is not queued twice. */
    if (enabled && !console) {
        struct timespec t;
        clock_gettime(CLOCK_REALTIME, &t);
        enqueue(&relay, &queue, (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000, line, (size_t)n);
    }
}

#ifdef RELAY_TEST
/* The routes transport.c reads in a build for the test (test.c defines them for the host test). */
const char *test_metadata = "", *test_tls = "", *test_ca = "";
static char test_text[512];

/* The routes of the guest test (xtask cwrelay-guest): line 1 the route of the three HTTPS
 * endpoints (curl's connect-to, `::ADDRESS:PORT`), line 2 the file of the trusted certificate.
 * Only an image built with the feature `test-routes` has this code. */
static int test_routes(void)
{
    int fd = open("/etc/cwrelay-test", O_RDONLY | O_CLOEXEC);
    ssize_t got = fd < 0 ? -1 : read(fd, test_text, sizeof test_text - 1);
    if (fd >= 0)
        close(fd);
    if (got <= 0)
        return 0;
    char *nl = strchr(test_text, '\n');
    if (!nl)
        return 0;
    *nl = 0;
    char *ca = nl + 1;
    nl = strchr(ca, '\n');
    if (nl)
        *nl = 0;
    test_metadata = "";
    test_tls = test_text;
    test_ca = ca;
    return 1;
}
#endif

/* `deliver`, and why the endpoint took a request in part: the answer is still in `relay.body`. */
static enum outcome send_up(enum signal_kind kind, const void *data, size_t length, time_t now)
{
    uint64_t before = relay.partial;
    enum outcome o = deliver(&relay, kind, data, length, now);
    char line[LOG_LINE];
    if (relay.partial != before && relay_partial_reason(relay.body, relay.used, line, sizeof line))
        say("%s", line);
    return o;
}

static uint64_t unix_ms(void);
static int console_line(void *, uint64_t, const uint8_t *, size_t);

/* The wait for the user data. The reader of the console starts here, before the answer: the
 * lines of the boot are in the mirror (256 records) and the wait for a slow network may be
 * long, so they go into the queue of the log (512 lines) at once, and are dropped with it when
 * the program turns out to be off. */
static enum outcome wait_for_config(int spans, unsigned *bad)
{
    time_t began = time(NULL), next = began;
    unsigned tries = 0;
    for (;;) {
        time_t now = time(NULL);
#ifndef RELAY_BREAK_POLL_LATE
        if (console) {
#ifdef RELAY_TEST
            static uint64_t early_ms;
            uint64_t at = unix_ms(), c[4];
            relay_console_poll(at, console_line, NULL);
            relay_console_counts(c);
            if (c[0])
                relay_say("cwrelay: the reader lost lines before the user data came");
            if (early_ms && at - early_ms > 4000)
                relay_say("cwrelay: a gap of the early reader");
            early_ms = at;
#else
            relay_console_poll(unix_ms(), console_line, NULL);
#endif
        }
#endif
        /* A try when its pause is over; the console is read at every turn. */
        if (now >= next) {
            enum outcome o = load_config(&relay, now, spans, bad);
            if (o != RETRY || now - began > BOOT_WAIT_S)
                return o;
            next = time(NULL) + relay_config_pause(++tries);
        }
        sleep(2);
    }
}

/* The CPU time the process has used, in milliseconds (the measurement of the budget). */
static uint64_t cpu_ms(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t))
        return 0;
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

/* One line of the console mirror, offered by the Rust side. A queue that is full drops the
 * oldest line and counts it (`dropped`); the mirror's own losses are counted by its reader. */
static int console_line(void *context, uint64_t ms, const uint8_t *text, size_t n)
{
    (void)context;
    enqueue(&relay, &queue, ms, (const char *)text, n);
    return 1;
}

static uint64_t unix_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

static void nap(void)
{
    struct timespec t = {0, TICK_MS * 1000000L};
    nanosleep(&t, NULL);
}

#ifdef RELAY_TEST
static void *made_thread(void *unused)
{
    relay_say_level(1);
    return unused;
}

/* The levels the kernel gives the main thread and a thread made by it, for the guest test. */
static void say_levels(void)
{
    pthread_t t;
    relay_say_level(0);
    if (pthread_create(&t, NULL, made_thread, NULL) == 0)
        pthread_join(t, NULL);
}
#endif

static uint32_t outcome_of(enum outcome o)
{
    return o == SENT ? BATCH_SENT : o == RETRY ? BATCH_RETRY : BATCH_REFUSED;
}

int main(int argc, char **argv)
{
#ifdef RELAY_TEST
    relay_say_level(2); /* before the budget: `free` of the record holds the thread */
#endif
    relay_started();
    int budgeted = relay_bind_budget() == 0;
    int channel = relay_open();
    /* The arguments of the process are the name init gives the record, and nothing else. */
    if (argc != 1 || strcmp(argv[0], "cwrelay"))
        relay_say("cwrelay: unexpected arguments");
    else
        relay_say("cwrelay: arguments: its name only");
    relay_say(budgeted ? "cwrelay: starting under its budget" : "cwrelay: starting without a budget");
#ifdef RELAY_TEST
    if (!test_routes()) {
        relay_say("cwrelay: no routes of the test, off");
        return 0;
    }
#endif
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        relay_say("cwrelay: libcurl did not start, off");
        return 1;
    }
    unsigned bad = 0;
    console = relay_console_on();
    enum outcome o = wait_for_config(channel, &bad);
    if (bad) {
        relay_say("cwrelay: the opt-in block has a line it does not know, off");
        return 0;
    }
    if (o != SENT) {
        relay_say(o == RETRY ? "cwrelay: no metadata service, off" : "cwrelay: no opt-in block, off");
        return 0;
    }
    if (prepare(&relay, time(NULL)) == NO_ROLE) {
        relay_say("cwrelay: the instance has no role, off");
        return 0;
    }
    if (!relay_trust(&relay))
        return 1;
    enabled = 1;
    uint32_t number = 0, length = 0;
    time_t metrics_at = 0;
    unsigned reports = 0; /* the reports so far, for the break of the loop */
    (void)reports;
#ifdef RELAY_TEST
    say_levels();
#endif
    /* The batch of the console, spans and metrics each run when due; the loop never waits longer
     * than TICK_MS for the channel. */
    say("cwrelay: on, logs %s, metrics every %u s, spans %s", relay.config.logs[0] ? "yes" : "no",
        relay.config.metrics, relay.config.spans[0] && channel ? "yes" : "no");
    for (;;) {
#ifdef RELAY_BREAK_BUSY
        int busy = reports >= 3;
#else
        int busy = 0;
#endif
        int got = channel ? relay_wait(busy ? 0 : TICK_MS, &number, &length)
                          : (busy ? 0 : (nap(), 0));
        time_t now = time(NULL);
        if (got > 0) {
            enum outcome sent = send_up(SPANS, relay_buffer(), length, now);
            relay_reply(number, outcome_of(sent));
        } else if (got < 0) {
            channel = 0;
            say("cwrelay: the channel of traced is closed");
        }
        if (console && relay.config.logs[0]) {
#ifdef RELAY_TEST
            /* The test build says when the reader lost lines and how long it had not read. */
            static uint64_t last_lost, last_ms;
            uint64_t at = unix_ms(), c[4];
            relay_console_poll(at, console_line, NULL);
            relay_console_counts(c);
            if (c[0] != last_lost) {
                say("cwrelay: reader lost %llu more, %llu ms since the poll before",
                    (unsigned long long)(c[0] - last_lost), (unsigned long long)(at - last_ms));
                last_lost = c[0];
            }
            last_ms = at;
#else
            relay_console_poll(unix_ms(), console_line, NULL);
#endif
        }
        uint64_t counts[4];
        relay_console_counts(counts);
        uint64_t queued = queue.count + queue.pending;
        if (relay.config.metrics && now >= metrics_at) {
            metrics_at = now + relay.config.metrics;
            reports++;
            uint64_t kb = relay_memory_kb(), cpu = cpu_ms();
            uint64_t own[] = {relay.sent,      relay.refused,  relay.retries, relay.dropped,
                                relay.partial,   relay.refreshes, relay.circuits, queued,
                                kb,              cpu,            counts[0],     counts[1],
                                counts[2],       counts[3]};
            _Static_assert(sizeof own / sizeof own[0] == RELAY_OWN,
                           "one value for each name of otlp_metrics::names::OWN but the last");
            struct timespec t;
            struct report report;
            clock_gettime(CLOCK_REALTIME, &t);
            relay_metrics(own, relay.instance, relay.region,
                          (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec, &report);
            if (report.length)
                send_up(METRICS, report.body, report.length, now);
            say("cwrelay: metrics %zu bytes, collected in %llu us, %llu processes, source errors %llu",
                report.length, (unsigned long long)report.collect_us,
                (unsigned long long)report.processes, (unsigned long long)report.source_errors);
            say("cwrelay: console lost %llu malformed %llu refused %llu terminal %llu bytes",
                (unsigned long long)counts[0], (unsigned long long)counts[1],
                (unsigned long long)counts[2], (unsigned long long)counts[3]);
            say("cwrelay: stat sent %llu refused %llu retries %llu dropped %llu circuits %llu rss %llu kB cpu %llu ms",
                (unsigned long long)relay.sent, (unsigned long long)relay.refused,
                (unsigned long long)relay.retries, (unsigned long long)relay.dropped,
                (unsigned long long)relay.circuits, (unsigned long long)kb,
                (unsigned long long)cpu);
        }
        flush_logs(&relay, &queue, now, (unsigned)now);
    }
}
