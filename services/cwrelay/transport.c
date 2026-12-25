/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

#include "relay.h"
#include <errno.h>
#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef RELAY_TEST
/* Test builds connect to loopback only, preserving the URL, SNI and Host. */
extern const char *test_metadata, *test_tls, *test_ca;
#endif

static void wipe(void *data, size_t n)
{
    volatile unsigned char *p = data;
    while (n--)
        *p++ = 0;
}

static size_t receive(char *data, size_t size, size_t count, void *ctx)
{
    struct relay *r = ctx;
    if (!size || count > (BODY_MAX - r->used) / size)
        return 0;
    memcpy(r->body + r->used, data, size * count);
    r->used += size * count;
    r->body[r->used] = 0;
    return size * count;
}

static int append(struct curl_slist **list, const char *line)
{
    struct curl_slist *next = curl_slist_append(*list, line);
    if (!next)
        return 0;
    *list = next;
    return 1;
}

static void clear_headers(struct curl_slist *list)
{
    for (struct curl_slist *p = list; p; p = p->next)
        wipe(p->data, strlen(p->data));
    curl_slist_free_all(list);
}

#ifdef RELAY_TEST
static long long since_ms(const struct timespec *from, const struct timespec *to)
{
    return (long long)(to->tv_sec - from->tv_sec) * 1000 + (to->tv_nsec - from->tv_nsec) / 1000000;
}

static const clockid_t costs[3] = {CLOCK_MONOTONIC, CLOCK_PROCESS_CPUTIME_ID,
                                   CLOCK_THREAD_CPUTIME_ID};

/* The test build says what each request cost: over curl_easy_perform, the wall time and the
 * processor time of the program and of this thread. */
static void say_request(int tls, const struct timespec from[3], int error)
{
    struct timespec to[3];
    char line[160];
    for (int i = 0; i < 3; i++)
        clock_gettime(costs[i], &to[i]);
    snprintf(line, sizeof line, "cwrelay: request %s wall %lld ms cpu %lld ms main %lld ms error %d",
             tls ? "tls" : "imds", since_ms(&from[0], &to[0]), since_ms(&from[1], &to[1]),
             since_ms(&from[2], &to[2]), error);
    relay_say(line);
}
#endif

/* The CA bundle is read once, at the start and outside the timers of every request: parsing it is
 * most of the processor time of a first connection, work that nothing interrupts, on a share of
 * 2 % of one CPU (#1301). */
int relay_trust(struct relay *r)
{
    if (r->anchors)
        return 1;
    const char *bundle = "/etc/ssl/certs/ca-certificates.crt";
#ifdef RELAY_TEST
    bundle = test_ca;
    struct timespec from[3], to[2];
    for (int i = 0; i < 3; i++)
        clock_gettime(costs[i], &from[i]);
#endif
    /* The first context makes the library ready for the ones of curl. */
    SSL_CTX *first = SSL_CTX_new(TLS_client_method());
    X509_STORE *store = X509_STORE_new();
    /* The flags curl sets on a store it fills itself. */
    int built = first && store && X509_STORE_load_file(store, bundle) == 1 &&
                X509_STORE_set_flags(store, X509_V_FLAG_TRUSTED_FIRST | X509_V_FLAG_PARTIAL_CHAIN) == 1;
    SSL_CTX_free(first);
    ERR_clear_error();
    if (!built) {
        X509_STORE_free(store);
        relay_say("cwrelay: no trust store from the CA bundle, nothing is sent");
        return 0;
    }
    r->anchors = store;
#ifdef RELAY_TEST
    char line[96];
    for (int i = 0; i < 2; i++)
        clock_gettime(costs[i], &to[i]);
    snprintf(line, sizeof line, "cwrelay: trust store wall %lld ms cpu %lld ms",
             since_ms(&from[0], &to[0]), since_ms(&from[1], &to[1]));
    relay_say(line);
#endif
    return 1;
}

static CURLcode use_anchors(CURL *c, void *context, void *store)
{
    (void)c;
    SSL_CTX_set1_cert_store(context, store);
    return CURLE_OK;
}

/* The limits of a request over TLS. The first handshake with an endpoint takes the most processor
 * time, on a share of 2 % of one CPU. An endpoint that says nothing costs one long wait, the short
 * limits follow. */
#ifdef RELAY_BREAK_FIRST_LIMIT
/* A limit that no first handshake fits: 10 ms of processor time at the share. */
#define FIRST_CONNECT_MS 500L
#define FIRST_TOTAL_MS 750L
#endif
#ifndef FIRST_CONNECT_MS
#define FIRST_CONNECT_MS 25000L
#define FIRST_TOTAL_MS 30000L
#endif

static long request(struct relay *r, CURL **handle, int endpoint, const char *url,
                    struct curl_slist *headers, const char *sign,
                    const void *payload, size_t len)
{
    long status = 0;
    CURL *c = *handle;
    struct curl_slist *route = NULL;
    wipe(r->body, sizeof r->body);
    r->used = 0;
    r->retry_after = 0;
    if (sign && !relay_trust(r)) {
        r->transport_error = CURLE_SSL_CACERT_BADFILE;
        return 0;
    }
    if (!c)
        c = *handle = curl_easy_init();
    if (!c)
        return 0;
#define SET(k, v) do { if (curl_easy_setopt(c, CURLOPT_##k, v) != CURLE_OK) goto done; } while (0)
    SET(URL, url);
    SET(PROXY, "");
    SET(NOSIGNAL, 1L);
    SET(FOLLOWLOCATION, 0L);
    SET(HTTP_VERSION, (long)CURL_HTTP_VERSION_1_1);
    int first = endpoint >= 0 && !r->settled[endpoint];
    SET(CONNECTTIMEOUT_MS, !sign ? 2000L : first ? FIRST_CONNECT_MS : 4000L);
    SET(TIMEOUT_MS, !sign ? 1000L : first ? FIRST_TOTAL_MS : 6000L);
    SET(WRITEFUNCTION, receive);
    SET(WRITEDATA, r);
    SET(HTTPHEADER, headers);
#ifdef RELAY_TEST
    const char *to = sign ? test_tls : test_metadata;
    if (*to) {
        if (!append(&route, to))
            goto done;
        SET(CONNECT_TO, route);
    }
#endif
    if (sign) {
        SET(PROTOCOLS_STR, "https");
        SET(SSL_VERIFYPEER, 1L);
        SET(SSL_VERIFYHOST, 2L);
        SET(SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2);
        /* curl loads nothing itself; the store of `relay_trust` is all that is trusted. */
        SET(CAINFO, (char *)NULL);
        SET(CAPATH, (char *)NULL);
        SET(SSL_CTX_FUNCTION, use_anchors);
        SET(SSL_CTX_DATA, r->anchors);
        SET(AWS_SIGV4, sign);
        SET(USERNAME, r->role.id);
        SET(PASSWORD, r->role.secret);
        SET(POSTFIELDSIZE_LARGE, (curl_off_t)len);
        SET(POSTFIELDS, payload);
    } else {
        SET(PROTOCOLS_STR, "http");
        if (!r->token[0])
            SET(CUSTOMREQUEST, "PUT");
    }
#ifdef RELAY_TEST
    struct timespec from[3];
    for (int i = 0; i < 3; i++)
        clock_gettime(costs[i], &from[i]);
#endif
    r->transport_error = curl_easy_perform(c);
#ifdef RELAY_TEST
    say_request(sign != NULL, from, (int)r->transport_error);
#endif
    /* The long limit is used up by an answer or by a wait to its end; a connection that fails at
     * once (no route yet, refused) leaves it for the next try. */
    if (endpoint >= 0 &&
        (r->transport_error == CURLE_OK || r->transport_error == CURLE_OPERATION_TIMEDOUT))
        r->settled[endpoint] = 1;
    if (r->transport_error == CURLE_OK) {
        curl_off_t delay = 0;
        curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
        if (curl_easy_getinfo(c, CURLINFO_RETRY_AFTER, &delay) == CURLE_OK && delay > 0)
            r->retry_after = delay > 300 ? 300 : (long)delay;
    }
done:
    /* libcurl frees its copies of the key and the secret without wiping them; let it drop them now. */
    if (sign && c) {
        curl_easy_setopt(c, CURLOPT_USERNAME, NULL);
        curl_easy_setopt(c, CURLOPT_PASSWORD, NULL);
    }
    curl_easy_reset(c);
    curl_slist_free_all(route);
    return status;
#undef SET
}

static long metadata(struct relay *r, const char *path)
{
    char url[256], header[2112];
    int n = snprintf(url, sizeof url, "http://169.254.169.254/latest/%s", path);
    if (n < 0 || (size_t)n >= sizeof url)
        return 0;
    struct curl_slist *headers = NULL;
    if (*r->token)
        snprintf(header, sizeof header, "X-aws-ec2-metadata-token: %s", r->token);
    else
        strcpy(header, "X-aws-ec2-metadata-token-ttl-seconds: 21600");
    long code = append(&headers, header) ?
        request(r, &r->metadata, -1, url, headers, NULL, NULL, 0) : 0;
    wipe(header, sizeof header);
    clear_headers(headers);
    if (code == 401)
        r->renew = 0;
    return code;
}

static int text(struct relay *r, char *out, size_t cap)
{
    if (!r->used || r->used >= cap)
        return 0;
    for (size_t i = 0; i < r->used; i++)
        if (r->body[i] < 33 || r->body[i] > 126)
            return 0;
    memcpy(out, r->body, r->used + 1);
    return 1;
}

static int session(struct relay *r, time_t now)
{
    if (now < r->renew && *r->token)
        return 1;
    wipe(r->token, sizeof r->token);
    if (metadata(r, "api/token") != 200 || !text(r, r->token, sizeof r->token))
        return 0;
    r->renew = now + 21000;
    return 1;
}

static long get(struct relay *r, const char *path, time_t now)
{
    if (!session(r, now))
        return 0;
    long code = metadata(r, path);
    if (code == 401 && session(r, now))
        code = metadata(r, path);
    return code;
}

enum outcome load_config(struct relay *r, time_t now, int stamps, unsigned *bad_line)
{
    memset(&r->config, 0, sizeof r->config);
    *bad_line = 0;
    int fd = open("/etc/cwrelay.conf", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    int user_data = fd < 0;
    enum outcome result = REFUSED;
    if (user_data) {
        if (errno != ENOENT)
            return REFUSED;
        long code = get(r, "user-data", now);
        if (code != 200) {
            result = code == 404 ? REFUSED : RETRY;
            goto done;
        }
    } else {
        struct stat st;
        if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid || (st.st_mode & 022))
            goto done;
        r->used = 0;
        while (r->used < sizeof r->body) {
            ssize_t got = read(fd, r->body + r->used, sizeof r->body - r->used);
            if (got < 0)
                goto done;
            if (!got)
                break;
            r->used += (size_t)got;
        }
    }
    /* User data that holds a zero byte (gzip or a MIME archive) is no script and has no block: a
     * definite answer, never a reason to ask again. */
    if (memchr(r->body, 0, r->used))
        goto done;
    *bad_line = configure(&r->config, r->body, r->used, user_data);
    if (!stamps)
        r->config.spans[0] = 0;
    if (r->config.metrics || *r->config.spans || *r->config.logs)
        result = SENT;
done:
    if (fd >= 0)
        close(fd);
    wipe(r->body, sizeof r->body);
    return result;
}

/* Asks for new credentials 15 minutes before the end of those in hand. The metadata service may
 * serve the old ones until 5 minutes before their end: they stay in use, and the next ask comes
 * a minute later. */
enum outcome prepare(struct relay *r, time_t now)
{
    static struct credentials next;
    if (now < 1577836800 || now < r->circuit)
        return RETRY;
    if (r->role.expires > now + 900 || (r->role.expires > now + 30 && now < r->ask))
        return SENT;
    r->ask = now + 60;
    char region[sizeof r->region], instance[sizeof r->instance], role[65], path[128];
    enum outcome result = RETRY;
    if (get(r, "meta-data/placement/region", now) != 200 ||
        !text(r, region, sizeof region) || !valid_region(region))
        goto done;
    if (get(r, "meta-data/instance-id", now) != 200 ||
        !text(r, instance, sizeof instance) || strncmp(instance, "i-", 2) ||
        !instance[2] || strspn(instance + 2, "0123456789abcdef") != r->used - 2)
        goto done;
    strcpy(r->region, region);
    strcpy(r->instance, instance);
    long code = get(r, "meta-data/iam/security-credentials/", now);
    if (code == 404) {
        result = NO_ROLE;
        goto done;
    }
    if (code != 200 || !text(r, role, sizeof role) ||
        strspn(role, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+=,.@_-") != r->used ||
        !strcmp(role, ".") || !strcmp(role, ".."))
        goto done;
    snprintf(path, sizeof path, "meta-data/iam/security-credentials/%s", role);
    if (get(r, path, now) != 200)
        goto done;
    if (memchr(r->body, 0, r->used) || !credentials(&next, r->body) || next.expires <= now + 30 ||
        next.expires <= r->role.expires)
        goto done;
    r->role = next;
    r->refreshes++;
    result = SENT;
done:
    if (r->role.expires > now + 30)
        result = SENT;
    wipe(&next, sizeof next);
    wipe(r->body, sizeof r->body);
    return result;
}

static long post(struct relay *r, enum signal_kind kind, const void *data, size_t len)
{
    static const char *const services[] = {"logs", "monitoring", "xray"};
    static const char *const paths[] = {"/", "/v1/metrics", "/v1/traces"};
    int i = kind == SPANS ? 2 : kind == METRICS;
    char url[160], sign[128], line[8256];
    struct curl_slist *h = NULL;
    long code = 0;
    snprintf(url, sizeof url, "https://%s.%s.amazonaws.com%s", services[i], r->region, paths[i]);
    snprintf(sign, sizeof sign, "aws:amz:%s:%s", r->region, services[i]);
    snprintf(line, sizeof line, "X-Amz-Security-Token: %s", r->role.token);
    if (!append(&h, line) || !append(&h, i ? "Content-Type: application/x-protobuf" :
                                    "Content-Type: application/x-amz-json-1.1"))
        goto done;
    if (!i && !append(&h, kind == CREATE_STREAM ? "X-Amz-Target: Logs_20140328.CreateLogStream" :
                      "X-Amz-Target: Logs_20140328.PutLogEvents"))
        goto done;
    if (kind == SPANS) {
        snprintf(line, sizeof line, "x-aws-log-group: %s", r->config.spans);
        if (!append(&h, line))
            goto done;
        snprintf(line, sizeof line, "x-aws-log-stream: %s", r->instance);
        if (!append(&h, line))
            goto done;
    }
    code = request(r, &r->upstream, i, url, h, sign, data, len);
done:
    clear_headers(h);
    wipe(line, sizeof line);
    return code;
}

enum outcome deliver(struct relay *r, enum signal_kind kind, const void *data, size_t len, time_t now)
{
    if (!data || !len || (unsigned)kind > SPANS || len > (kind >= METRICS ? OTLP_MAX : 1048576) ||
        (kind <= LOGS && !*r->config.logs) || (kind == METRICS && !r->config.metrics) ||
        (kind == SPANS && !*r->config.spans))
        return REFUSED;
    for (int attempt = 0; attempt < 2; attempt++) {
        enum outcome ready = prepare(r, now);
        if (ready != SENT)
            return ready;
        long code = post(r, kind, data, len);
        if (code == 403) {
            wipe(&r->role, sizeof r->role);
            if (!attempt)
                continue;
            r->circuit = now + 300;
            r->circuits++;
            return RETRY;
        }
        if (code == 200 || (kind == CREATE_STREAM && code == 400 &&
                            strstr(r->body, "ResourceAlreadyExistsException"))) {
            if ((kind >= METRICS && r->used > 2 && r->body[0] == 10 && r->body[1] != 0) ||
                (kind == LOGS && strstr(r->body, "rejectedLogEventsInfo")))
                r->partial++;
            r->sent++;
            r->failed = 0;
            return SENT;
        }
        if (!code) {
            /* A dead endpoint: three failures to talk to it in a row open the circuit. */
            if (++r->failed >= 3) {
                r->failed = 0;
                r->circuit = now + 30;
                r->circuits++;
            }
            return RETRY;
        }
        r->failed = 0;
        if (code == 429 || code == 500 || code == 502 || code == 503 || code == 504)
            return RETRY;
        r->refused++;
        return REFUSED;
    }
    return RETRY;
}

void shutdown_relay(struct relay *r)
{
    curl_easy_cleanup(r->metadata);
    curl_easy_cleanup(r->upstream);
    X509_STORE_free(r->anchors);
    wipe(r, sizeof *r);
}
