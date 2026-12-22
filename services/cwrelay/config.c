/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

#include "relay.h"
#include <stdio.h>
#include <string.h>

static int letters(char c)
{
    return c >= 'a' && c <= 'z';
}

int valid_region(const char *s)
{
    if (!letters(*s++) || !letters(*s++) || *s++ != '-')
        return 0;
    do {
        if (!letters(*s))
            return 0;
        while (letters(*s))
            s++;
        if (*s++ != '-')
            return 0;
    } while (letters(*s));
    return *s >= '0' && *s <= '9' && !s[1];
}

static int group(char *out, const char *s)
{
    size_t n = strlen(s);
    if (*out || !n || n > GROUP_MAX || !strncmp(s, "aws/", 4))
        return 0;
    if (strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./#-") != n)
        return 0;
    memcpy(out, s, n + 1);
    return 1;
}

unsigned configure(struct config *out, const char *s, size_t len, int user_data)
{
    struct config c = {0};
    unsigned number = 0;
    int active = !user_data;
    memset(out, 0, sizeof *out);
    if (len > BODY_MAX || memchr(s, 0, len))
        return 1;
    while (len) {
        const char *end = memchr(s, '\n', len);
        size_t n = end ? (size_t)(end - s) : len;
        const char *start = s;
        number++;
        s += n + !!end;
        len -= n + !!end;
        if (n && start[n - 1] == '\r')
            n--;
        if (!active) {
            static const char marker[] = "#stafeto-cloudwatch";
            active = n == sizeof marker - 1 && !memcmp(start, marker, n);
            continue;
        }
        if (!n)
            continue;
        if (*start == '#') {
            if (user_data)
                break;
            continue;
        }
        char line[GROUP_MAX + 8];
        if (n >= sizeof line)
            return number;
        memcpy(line, start, n);
        line[n] = 0;
        if (!strncmp(line, "logs ", 5) && group(c.logs, line + 5))
            continue;
        if (!strncmp(line, "spans ", 6) && group(c.spans, line + 6))
            continue;
        if (strncmp(line, "metrics ", 8) || c.metrics || n > 12)
            return number;
        for (const char *p = line + 8; *p; p++) {
            if (*p < '0' || *p > '9')
                return number;
            c.metrics = c.metrics * 10 + (*p - '0');
        }
        if (c.metrics < 10 || c.metrics > 3600)
            return number;
    }
    *out = c;
    return 0;
}

/* IMDS supplies a flat object of strings. Reject escapes and controls in
 * these ASCII fields before any value enters a header. */
static char *space(char *p)
{
    return p + strspn(p, " \r\n\t");
}

static char *quoted(char **cursor)
{
    char *p = space(*cursor);
    if (*p != '"')
        return NULL;
    char *s = ++p;
    while (*p != '"') {
        if (*p < 32 || *p > 126 || *p == '\\')
            return NULL;
        p++;
    }
    *p = 0;
    *cursor = space(p + 1);
    return s;
}

static time_t expiration(const char *s)
{
    struct tm tm = {0};
    if (strlen(s) != 20 || sscanf(s, "%4d-%2d-%2dT%2d:%2d:%2dZ",
            &tm.tm_year, &tm.tm_mon, &tm.tm_mday, &tm.tm_hour, &tm.tm_min, &tm.tm_sec) != 6)
        return 0;
    tm.tm_year -= 1900;
    tm.tm_mon--;
    time_t t = timegm(&tm);
    char check[32];
    if (t <= 0 || !strftime(check, sizeof check, "%Y-%m-%dT%H:%M:%SZ", &tm) || strcmp(s, check))
        return 0;
    return t;
}

int credentials(struct credentials *out, char *json)
{
    enum { CODE, ID, SECRET, TOKEN, EXPIRY, FIELDS };
    const char *keys[FIELDS] = {"Code", "AccessKeyId", "SecretAccessKey", "Token", "Expiration"};
    const char *values[FIELDS] = {0};
    char *p = space(json);
    if (*p++ != '{')
        return 0;
    for (;;) {
        char *key = quoted(&p);
        if (!key || *p++ != ':')
            return 0;
        char *v = quoted(&p);
        if (!v)
            return 0;
        for (int i = 0; i < FIELDS; i++) {
            if (!strcmp(key, keys[i])) {
                if (values[i] || !*v || strchr(v, ' '))
                    return 0;
                values[i] = v;
            }
        }
        if (*p == '}')
            break;
        if (*p++ != ',')
            return 0;
    }
    for (int i = 0; i < FIELDS; i++)
        if (!values[i])
            return 0;
    time_t expires = expiration(values[EXPIRY]);
    if (*space(p + 1) || strcmp(values[CODE], "Success") || !expires ||
        strlen(values[ID]) >= sizeof out->id || strchr(values[ID], ':') ||
        strlen(values[SECRET]) >= sizeof out->secret || strlen(values[TOKEN]) >= sizeof out->token)
        return 0;
    strcpy(out->id, values[ID]);
    strcpy(out->secret, values[SECRET]);
    strcpy(out->token, values[TOKEN]);
    out->expires = expires;
    return 1;
}
