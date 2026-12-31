/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The probe of the resolver of the C library (sub-project 6, stage 3), a
 * dynamic program on libc.so that `cargo xtask net-wget` starts from the
 * shell of boot-net.img.
 *
 *   net-dns checks                 every check below, in order
 *   net-dns first-contact A B PORT one datagram to A:9, then a TCP connect
 *                                  to B:PORT, and the time of the connect
 *   net-dns resolve NAME           the IPv4 addresses getaddrinfo gives
 *
 * The checks save /etc/resolv.conf, make it name 127.0.0.1, and fork a
 * name server of their own: a scenario per check on UDP 127.0.0.1:53 (and a
 * second socket on port 5353 that forges replies). The parent resolves
 * "t.test" through getaddrinfo and measures the time. Replies that must be
 * discarded carry 10.9.9.9; the right answer is 10.1.2.3. Every check prints
 * `net-dns: NAME ok`, then `net-dns: N checks ok`; the first failure prints
 * `net-dns: NAME failed: WHAT` and the exit code is 1.
 *
 * Built with -fno-builtin; every result is compared.
 */
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <time.h>
#include <unistd.h>

static const char *check = "start";
static void server_stop(void);
static void restore(void);
static int failing;

static void fail(const char *what)
{
	printf("net-dns: %s failed: %s errno %d\n", check, what, errno);
	fflush(stdout);
	if (!failing) {
		failing = 1;
		server_stop();
		restore();
	}
	_exit(1);
}

#define REQUIRE(cond) do { if (!(cond)) fail(#cond); } while (0)

static void on_alarm(int sig)
{
	(void)sig;
	errno = 0;
	fail("no end in time");
}

static long now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static uint32_t parse(const char *text)
{
	uint32_t ip = 0;
	for (int part = 0; part < 4; part++) {
		uint32_t n = 0;
		while (*text >= '0' && *text <= '9')
			n = n * 10 + (uint32_t)(*text++ - '0');
		ip = ip << 8 | (n & 255);
		if (*text == '.')
			text++;
	}
	return ip;
}

static struct sockaddr_in at(uint32_t ip, int port)
{
	struct sockaddr_in a;
	memset(&a, 0, sizeof a);
	a.sin_family = AF_INET;
	a.sin_port = htons((uint16_t)port);
	a.sin_addr.s_addr = htonl(ip);
	return a;
}

#define LOOPBACK 0x7f000001u
#define RESOLV "/etc/resolv.conf"

/* ---- the file ---- */

static char saved[256];
static int saved_len = -1;

static void file_read(char *buf, int size, int *len)
{
	int fd = open(RESOLV, O_RDONLY);
	if (fd < 0) {
		*len = -1;
		return;
	}
	ssize_t n = read(fd, buf, (size_t)size);
	close(fd);
	*len = n < 0 ? -1 : (int)n;
}

static void file_write(const char *text, int len)
{
	int fd = open(RESOLV, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	REQUIRE(fd >= 0);
	REQUIRE(write(fd, text, (size_t)len) == len);
	close(fd);
}

static void resolv_is(const char *text)
{
	file_write(text, (int)strlen(text));
}

static void restore(void)
{
	if (saved_len >= 0)
		file_write(saved, saved_len);
}

/* ---- the name server of the checks ---- */

enum {
	S_ANSWER = 'a', S_ID = 'i', S_SOURCE = 's', S_QUESTION = 'q', S_RETRY = 'r',
	S_SERVFAIL = 'f', S_NXDOMAIN = 'n', S_NODATA = 'd', S_SILENT = 't', S_LOOP = 'l',
	S_EIGHT = '8', S_SIXTEEN = 'x', S_CHAIN = 'c', S_TRUNC = 'u',
	S_MIX = 'm', S_COUNT = 'v', S_ALIASES = 'h',
	S_EARLY = 'e', S_SHORT = 'b', S_TCP_ID = 'j', S_STALL = 'z', S_CUT = 'k', S_EMPTY = 'w',
	S_OWNER = 'o', S_UNREADABLE = 'g', S_UNASKED = 'y', S_LATE = 'p', S_LATE_FAILURE = 'F',
};

/* The interface's own address under QEMU's user network, 10.0.2.15: a second
 * server of resolv.conf, and the source of replies that nobody asked for. */
#define OWN 0x0a00020fu

static const uint8_t RIGHT[4] = { 10, 1, 2, 3 };
static const uint8_t WRONG[4] = { 10, 9, 9, 9 };

/* A reply to the query `q` (its question ends at `qend`). `id` is the
 * number it carries; `other` replaces the name of the question; `loop`
 * makes the name of the answer a pointer to itself. */
static size_t build(uint8_t *out, const uint8_t *q, size_t qend, unsigned id, int rcode,
		    int answers, const uint8_t *address, int other, int loop)
{
	size_t n = 0;
	out[n++] = (uint8_t)(id >> 8);
	out[n++] = (uint8_t)id;
	out[n++] = 0x81;
	out[n++] = (uint8_t)(0x80 | rcode);
	out[n++] = 0; out[n++] = 1;
	out[n++] = 0; out[n++] = (uint8_t)answers;
	out[n++] = 0; out[n++] = 0; out[n++] = 0; out[n++] = 0;
	if (other) {
		static const uint8_t name[] = { 5, 'o', 't', 'h', 'e', 'r', 4, 't', 'e', 's', 't', 0 };
		memcpy(out + n, name, sizeof name);
		n += sizeof name;
		memcpy(out + n, q + qend - 4, 4);
		n += 4;
	} else {
		memcpy(out + n, q + 12, qend - 12);
		n += qend - 12;
	}
	if (answers) {
		size_t here = n;
		out[n++] = 0xC0;
		out[n++] = loop ? (uint8_t)here : 12;
		out[n++] = 0; out[n++] = 1;
		out[n++] = 0; out[n++] = 1;
		out[n++] = 0; out[n++] = 0; out[n++] = 0; out[n++] = 60;
		out[n++] = 0; out[n++] = 4;
		memcpy(out + n, address, 4);
		n += 4;
	}
	return n;
}

/* A reply with `count` A records 10.1.2.3, 10.1.2.4, ... for the name of the
 * question. Each alias prefixes a label to the question name, and the
 * A records belong to the last alias. With
 * `tc` the TC bit is set and only the first `keep` records are in the
 * datagram. */
static size_t build_many(uint8_t *out, const uint8_t *q, size_t qend, unsigned id,
			 int count, int chain, int tc, int keep)
{
	size_t n = 0;
	int put_n = tc ? keep : count;
	int records = put_n + chain;
	out[n++] = (uint8_t)(id >> 8);
	out[n++] = (uint8_t)id;
	out[n++] = (uint8_t)(0x81 | (tc ? 0x02 : 0));
	out[n++] = 0x80;
	out[n++] = 0; out[n++] = 1;
	out[n++] = (uint8_t)(records >> 8); out[n++] = (uint8_t)records;
	out[n++] = 0; out[n++] = 0; out[n++] = 0; out[n++] = 0;
	memcpy(out + n, q + 12, qend - 12);
	n += qend - 12;
	size_t owner = 12;
	for (int i = 0; i < chain; i++) {
		out[n++] = 0xC0; out[n++] = (uint8_t)owner;
		out[n++] = 0; out[n++] = 5; out[n++] = 0; out[n++] = 1;
		out[n++] = 0; out[n++] = 0; out[n++] = 0; out[n++] = 60;
		out[n++] = 0; out[n++] = 4;
		owner = n;
		out[n++] = 1; out[n++] = (uint8_t)('c' + i);
		out[n++] = 0xC0; out[n++] = 12;
	}
	for (int i = 0; i < put_n; i++) {
		out[n++] = 0xC0; out[n++] = (uint8_t)owner;
		out[n++] = 0; out[n++] = 1; out[n++] = 0; out[n++] = 1;
		/* The regional endpoint fixtures use eight A records with a five-second TTL. */
		out[n++] = 0; out[n++] = 0; out[n++] = 0; out[n++] = 5;
		out[n++] = 0; out[n++] = 4;
		out[n++] = 10; out[n++] = 1; out[n++] = 2; out[n++] = (uint8_t)(3 + i);
	}
	return n;
}

static void put(int s, const uint8_t *buf, size_t n, const struct sockaddr_in *to)
{
	sendto(s, buf, n, 0, (const struct sockaddr *)to, sizeof *to);
}

static void transfer(int fd, uint8_t *buf, size_t n, int sending)
{
	while (n) {
		ssize_t k = sending ? write(fd, buf, n) : read(fd, buf, n);
		if (k <= 0) _exit(3);
		buf += k;
		n -= (size_t)k;
	}
}

static void tcp_answer(int listener, int mode, const uint8_t *q, size_t len, int records)
{
	int fd = accept(listener, NULL, NULL);
	uint8_t size[2], query[512], reply[512 + 64 * 16];
	if (fd < 0) _exit(4);
	transfer(fd, size, 2, 0);
	if (((size_t)size[0] << 8 | size[1]) != len) _exit(5);
	transfer(fd, query, len, 0);
	if (memcmp(query, q, len)) _exit(6);
	unsigned id = (unsigned)q[0] << 8 | q[1];
	size_t n = build_many(reply, q, len, id ^ (mode == S_TCP_ID), records, 0, 0, 0);
	if (mode == S_STALL) {
		sleep(6);
	} else {
		if (mode == S_SHORT) n = 8;
		size[0] = (uint8_t)(n >> 8);
		size[1] = (uint8_t)n;
		transfer(fd, size, 1, 1);
		nanosleep(&(struct timespec){0, 2000000}, NULL);
		transfer(fd, size + 1, 1, 1);
		if (mode == S_SHORT) {
			close(fd);
			return;
		}
		transfer(fd, reply, 7, 1);
		if (mode != S_EARLY) {
			nanosleep(&(struct timespec){0, 2000000}, NULL);
			transfer(fd, reply + 7, n - 7, 1);
		}
	}
	close(fd);
}

/* Two A records: the first, 10.9.9.9, is of the name other.test; the second,
 * 10.1.2.3, of the question. */
static size_t build_owners(uint8_t *out, const uint8_t *q, size_t qend, unsigned id)
{
	static const uint8_t other[] = { 5, 'o', 't', 'h', 'e', 'r', 4, 't', 'e', 's', 't', 0 };
	static const uint8_t fields[] = { 0, 1, 0, 1, 0, 0, 0, 60, 0, 4 };
	size_t n = build(out, q, qend, id, 0, 0, RIGHT, 0, 0);
	out[7] = 2;
	memcpy(out + n, other, sizeof other);
	n += sizeof other;
	memcpy(out + n, fields, sizeof fields);
	n += sizeof fields;
	memcpy(out + n, WRONG, 4);
	n += 4;
	out[n++] = 0xC0;
	out[n++] = 12;
	memcpy(out + n, fields, sizeof fields);
	n += sizeof fields;
	memcpy(out + n, RIGHT, 4);
	return n + 4;
}

/* The child: answers on 53 as the scenario says, counts the queries and keeps
 * the source port of the last. */
static void responder(int rd, int wr, int s53, int s5353, int own)
{
	int scenario = S_ANSWER;
	int listener = -1;
	unsigned count = 0;
	uint16_t port = 0;
	/* At most 512 question bytes, eight aliases and 64 compressed A records. */
	uint8_t q[512], r[512 + (8 + 64) * 16];
	for (;;) {
		/* The second server's socket is read in one scenario only. */
		struct pollfd p[4] = {
			{ rd, POLLIN, 0 }, { s53, POLLIN, 0 }, { s5353, POLLIN, 0 },
			{ scenario == S_LATE_FAILURE ? own : -1, POLLIN, 0 },
		};
		if (poll(p, 4, -1) < 0)
			continue;
		if (p[0].revents) {
			char c;
			if (read(rd, &c, 1) != 1)
				_exit(0);
			if (c == 'P') {
				write(wr, &port, sizeof port);
			} else if (c == 'Q') {
				uint8_t n = (uint8_t)count;
				write(wr, &n, 1);
			} else {
				scenario = c;
				count = 0;
				write(wr, &c, 1);
				/* The refusal check runs before the first TCP scenario. */
				if (listener < 0 && c == S_COUNT) {
					struct sockaddr_in a = at(LOOPBACK, 53);
					listener = socket(AF_INET, SOCK_STREAM, 0);
					if (listener < 0 || bind(listener, (struct sockaddr *)&a, sizeof a)
					    || listen(listener, 4)) _exit(7);
				}
			}
		}
		if (p[2].revents) {
			struct sockaddr_in junk;
			socklen_t len = sizeof junk;
			recvfrom(s5353, q, sizeof q, 0, (struct sockaddr *)&junk, &len);
		}
		if (p[3].revents) {
			/* The second server is asked: the first one's failure comes late,
			 * and the second one's answer half a second after it. */
			struct sockaddr_in from;
			socklen_t len = sizeof from;
			ssize_t got = recvfrom(own, q, sizeof q, 0, (struct sockaddr *)&from, &len);
			size_t qend = 12;
			while (got >= 13 && qend < (size_t)got && q[qend])
				qend += (size_t)q[qend] + 1;
			qend += 5;
			if (got < 13 || qend > (size_t)got)
				continue;
			unsigned id = (unsigned)q[0] << 8 | q[1];
			count++;
			size_t n = build(r, q, qend, id, 2, 0, RIGHT, 0, 0);
			put(s53, r, n, &from);
			nanosleep(&(struct timespec){0, 500000000}, NULL);
			n = build(r, q, qend, id, 0, 1, RIGHT, 0, 0);
			put(own, r, n, &from);
			/* A query sent to the first server meanwhile is counted. */
			uint8_t again[512];
			while (recv(s53, again, sizeof again, MSG_DONTWAIT) > 0)
				count++;
		}
		if (!p[1].revents)
			continue;
		struct sockaddr_in from;
		socklen_t len = sizeof from;
		ssize_t got = recvfrom(s53, q, sizeof q, 0, (struct sockaddr *)&from, &len);
		if (got < 13)
			continue;
		size_t qend = 12;
		while (qend < (size_t)got && q[qend])
			qend += (size_t)q[qend] + 1;
		qend += 5;
		if (qend > (size_t)got)
			continue;
		unsigned id = (unsigned)q[0] << 8 | q[1];
		count++;
		port = ntohs(from.sin_port);
		size_t n;
		switch (scenario) {
		case S_SILENT:
		case S_LATE_FAILURE:
			break;
		case S_RETRY:
			if (count >= 2) {
				n = build(r, q, qend, id, 0, 1, RIGHT, 0, 0);
				put(s53, r, n, &from);
			}
			break;
		case S_ID:
			n = build(r, q, qend, id ^ 0xFFFFu, 0, 1, WRONG, 0, 0);
			put(s53, r, n, &from);
			n = build(r, q, qend, id, 0, 1, RIGHT, 0, 0);
			put(s53, r, n, &from);
			break;
		case S_OWNER:
			n = build_owners(r, q, qend, id);
			put(s53, r, n, &from);
			break;
		case S_UNREADABLE:
			n = build(r, q, qend, id, 0, 1, RIGHT, 0, count == 1);
			put(s53, r, n, &from);
			break;
		case S_LATE:
			nanosleep(&(struct timespec){1, 0}, NULL);
			n = build(r, q, qend, id, 0, 1, RIGHT, 0, 0);
			put(s53, r, n, &from);
			break;
		case S_UNASKED:
			/* The second server of resolv.conf answers before it is asked. */
			n = build(r, q, qend, id, 0, 1, WRONG, 0, 0);
			put(own, r, n, &from);
			nanosleep(&(struct timespec){0, 20000000}, NULL);
			n = build(r, q, qend, id, 0, 1, RIGHT, 0, 0);
			put(s53, r, n, &from);
			break;
		case S_SOURCE:
			n = build(r, q, qend, id, 0, 1, WRONG, 0, 0);
			put(s5353, r, n, &from);
			n = build(r, q, qend, id, 0, 1, RIGHT, 0, 0);
			put(s53, r, n, &from);
			break;
		case S_QUESTION:
			n = build(r, q, qend, id, 0, 1, WRONG, 1, 0);
			put(s53, r, n, &from);
			n = build(r, q, qend, id, 0, 1, RIGHT, 0, 0);
			put(s53, r, n, &from);
			break;
		case S_SERVFAIL:
			if (count == 1)
				n = build(r, q, qend, id, 2, 0, RIGHT, 0, 0);
			else
				n = build(r, q, qend, id, 0, 1, RIGHT, 0, 0);
			put(s53, r, n, &from);
			break;
		case S_NXDOMAIN:
			n = build(r, q, qend, id, 3, 0, RIGHT, 0, 0);
			put(s53, r, n, &from);
			break;
		case S_NODATA:
			n = build(r, q, qend, id, 0, 0, RIGHT, 0, 0);
			put(s53, r, n, &from);
			break;
		case S_EIGHT:
			n = build_many(r, q, qend, id, 8, 0, 0, 0);
			put(s53, r, n, &from);
			break;
		case S_SIXTEEN:
			n = build_many(r, q, qend, id, 16, 0, 0, 0);
			put(s53, r, n, &from);
			break;
		case S_CHAIN:
			n = build_many(r, q, qend, id, 8, 2, 0, 0);
			put(s53, r, n, &from);
			break;
		case S_COUNT:
		case S_ALIASES:
			/* The first label is n01 through n64. */
			if (qend < 21 || q[12] != 3 || q[13] != 'n')
				break;
			int k = (q[14] - '0') * 10 + q[15] - '0';
			if (k < 1 || k > (scenario == S_COUNT ? 64 : 8))
				break;
			n = build_many(r, q, qend, id, scenario == S_COUNT ? k : 8,
				       scenario == S_ALIASES ? k : 0, 0, 0);
			if (scenario == S_COUNT && k > 48) {
				/* Above 48 addresses the answer passes 800 bytes: serve the
				 * largest complete prefix with TC, the whole over TCP. */
				n = build_many(r, q, qend, id, k, 0, 1, 48);
				put(s53, r, n, &from);
				tcp_answer(listener, scenario, q, qend, k);
				count++;
				break;
			}
			put(s53, r, n, &from);
			break;
		case S_MIX:
			n = build_many(r, q, qend, id, 2, 0, 0, 0);
			/* Insert an AAAA record between the two IPv4 records. */
			memmove(r + n - 16 + 28, r + n - 16, 16);
			r[7] = 3;
			r[n - 13] = 28;
			r[n - 5] = 16;
			memset(r + n - 4, 0, 16);
			r[n + 11] = 1;
			n += 28;
			put(s53, r, n, &from);
			break;
		case S_EARLY:
		case S_SHORT:
		case S_TCP_ID:
		case S_STALL:
		case S_CUT:
		case S_TRUNC:
			n = build_many(r, q, qend, id, 8, 0, 1, 2);
			if (scenario == S_CUT || scenario == S_EARLY) {
				r[7] = 3;
				r[n++] = 0xc0;
			}
			put(s53, r, n, &from);
			if (scenario != S_TRUNC) {
				tcp_answer(listener, scenario, q, qend, 8);
				count++;
			}
			break;
		case S_EMPTY:
			/* TC set and no record at all (a server that limits the rate of its
			 * answers), and the TCP answer is cut short. */
			n = build_many(r, q, qend, id, 8, 0, 1, 0);
			put(s53, r, n, &from);
			tcp_answer(listener, S_SHORT, q, qend, 8);
			count++;
			break;
		case S_LOOP:
			n = build(r, q, qend, id, 0, 1, RIGHT, 0, 1);
			put(s53, r, n, &from);
			break;
		default:
			n = build(r, q, qend, id, 0, 1, RIGHT, 0, 0);
			put(s53, r, n, &from);
			break;
		}
	}
}

static int to_child = -1, from_child = -1;
static pid_t server = -1;

static void server_start(void)
{
	int up[2], down[2];
	REQUIRE(pipe(up) == 0 && pipe(down) == 0);
	pid_t pid = fork();
	REQUIRE(pid >= 0);
	if (pid == 0) {
		int s53 = socket(AF_INET, SOCK_DGRAM, 0);
		int s5353 = socket(AF_INET, SOCK_DGRAM, 0);
		int own = socket(AF_INET, SOCK_DGRAM, 0);
		struct sockaddr_in a = at(LOOPBACK, 53), b = at(LOOPBACK, 5353),
				   c = at(OWN, 53);
		int failed = 0;
		if (s53 < 0 || s5353 < 0 || own < 0)
			failed = 1;
		else if (bind(s53, (struct sockaddr *)&a, sizeof a) != 0)
			failed = 2;
		else if (bind(s5353, (struct sockaddr *)&b, sizeof b) != 0)
			failed = 3;
		else if (bind(own, (struct sockaddr *)&c, sizeof c) != 0)
			failed = 4;
		if (failed) {
			printf("net-dns: the name server could not bind (%d) errno %d\n", failed, errno);
			fflush(stdout);
			_exit(1);
		}
		write(down[1], "R", 1);
		responder(up[0], down[1], s53, s5353, own);
	}
	close(up[0]);
	close(down[1]);
	to_child = up[1];
	from_child = down[0];
	server = pid;
	char c = 0;
	REQUIRE(read(from_child, &c, 1) == 1 && c == 'R');
}

static void server_stop(void)
{
	if (server > 0) {
		kill(server, SIGKILL);
		waitpid(server, NULL, 0);
		server = -1;
	}
}

static void scenario(int s)
{
	char c = (char)s;
	REQUIRE(write(to_child, &c, 1) == 1);
	/* The child looks at the pipe before the socket in one poll: a question sent before it took
	 * the scenario could get the answer of the one before. */
	REQUIRE(read(from_child, &c, 1) == 1 && c == (char)s);
}

static int queries(void)
{
	uint8_t n = 0;
	REQUIRE(write(to_child, "Q", 1) == 1);
	REQUIRE(read(from_child, &n, 1) == 1);
	return n;
}

static uint16_t last_port(void)
{
	uint16_t port = 0;
	REQUIRE(write(to_child, "P", 1) == 1);
	REQUIRE(read(from_child, &port, sizeof port) == sizeof port);
	return port;
}

/* ---- the lookups ---- */

/* getaddrinfo of "t.test": the code, the first address, the time. */
static int ask(const char *name, uint8_t *address, long *ms)
{
	struct addrinfo hints, *list = NULL;
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	long began = now_ms();
	int code = getaddrinfo(name, NULL, &hints, &list);
	*ms = now_ms() - began;
	if (code == 0) {
		struct sockaddr_in *a = (struct sockaddr_in *)list->ai_addr;
		memcpy(address, &a->sin_addr, 4);
		freeaddrinfo(list);
	}
	return code;
}

/* getaddrinfo of "t.test": every address of the list, in order; the count. */
static int ask_all(const char *name, uint8_t (*list)[4], int room)
{
	struct addrinfo hints, *res = NULL;
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	int code = getaddrinfo(name, "443", &hints, &res);
	if (code != 0)
		fprintf(stderr, "lookup %s returned %d\n", name, code);
	REQUIRE(code == 0);
	int n = 0;
	for (struct addrinfo *p = res; p; p = p->ai_next) {
		struct sockaddr_in *a = (struct sockaddr_in *)p->ai_addr;
		REQUIRE(p->ai_addrlen == sizeof *a && a->sin_port == htons(443));
		if (n < room)
			memcpy(list[n], &a->sin_addr, 4);
		n++;
	}
	freeaddrinfo(res);
	return n;
}

static void want_list(const char *name, int count)
{
	uint8_t list[64][4];
	REQUIRE(ask_all(name, list, 64) == count);
	for (int i = 0; i < count; i++) {
		uint8_t want[4] = { 10, 1, 2, (uint8_t)(3 + i) };
		REQUIRE(memcmp(list[i], want, 4) == 0);
	}
}

static void want_run(int scenario_id, int count)
{
	scenario(scenario_id);
	want_list("t.test", count);
}

static void c_counts(void)
{
	scenario(S_COUNT);
	for (int i = 1; i <= 64; i++) {
		char name[32];
		snprintf(name, sizeof name, "n%02d.test", i);
		/* nNN.test: 26 + 16*48 = 794 bytes, 49 records need 810. */
		want_list(name, i);
	}
	REQUIRE(queries() == 64 + 16);
}

static void c_tcp_early(void) { want_run(S_EARLY, 2); REQUIRE(queries() == 2); }
static void c_tcp_short(void) { want_run(S_SHORT, 2); REQUIRE(queries() == 2); }
static void c_tcp_id(void) { want_run(S_TCP_ID, 2); REQUIRE(queries() == 2); }
static void c_tcp_cut(void) { want_run(S_CUT, 8); REQUIRE(queries() == 2); }
/* An empty truncated answer and no TCP answer: the server failed, the lookup is
 * EAI_AGAIN as in musl (it was EAI_NONAME). */
static void c_tcp_empty(void)
{
	uint8_t a[4]; long ms;
	scenario(S_EMPTY);
	REQUIRE(ask("t.test", a, &ms) == EAI_AGAIN);
}

static void c_tcp_stall(void)
{
	long start = now_ms();
	want_run(S_STALL, 2);
	long elapsed = now_ms() - start;
	REQUIRE(elapsed >= 4500 && elapsed < 5900);
	REQUIRE(queries() == 2);
}

static void c_aliases(void)
{
	scenario(S_ALIASES);
	for (int i = 1; i <= 8; i++) {
		char name[32];
		snprintf(name, sizeof name, "n%02d.test", i);
		want_list(name, 8);
	}
	REQUIRE(queries() == 8);
}

static void c_mixed(void) { want_run(S_MIX, 2); }

static void c_sizes(void)
{
	/* A 30-record reply has length 18 + strlen(name) + 16*30. */
	scenario(S_COUNT);
	want_list("n30.aaaa.test", 30);
	want_list("n30.aaaaa.test", 30);
	want_list("n30.aaaaaa.test", 30);
	REQUIRE(queries() == 3);
}

static void c_labels(void)
{
	static const char *const names[] = {
		"t.test", "a.t.test", "a.b.t.test", "a.b.c.t.test", "a.b.c.d.t.test",
		"1.2.3.example", "256.1.1.1", "logs.eu-central-1.amazonaws.com",
		"monitoring.eu-central-1.amazonaws.com", "xray.eu-central-1.amazonaws.com",
	};
	scenario(S_EIGHT);
	for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
		want_list(names[i], 8);
	uint8_t list[1][4];
	static const uint8_t numeric[4] = { 1, 2, 3, 4 };
	REQUIRE(ask_all("01.2.3.4", list, 1) == 1);
	REQUIRE(memcmp(list[0], numeric, 4) == 0);
	REQUIRE(queries() == (int)(sizeof names / sizeof names[0]));
}

static void c_eight(void) { want_run(S_EIGHT, 8); }
static void c_sixteen(void) { want_run(S_SIXTEEN, 16); }
static void c_chain(void) { want_run(S_CHAIN, 8); }
/* TC set: the lookup returns the 2 records of the datagram, every one a
 * real address of the set (no 0.0.0.0, no gap). */
static void c_trunc(void)
{
	uint8_t list[32][4];
	scenario(S_TRUNC);
	REQUIRE(ask_all("t.test", list, 32) == 2);
	for (int i = 0; i < 2; i++) {
		uint8_t want[4] = { 10, 1, 2, (uint8_t)(3 + i) };
		REQUIRE(memcmp(list[i], want, 4) == 0);
	}
}

static void want_right(int code, const uint8_t *address)
{
	REQUIRE(code == 0);
	REQUIRE(memcmp(address, RIGHT, 4) == 0);
}

/* A name of four labels (#1015) goes to the name server. */
static void c_fourlabels(void)
{
	uint8_t a[4]; long ms;
	scenario(S_ANSWER);
	want_right(ask("logs.eu-central-1.amazonaws.com", a, &ms), a);
	REQUIRE(queries() == 1);
	want_right(ask("a.b.c.d", a, &ms), a);
	REQUIRE(queries() == 2);
	/* the numeric flag does not resolve a name, and an address stays one */
	struct addrinfo hints, *res = NULL;
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_INET;
	hints.ai_flags = AI_NUMERICHOST;
	REQUIRE(getaddrinfo("a.b.c.d", NULL, &hints, &res) == EAI_NONAME);
	REQUIRE(getaddrinfo("10.1.2.3", NULL, &hints, &res) == 0);
	REQUIRE(memcmp(&((struct sockaddr_in *)res->ai_addr)->sin_addr, RIGHT, 4) == 0);
	freeaddrinfo(res);
	REQUIRE(queries() == 2);
}

static void c_answer(void)
{
	uint8_t a[4]; long ms;
	scenario(S_ANSWER);
	want_right(ask("t.test", a, &ms), a);
	REQUIRE(ms < 1000);
}

static void c_id(void)
{
	uint8_t a[4]; long ms;
	scenario(S_ID);
	want_right(ask("t.test", a, &ms), a);
	REQUIRE(ms < 1000);
}

static void c_source(void)
{
	uint8_t a[4]; long ms;
	scenario(S_SOURCE);
	want_right(ask("t.test", a, &ms), a);
	REQUIRE(queries() == 1);
}

static void c_question(void)
{
	uint8_t a[4]; long ms;
	scenario(S_QUESTION);
	want_right(ask("t.test", a, &ms), a);
}

static void c_retry(void)
{
	uint8_t a[4]; long ms;
	scenario(S_RETRY);
	want_right(ask("t.test", a, &ms), a);
	REQUIRE(ms >= 4500 && ms <= 6500);
	REQUIRE(queries() == 2);
}

static void c_servfail(void)
{
	uint8_t a[4]; long ms;
	scenario(S_SERVFAIL);
	want_right(ask("t.test", a, &ms), a);
	REQUIRE(ms < 1000);
	REQUIRE(queries() == 2);
}

static void c_nxdomain(void)
{
	uint8_t a[4]; long ms;
	scenario(S_NXDOMAIN);
	REQUIRE(ask("t.test", a, &ms) == EAI_NONAME);
	REQUIRE(queries() == 1);
}

static void c_nodata(void)
{
	uint8_t a[4]; long ms;
	scenario(S_NODATA);
	REQUIRE(ask("t.test", a, &ms) == EAI_NONAME);
}

static void c_timeout(void)
{
	uint8_t a[4]; long ms;
	scenario(S_SILENT);
	REQUIRE(ask("t.test", a, &ms) == EAI_AGAIN);
	REQUIRE(ms >= 9500 && ms <= 11000);
	REQUIRE(queries() == 2);
}

static void c_loop(void)
{
	uint8_t a[4]; long ms;
	scenario(S_LOOP);
	REQUIRE(ask("t.test", a, &ms) == EAI_FAIL);
	REQUIRE(ms < 1000);
}

static void c_parse(void)
{
	uint8_t a[4]; long ms;
	resolv_is("# c\n; c\nnameserver ::1\nnameserver\t127.0.0.1\n");
	scenario(S_ANSWER);
	want_right(ask("t.test", a, &ms), a);
	resolv_is("nameserver 127.0.0.1\n");
}

static int open_descriptors(void)
{
	int n = 0;
	for (int fd = 0; fd < 256; fd++)
		if (fcntl(fd, F_GETFD) != -1)
			n++;
	return n;
}

static void c_leak(void)
{
	uint8_t a[4]; long ms;
	scenario(S_ANSWER);
	int before = open_descriptors();
	for (int i = 0; i < 32; i++)
		want_right(ask("t.test", a, &ms), a);
	REQUIRE(open_descriptors() == before);
}

/* A name that cannot be asked (a label past 63 bytes, an empty label)
 * is EAI_NONAME at once, and no query goes out. */
static void c_badname(void)
{
	static char big[400];
	uint8_t a[4]; long ms;
	memset(big, 'a', sizeof big);
	strcpy(big + 300, ".com");
	scenario(S_ANSWER);
	REQUIRE(ask(big, a, &ms) == EAI_NONAME);
	REQUIRE(ms < 1000);
	REQUIRE(ask("a..test", a, &ms) == EAI_NONAME);
	REQUIRE(ms < 1000);
	REQUIRE(queries() == 0);
}

/* A record of another name is no address of the question. */
static void c_owner(void)
{
	uint8_t list[8][4];
	scenario(S_OWNER);
	REQUIRE(ask_all("t.test", list, 8) == 1);
	REQUIRE(memcmp(list[0], RIGHT, 4) == 0);
}

/* A reply that does not parse sends the query to the next server. */
static void c_unreadable(void)
{
	uint8_t a[4]; long ms;
	scenario(S_UNREADABLE);
	want_right(ask("t.test", a, &ms), a);
	REQUIRE(ms < 1000);
	REQUIRE(queries() == 2);
}

static void c_unasked(void)
{
	uint8_t a[4]; long ms;
	resolv_is("nameserver 127.0.0.1\nnameserver 10.0.2.15\n");
	scenario(S_UNASKED);
	want_right(ask("t.test", a, &ms), a);
	REQUIRE(queries() == 1);
	resolv_is("nameserver 127.0.0.1\n");
}

/* The first server says nothing for its five seconds and then fails while the
 * second one is asked: the wait for the second goes on, and no query goes back
 * to the first. */
static void c_late_failure(void)
{
	uint8_t a[4]; long ms;
	resolv_is("nameserver 127.0.0.1\nnameserver 10.0.2.15\n");
	scenario(S_LATE_FAILURE);
	want_right(ask("t.test", a, &ms), a);
	REQUIRE(queries() == 2);
	resolv_is("nameserver 127.0.0.1\n");
}

/* The source port of each lookup is drawn anew: ports that follow one another
 * would be a choice an attacker can guess. */
static void c_port(void)
{
	uint8_t a[4]; long ms;
	uint16_t ports[8];
	int close_ones = 0;
	scenario(S_ANSWER);
	for (int i = 0; i < 8; i++) {
		want_right(ask("t.test", a, &ms), a);
		ports[i] = last_port();
		REQUIRE(ports[i] >= 49152);
		if (i > 0 && (uint16_t)(ports[i] - ports[i - 1]) < 64)
			close_ones++;
	}
	REQUIRE(close_ones < 4);
}

static void *looks_up(void *arg)
{
	uint8_t a[4]; long ms;
	(void)arg;
	ask("t.test", a, &ms);
	pthread_testcancel();
	return NULL;
}

/* A thread cancelled inside a lookup leaves no descriptor behind. */
static void c_cancel(void)
{
	pthread_t thread;
	void *result = NULL;
	scenario(S_LATE);
	int before = open_descriptors();
	REQUIRE(pthread_create(&thread, NULL, looks_up, NULL) == 0);
	nanosleep(&(struct timespec){0, 300000000}, NULL);
	REQUIRE(pthread_cancel(thread) == 0);
	REQUIRE(pthread_join(thread, &result) == 0);
	REQUIRE(result == PTHREAD_CANCELED);
	REQUIRE(open_descriptors() == before);
}

static const struct {
	const char *name;
	void (*run)(void);
} CHECKS[] = {
	{ "answer", c_answer },
	{ "id", c_id },
	{ "source", c_source },
	{ "question", c_question },
	{ "retry", c_retry },
	{ "servfail", c_servfail },
	{ "nxdomain", c_nxdomain },
	{ "nodata", c_nodata },
	{ "timeout", c_timeout },
	{ "loop", c_loop },
	{ "parse", c_parse },
	{ "leak", c_leak },
	{ "badname", c_badname },
	{ "eight", c_eight },
	{ "sixteen", c_sixteen },
	{ "chain", c_chain },
	{ "trunc", c_trunc },
	{ "fourlabels", c_fourlabels },
	{ "labels", c_labels },
	{ "mixed", c_mixed },
	{ "aliases", c_aliases },
	{ "sizes", c_sizes },
	{ "counts", c_counts },
	{ "tcp-early", c_tcp_early },
	{ "tcp-short", c_tcp_short },
	{ "tcp-id", c_tcp_id },
	{ "tcp-cut", c_tcp_cut },
	{ "tcp-stall", c_tcp_stall },
	{ "tcp-empty", c_tcp_empty },
	{ "owner", c_owner },
	{ "unreadable", c_unreadable },
	{ "unasked", c_unasked },
	{ "late-failure", c_late_failure },
	{ "port", c_port },
	{ "cancel", c_cancel },
};

static int checks(void)
{
	int count = (int)(sizeof CHECKS / sizeof CHECKS[0]);
	file_read(saved, (int)sizeof saved, &saved_len);
	check = "setup";
	resolv_is("nameserver 127.0.0.1\n");
	server_start();
	for (int i = 0; i < count; i++) {
		check = CHECKS[i].name;
		alarm(40);
		CHECKS[i].run();
		alarm(0);
		printf("net-dns: %s ok\n", CHECKS[i].name);
		fflush(stdout);
	}
	server_stop();
	restore();
	printf("net-dns: %d checks ok\n", count);
	return 0;
}

/* ---- the commands for the steps of the probe ---- */

static int first_contact(const char *a, const char *b, int port)
{
	check = "first-contact";
	int u = socket(AF_INET, SOCK_DGRAM, 0);
	REQUIRE(u >= 0);
	struct sockaddr_in to = at(parse(a), 9);
	REQUIRE(sendto(u, "x", 1, 0, (struct sockaddr *)&to, sizeof to) == 1);
	int t = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(t >= 0);
	struct sockaddr_in peer = at(parse(b), port);
	long began = now_ms();
	REQUIRE(connect(t, (struct sockaddr *)&peer, sizeof peer) == 0);
	printf("net-dns: first-contact connect %ld ms\n", now_ms() - began);
	return 0;
}

static int resolve(const char *name)
{
	struct addrinfo hints, *list = NULL;
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	int code = getaddrinfo(name, NULL, &hints, &list);
	if (code != 0) {
		printf("net-dns: resolve failed: %s\n", gai_strerror(code));
		return 1;
	}
	for (struct addrinfo *p = list; p; p = p->ai_next) {
		uint8_t *b = (uint8_t *)&((struct sockaddr_in *)p->ai_addr)->sin_addr;
		printf("net-dns: resolved %d.%d.%d.%d\n", b[0], b[1], b[2], b[3]);
	}
	freeaddrinfo(list);
	return 0;
}

int main(int argc, char **argv)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = on_alarm;
	sigaction(SIGALRM, &sa, NULL);
	if (argc == 2 && strcmp(argv[1], "checks") == 0)
		return checks();
	if (argc == 5 && strcmp(argv[1], "first-contact") == 0)
		return first_contact(argv[2], argv[3], atoi(argv[4]));
	if (argc == 3 && strcmp(argv[1], "resolve") == 0)
		return resolve(argv[2]);
	printf("usage: net-dns checks | first-contact A B PORT | resolve NAME\n");
	return 2;
}
