// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

/*
 * The checks of the descriptors and sockets of a process that serves many
 * (stage P4a of subproject 6): a table of 1 024 descriptors, the limit,
 * the lowest free number, 1 000 sockets, a fork and an exec with many
 * descriptors, and the buffers of the sockets by their place in the service;
 * epoll, and poll and select over more than 64 descriptors.
 * Run as a dynamic program of the image with the network service:
 *
 *   posix-net ADDRESS            every check, a line `posix-net: NAME ok` each
 *   posix-net ADDRESS NAME       the one check NAME (to find the cause of a failure)
 *   posix-net exec-child N...    the image after `exec` in the check `exec-64`:
 *                                every number named is open and does not close
 *                                on exec
 *   posix-net spawn-child FD     the image of the check `spawn-high`: FD is open
 *   posix-net epoll-child FD     the image of the check `epoll-exec`: FD is not open
 *   posix-net buffer-exec-child N the image of the check `buffer-exec`: the
 *                                service holds N shared buffers
 *   posix-net stat               the shared buffers of the network service and the
 *                                late_ready count (takes at the deadline of a parked
 *                                wait that found records), and the waits that cannot
 *                                block which the service refused (zero_busy) and whose
 *                                caller gave up (zero_out): both stay at zero
 *   posix-net dump               the service built with its feature probe-dump prints,
 *                                for each stream with an epoll record, the send queue,
 *                                the peer's window and the records (to its console)
 *   posix-net crash              asks the service built with its feature probe to fault
 *                                (`net-try restart`): `posix-net: crash sent N`; a service
 *                                without the feature answers an unknown method and goes on
 *   posix-net readfile PATH N    N reads of the file PATH by pread in 32 KiB
 *                                pieces: the time of one read of the file
 *
 * A failure prints `posix-net: NAME failed: WHAT errno N` and the exit code
 * is 1. Built with -fno-builtin; every result is compared.
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <time.h>
#include <unistd.h>
#include <stafeto/fast.h>

extern char **environ;
static const char *check = "start";
static const char *self = "/bin/posix-net";

static void fail(const char *what)
{
	printf("posix-net: %s failed: %s errno %d\n", check, what, errno);
	fflush(stdout);
	_exit(1);
}

#define REQUIRE(cond) do { if (!(cond)) fail(#cond); } while (0)

#define LOOPBACK 0x7f000001u

static struct sockaddr_in at(uint32_t ip, int port)
{
	struct sockaddr_in a;
	memset(&a, 0, sizeof a);
	a.sin_family = AF_INET;
	a.sin_port = htons((uint16_t)port);
	a.sin_addr.s_addr = htonl(ip);
	return a;
}

static long now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

static void pause_ms(long ms)
{
	struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
	nanosleep(&t, NULL);
}

/* A listener on the loopback and a port of the service's choosing. */
static int listener(int backlog, int *port)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(fd >= 0);
	struct sockaddr_in a = at(LOOPBACK, 0);
	REQUIRE(bind(fd, (struct sockaddr *)&a, sizeof a) == 0);
	REQUIRE(listen(fd, backlog) == 0);
	socklen_t len = sizeof a;
	REQUIRE(getsockname(fd, (struct sockaddr *)&a, &len) == 0);
	*port = ntohs(a.sin_port);
	return fd;
}

/* One connection on the loopback through `lis`: the two ends. */
static void pair(int lis, int port, int *client, int *server)
{
	int c = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(c >= 0);
	struct sockaddr_in a = at(LOOPBACK, port);
	REQUIRE(connect(c, (struct sockaddr *)&a, sizeof a) == 0);
	int s = accept(lis, NULL, NULL);
	REQUIRE(s >= 0);
	*client = c;
	*server = s;
}

/* Waits until `fd` can be read: a byte sent on the loopback arrives after a step of the
 * service that sends and a step that receives, so a read on a socket that does not block can
 * come first on a loaded CPU. A real loss fails at the bound. */
static void wait_in(int fd)
{
	struct pollfd pf = { fd, POLLIN, 0 };
	REQUIRE(poll(&pf, 1, 2000) == 1 && (pf.revents & POLLIN));
}

/* A byte each way, both read. */
static void exchange(int c, int s, char tag)
{
	char got = 0;
	REQUIRE(send(c, &tag, 1, 0) == 1);
	wait_in(s);
	REQUIRE(recv(s, &got, 1, 0) == 1 && got == tag);
	char back = (char)(tag ^ 0x55);
	REQUIRE(send(s, &back, 1, 0) == 1);
	wait_in(c);
	REQUIRE(recv(c, &got, 1, 0) == 1 && got == back);
}

static int wait_exit(pid_t child)
{
	int status = 0;
	REQUIRE(waitpid(child, &status, 0) == child);
	REQUIRE(WIFEXITED(status));
	if (WEXITSTATUS(status) != 0)
		printf("posix-net: %s note: a child ended with %d\n", check, WEXITSTATUS(status));
	return WEXITSTATUS(status);
}

/* Closes the descriptors from `first` up that this program opened. */
static void close_from(int first)
{
	for (int fd = first; fd < 1024; fd++)
		close(fd);
}

/* The limit as getrlimit and sysconf say it, and a hard limit that only the
 * privileged may raise. */
static void limits(void)
{
	struct rlimit r;
	REQUIRE(getrlimit(RLIMIT_NOFILE, &r) == 0);
	REQUIRE(r.rlim_cur == 1024 && r.rlim_max == 1024);
	REQUIRE(sysconf(_SC_OPEN_MAX) == (long)r.rlim_cur);
	pid_t child = fork();
	REQUIRE(child >= 0);
	if (child == 0) {
		if (setgid(1000) != 0 || setuid(1000) != 0)
			_exit(2);
		struct rlimit up = { 1024, 2048 };
		errno = 0;
		if (setrlimit(RLIMIT_NOFILE, &up) != -1 || errno != EPERM)
			_exit(3);
		_exit(0);
	}
	REQUIRE(wait_exit(child) == 0);
}

/* A soft limit of 100: the hundred and first descriptor is refused. */
static void nofile_low(void)
{
	struct rlimit saved, low;
	REQUIRE(getrlimit(RLIMIT_NOFILE, &saved) == 0);
	low = saved;
	low.rlim_cur = 100;
	REQUIRE(setrlimit(RLIMIT_NOFILE, &low) == 0);
	int made = 3;
	for (;;) {
		int fd = dup(1);
		if (fd < 0)
			break;
		REQUIRE(fd == made);
		made++;
		REQUIRE(made <= 101);
	}
	REQUIRE(errno == EMFILE);
	REQUIRE(made == 100);
	for (int fd = 3; fd < made; fd++)
		REQUIRE(close(fd) == 0);
	REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
}

/* 1 000 descriptors and the one at 1 023: the lowest free number each time. */
static void fds_1000(void)
{
	for (int i = 0; i < 1000; i++)
		REQUIRE(dup(1) == 3 + i);
	REQUIRE(dup2(1, 1023) == 1023);
	REQUIRE(dup(1) == 1003);
	REQUIRE(close(500) == 0);
	REQUIRE(dup(1) == 500);
	REQUIRE(close(1003) == 0);
	REQUIRE(close(3) == 0);
	REQUIRE(dup(1) == 3);
	/* The table is full up to its limit but for the numbers between. */
	for (int fd = 1004; fd < 1023; fd++)
		REQUIRE(dup2(1, fd) == fd);
	REQUIRE(dup(1) == 1003);
	errno = 0;
	REQUIRE(dup(1) == -1 && errno == EMFILE);
	errno = 0;
	REQUIRE(dup2(1, 1024) == -1 && errno == EBADF);
	close_from(3);
}

/* 500 connections on the loopback: 1 000 sockets alive at once. */
static void sockets_1000(void)
{
	int port;
	int lis = listener(8, &port);
	static int client[500], server[500];
	for (int i = 0; i < 500; i++)
		pair(lis, port, &client[i], &server[i]);
	for (int i = 0; i < 500; i++)
		exchange(client[i], server[i], (char)('a' + i % 26));
	/* All of them are alive after the traffic of the others. */
	for (int i = 0; i < 500; i += 7)
		exchange(server[i], client[i], (char)('A' + i % 26));
	for (int i = 0; i < 500; i++) {
		REQUIRE(close(client[i]) == 0);
		REQUIRE(close(server[i]) == 0);
	}
	REQUIRE(close(lis) == 0);
}

/* A fork of a process with 900 descriptors: the child has them all, and
 * writes into pairs whose descriptors are beyond the first 64. */
static void fork_900(void)
{
	int port;
	int lis = listener(8, &port);
	static int client[100], server[100];
	for (int i = 0; i < 100; i++)
		pair(lis, port, &client[i], &server[i]);
	int used = 3 + 1 + 200;
	int copies = 900 - used;
	for (int i = 0; i < copies; i++)
		REQUIRE(dup(client[0]) >= 0);
	/* The pairs the child writes into: the last ones, far past 64. */
	long began = now_ms();
	pid_t child = fork();
	REQUIRE(child >= 0);
	if (child == 0) {
		int bad = 0;
		for (int fd = 0; fd < 900; fd++)
			if (fcntl(fd, F_GETFD) < 0)
				bad++;
		if (bad != 0)
			_exit(2);
		for (int i = 90; i < 100; i++) {
			char b = (char)('0' + i % 10);
			if (send(client[i], &b, 1, 0) != 1)
				_exit(3);
		}
		_exit(0);
	}
	/* The child ends first, so a child that lacks the descriptors fails at its
	 * exit status. */
	REQUIRE(wait_exit(child) == 0);
	long took = now_ms() - began;
	for (int i = 90; i < 100; i++) {
		char got = 0;
		REQUIRE(recv(server[i], &got, 1, 0) == 1 && got == (char)('0' + i % 10));
	}
	printf("posix-net: fork-900 took %ld ms\n", took);
	close_from(3);
}

/* Descriptors with FD_CLOFORK are not the child's, whatever their number. */
static void clofork_many(void)
{
	int made[500];
	for (int i = 0; i < 500; i++) {
		made[i] = dup(1);
		REQUIRE(made[i] >= 0);
		REQUIRE(fcntl(made[i], F_SETFD, FD_CLOFORK) == 0);
	}
	int keep = dup(1);
	REQUIRE(keep >= 0);
	pid_t child = fork();
	REQUIRE(child >= 0);
	if (child == 0) {
		for (int i = 0; i < 500; i++) {
			errno = 0;
			if (fcntl(made[i], F_GETFD) != -1 || errno != EBADF)
				_exit(2);
		}
		if (fcntl(keep, F_GETFD) < 0)
			_exit(3);
		_exit(0);
	}
	REQUIRE(wait_exit(child) == 0);
	close_from(3);
}

/* The new image of `exec-64`: the numbers are open, and none closes on exec. */
static int exec_child(int argc, char **argv)
{
	check = "exec-child";
	for (int i = 2; i < argc; i++) {
		int fd = atoi(argv[i]);
		int flags = fcntl(fd, F_GETFD);
		REQUIRE(flags >= 0);
		REQUIRE((flags & FD_CLOEXEC) == 0);
	}
	return 0;
}

/* More than 64 descriptors that stay open across an exec: ENOMEM and the
 * process is whole; 64, with numbers up to 1 000: the new image has them. */
static void exec_64(void)
{
	/* 65 without FD_CLOEXEC: the three of the console and 62 copies. */
	for (int i = 0; i < 62; i++)
		REQUIRE(dup(1) == 3 + i);
	char *plain[] = { (char *)self, (char *)"none", NULL };
	errno = 0;
	REQUIRE(execve(self, plain, environ) == -1 && errno == ENOMEM);
	for (int fd = 0; fd < 65; fd++)
		REQUIRE(fcntl(fd, F_GETFD) >= 0);
	close_from(3);
	/* 65 different sockets: the table holds 64 of them for a call, and exec
	 * still answers ENOMEM with every descriptor alive. */
	for (int i = 0; i < 65; i++)
		REQUIRE(socket(AF_INET, SOCK_DGRAM, 0) == 3 + i);
	errno = 0;
	REQUIRE(execve(self, plain, environ) == -1 && errno == ENOMEM);
	for (int fd = 3; fd < 68; fd++)
		REQUIRE(fcntl(fd, F_GETFD) >= 0);
	close_from(3);
	/* 64: the console's three and 61 numbers spread up to 976. */
	char *args[70];
	char text[61][8];
	args[0] = (char *)self;
	args[1] = (char *)"exec-child";
	int argn = 2;
	for (int i = 1; i <= 61; i++) {
		int fd = i * 16;
		REQUIRE(dup2(1, fd) == fd);
		snprintf(text[i - 1], sizeof text[0], "%d", fd);
		args[argn++] = text[i - 1];
	}
	args[argn] = NULL;
	/* Others with FD_CLOEXEC do not count. */
	for (int i = 0; i < 200; i++) {
		int fd = dup(1);
		REQUIRE(fd >= 0);
		REQUIRE(fcntl(fd, F_SETFD, FD_CLOEXEC) == 0);
	}
	pid_t child = fork();
	REQUIRE(child >= 0);
	if (child == 0) {
		execve(self, args, environ);
		_exit(127);
	}
	REQUIRE(wait_exit(child) == 0);
	close_from(3);
}

static int spawn_child(int fd)
{
	check = "spawn-child";
	int flags = fcntl(fd, F_GETFD);
	REQUIRE(flags >= 0);
	char b = 'x';
	REQUIRE(write(fd, &b, 1) == 1);
	return 0;
}

/* posix_spawn with an action that puts a descriptor at number 900. */
static void spawn_high(void)
{
	int fds[2];
	REQUIRE(pipe(fds) == 0);
	posix_spawn_file_actions_t a;
	REQUIRE(posix_spawn_file_actions_init(&a) == 0);
	REQUIRE(posix_spawn_file_actions_adddup2(&a, fds[1], 900) == 0);
	char number[] = "900";
	char *args[] = { (char *)self, (char *)"spawn-child", number, NULL };
	pid_t child;
	REQUIRE(posix_spawn(&child, self, &a, NULL, args, environ) == 0);
	char got = 0;
	REQUIRE(read(fds[0], &got, 1) == 1 && got == 'x');
	REQUIRE(wait_exit(child) == 0);
	posix_spawn_file_actions_destroy(&a);
	close(fds[0]);
	close(fds[1]);
}

/* The sockets of the first 256 places of the service have the full buffers;
 * those past them have 4 KiB. Places are given from the lowest, so the check
 * runs before the sockets of the others fill the table (a closed stream keeps
 * its place for a while). */
static void rcvbuf_tiers(void)
{
	int fds[300];
	for (int i = 0; i < 300; i++) {
		fds[i] = socket(AF_INET, SOCK_DGRAM, 0);
		REQUIRE(fds[i] >= 0);
	}
	int value = 0;
	socklen_t len = sizeof value;
	REQUIRE(getsockopt(fds[0], SOL_SOCKET, SO_RCVBUF, &value, &len) == 0);
	REQUIRE(value >= 16384);
	len = sizeof value;
	REQUIRE(getsockopt(fds[299], SOL_SOCKET, SO_RCVBUF, &value, &len) == 0);
	REQUIRE(value == 4096);
	len = sizeof value;
	REQUIRE(getsockopt(fds[299], SOL_SOCKET, SO_SNDBUF, &value, &len) == 0);
	REQUIRE(value == 4096);
	for (int i = 0; i < 300; i++)
		REQUIRE(close(fds[i]) == 0);
}

/* 700 datagram sockets bound to port 0 take 700 ports in a row; then 100
 * binds of port 0 and 100 connects to other ports (each end has its own place
 * in the range) all find a free port, though the service tries 64 candidates
 * of its own before it looks for a free one. */
static void ephemeral_block(void)
{
	static int held[700];
	for (int i = 0; i < 700; i++) {
		held[i] = socket(AF_INET, SOCK_DGRAM, 0);
		REQUIRE(held[i] >= 0);
		struct sockaddr_in a = at(LOOPBACK, 0);
		REQUIRE(bind(held[i], (struct sockaddr *)&a, sizeof a) == 0);
	}
	static int more[200];
	for (int i = 0; i < 100; i++) {
		more[i] = socket(AF_INET, SOCK_DGRAM, 0);
		REQUIRE(more[i] >= 0);
		struct sockaddr_in a = at(LOOPBACK, 0);
		REQUIRE(bind(more[i], (struct sockaddr *)&a, sizeof a) == 0);
	}
	for (int i = 100; i < 200; i++) {
		more[i] = socket(AF_INET, SOCK_DGRAM, 0);
		REQUIRE(more[i] >= 0);
		struct sockaddr_in a = at(LOOPBACK, 9000 + 7 * i);
		REQUIRE(connect(more[i], (struct sockaddr *)&a, sizeof a) == 0);
	}
	for (int i = 0; i < 200; i++)
		REQUIRE(close(more[i]) == 0);
	for (int i = 0; i < 700; i++)
		REQUIRE(close(held[i]) == 0);
}

/* A server that restarts: with 450 accepted connections on its port, a new
 * socket with SO_REUSEADDR binds the port the listener left. */
static void bind_reuse_accepted(void)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(fd >= 0);
	int one = 1;
	REQUIRE(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0);
	struct sockaddr_in a = at(LOOPBACK, 0);
	REQUIRE(bind(fd, (struct sockaddr *)&a, sizeof a) == 0);
	REQUIRE(listen(fd, 8) == 0);
	socklen_t len = sizeof a;
	REQUIRE(getsockname(fd, (struct sockaddr *)&a, &len) == 0);
	int port = ntohs(a.sin_port);
	static int client[450], server[450];
	for (int i = 0; i < 450; i++)
		pair(fd, port, &client[i], &server[i]);
	REQUIRE(close(fd) == 0);
	int again = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(again >= 0);
	REQUIRE(setsockopt(again, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0);
	struct sockaddr_in b = at(LOOPBACK, port);
	REQUIRE(bind(again, (struct sockaddr *)&b, sizeof b) == 0);
	REQUIRE(listen(again, 8) == 0);
	REQUIRE(close(again) == 0);
	for (int i = 0; i < 450; i++) {
		REQUIRE(close(client[i]) == 0);
		REQUIRE(close(server[i]) == 0);
	}
}

/* ------------------------------------------------------------------ epoll */

static void nonblock(int fd)
{
	int flags = fcntl(fd, F_GETFL);
	REQUIRE(flags >= 0);
	REQUIRE(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
}

static int ep_new(void)
{
	int ep = epoll_create1(0);
	REQUIRE(ep >= 0);
	return ep;
}

static void ep_do(int ep, int op, int fd, uint32_t events, uint64_t data)
{
	struct epoll_event e;
	memset(&e, 0, sizeof e);
	e.events = events;
	e.data.u64 = data;
	REQUIRE(epoll_ctl(ep, op, fd, &e) == 0);
}

static void ep_add(int ep, int fd, uint32_t events, uint64_t data)
{
	ep_do(ep, EPOLL_CTL_ADD, fd, events, data);
}

/* The events of one wait; at most 64 of them come at once. */
static int ep_wait(int ep, struct epoll_event *out, int ms)
{
	return epoll_wait(ep, out, 64, ms);
}

/* Reads until the descriptor has nothing (EAGAIN). */
static void drain(int fd)
{
	char buf[256];
	for (;;) {
		ssize_t n = read(fd, buf, sizeof buf);
		if (n < 0) {
			REQUIRE(errno == EAGAIN);
			return;
		}
		REQUIRE(n > 0);
	}
}

/* Reads `want` bytes from a nonblocking descriptor, waiting for data that is
 * still in flight, and then checks that nothing more is there. Fails when the
 * bytes do not all come within 20 s. */
static void drain_bytes(int fd, size_t want)
{
	char buf[256];
	size_t got = 0;
	long end = now_ms() + 20000;
	while (got < want) {
		ssize_t n = read(fd, buf, sizeof buf);
		if (n < 0) {
			REQUIRE(errno == EAGAIN);
			REQUIRE(now_ms() < end);
			struct pollfd p = { .fd = fd, .events = POLLIN };
			REQUIRE(poll(&p, 1, 100) >= 0);
			continue;
		}
		REQUIRE(n > 0);
		got += (size_t)n;
	}
	REQUIRE(got == want);
	drain(fd);
}

/* Waits for `want` events in all, each token once (a token is below `size`);
 * `seen` counts the tokens. Fails after `ms`. */
static void collect(int ep, int want, unsigned char *seen, int size, int ms)
{
	struct epoll_event ev[64];
	int total = 0;
	long end = now_ms() + ms;
	while (total < want) {
		long left = end - now_ms();
		if (left <= 0) {
			printf("posix-net: %s failed: %d of %d events came\n", check, total, want);
			for (int i = 0; i < size; i++)
				if (!seen[i])
					printf("posix-net: missing %d\n", i);
			fflush(stdout);
		}
		REQUIRE(left > 0);
		int n = ep_wait(ep, ev, (int)left);
		REQUIRE(n >= 0);
		for (int i = 0; i < n; i++) {
			uint64_t token = ev[i].data.u64;
			REQUIRE(token < (uint64_t)size);
			REQUIRE(seen[token] == 0);
			seen[token] = 1;
			total++;
		}
	}
	REQUIRE(total == want);
}

static void epoll_basic(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int ep = epoll_create1(EPOLL_CLOEXEC);
	REQUIRE(ep >= 0);
	REQUIRE((fcntl(ep, F_GETFD) & FD_CLOEXEC) != 0);
	struct stat st;
	REQUIRE(fstat(ep, &st) == 0 && (st.st_mode & 0777) == 0600);
	struct epoll_event ev[64];
	ep_add(ep, s, EPOLLIN, 41);
	ep_add(ep, c, EPOLLOUT, 42);
	/* The client is writable at once, the server has nothing to read. */
	REQUIRE(ep_wait(ep, ev, 0) == 1);
	REQUIRE(ev[0].data.u64 == 42 && (ev[0].events & EPOLLOUT));
	REQUIRE(send(c, "a", 1, 0) == 1);
	int n = ep_wait(ep, ev, 2000);
	REQUIRE(n >= 1);
	int found = 0;
	for (int i = 0; i < n; i++)
		if (ev[i].data.u64 == 41) {
			REQUIRE(ev[i].events & EPOLLIN);
			found = 1;
		}
	REQUIRE(found && "the event of the server after a send");
	/* MOD changes the data word, DEL ends the reports. */
	ep_do(ep, EPOLL_CTL_MOD, s, EPOLLIN, 43);
	found = 0;
	n = ep_wait(ep, ev, 0);
	for (int i = 0; i < n; i++)
		if (ev[i].data.u64 == 43)
			found = 1;
	REQUIRE(found && "the event of the server after MOD");
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_DEL, s, NULL) == 0);
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_DEL, c, NULL) == 0);
	REQUIRE(ep_wait(ep, ev, 100) == 0);
	REQUIRE(close(ep) == 0);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(lis) == 0);
}

/* 100 connections and a socket of AF_UNIX in one set, by edge: every event
 * comes once, twice over. */
static void epoll_200(void)
{
	int port, lis = listener(4, &port);
	static int client[100], server[100];
	static unsigned char seen[101];
	int ep = ep_new();
	int u[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0);
	nonblock(u[0]);
	for (int i = 0; i < 100; i++) {
		pair(lis, port, &client[i], &server[i]);
		nonblock(server[i]);
		ep_add(ep, server[i], EPOLLIN | EPOLLET, (uint64_t)i);
	}
	ep_add(ep, u[0], EPOLLIN | EPOLLET, 100);
	struct epoll_event ev[64];
	REQUIRE(ep_wait(ep, ev, 0) == 0);
	for (int round = 0; round < 2; round++) {
		memset(seen, 0, sizeof seen);
		for (int i = 0; i < 100; i++)
			REQUIRE(send(client[i], "x", 1, 0) == 1);
		REQUIRE(write(u[1], "y", 1) == 1);
		collect(ep, 101, seen, 101, 10000);
		/* By edge nothing comes again. */
		REQUIRE(ep_wait(ep, ev, 200) == 0);
		for (int i = 0; i < 100; i++)
			drain(server[i]);
		drain(u[0]);
	}
	for (int i = 0; i < 100; i++) {
		REQUIRE(close(client[i]) == 0);
		REQUIRE(close(server[i]) == 0);
	}
	REQUIRE(close(u[0]) == 0 && close(u[1]) == 0 && close(ep) == 0 && close(lis) == 0);
}

/* By level a socket with bytes is reported again and again, and not once
 * they are read. */
static void epoll_lt(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int ep = ep_new();
	struct epoll_event ev[64];
	ep_add(ep, s, EPOLLIN, 7);
	REQUIRE(ep_wait(ep, ev, 0) == 0);
	REQUIRE(send(c, "ab", 2, 0) == 2);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 7);
	REQUIRE(ep_wait(ep, ev, 0) == 1 && ev[0].data.u64 == 7);
	char buf[2];
	REQUIRE(recv(s, buf, 1, 0) == 1);
	REQUIRE(ep_wait(ep, ev, 0) == 1);
	REQUIRE(recv(s, buf, 1, 0) == 1);
	/* Nothing left: no false report, and a read finds nothing. */
	REQUIRE(ep_wait(ep, ev, 0) == 0);
	REQUIRE(recv(s, buf, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
	/* A wait with no time finds the byte that is queued even while the
	 * service has steps of the wire owed after the receive: a send, a wait,
	 * a partial receive, then the wait with a zero timeout, many times. The
	 * three kinds of wait run in loops of their own, since each call gives
	 * the service the time to take its steps; poll and select go the direct
	 * way and need fewer rounds. */
	for (int kind = 0; kind < 3; kind++) {
		int misses = 0;
		int rounds = kind == 0 ? 500 : 100;
		for (int k = 0; k < rounds; k++) {
			REQUIRE(send(c, "ab", 2, 0) == 2);
			REQUIRE(ep_wait(ep, ev, 2000) == 1);
			REQUIRE(recv(s, buf, 1, 0) == 1);
			int n;
			if (kind == 0) {
				n = ep_wait(ep, ev, 0);
			} else if (kind == 1) {
				struct pollfd pf = {.fd = s, .events = POLLIN};
				n = poll(&pf, 1, 0);
			} else {
				fd_set rfds;
				FD_ZERO(&rfds);
				FD_SET(s, &rfds);
				struct timeval none = {0, 0};
				n = select(s + 1, &rfds, NULL, NULL, &none);
			}
			if (n != 1)
				misses++;
			REQUIRE(recv(s, buf, 1, 0) == 1);
		}
		if (misses != 0)
			printf("posix-net: kind %d (epoll, poll, select): %d misses of %d\n", kind, misses, rounds);
		REQUIRE(misses == 0 && "a zero wait found the byte that was queued every time");
	}
	REQUIRE(close(c) == 0 && close(s) == 0 && close(ep) == 0 && close(lis) == 0);
}

#define SO_STAFETO_HOLD 0x7358

static void *release_hold(void *arg)
{
	int fd = *(int *)arg;
	unsigned off = 0;
	pause_ms(20);
	return setsockopt(fd, SOL_SOCKET, SO_STAFETO_HOLD, &off, sizeof off) == 0 ? NULL : (void *)1;
}

/* While the steps of the network service are held (its probe build, named by
 * the environment) and a receive has left steps owed, a wait with no time
 * still reports the byte that is queued: the service parks the ordinary wait
 * behind its steps, which a wait that cannot block must not suffer. A second
 * thread lets the steps go after 20 ms. */
static void epoll_zero_held(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int ep = ep_new();
	struct epoll_event ev[64];
	char buf[2];
	ep_add(ep, s, EPOLLIN, 7);
	REQUIRE(setenv("STAFETO_NET_PROBE", "1", 1) == 0);
	unsigned on = 1, off = 0;
	if (setsockopt(s, SOL_SOCKET, SO_STAFETO_HOLD, &off, sizeof off) != 0) {
		printf("posix-net: epoll-zero-held note: skipped, the service has no probe build\n");
		unsetenv("STAFETO_NET_PROBE");
		REQUIRE(close(c) == 0 && close(s) == 0 && close(ep) == 0 && close(lis) == 0);
		return;
	}
	pthread_t releaser;
	void *status;
	/* A wait with time, parked behind the held steps, is answered when they go. */
	REQUIRE(send(c, "ab", 2, 0) == 2);
	REQUIRE(ep_wait(ep, ev, 2000) == 1);
	REQUIRE(setsockopt(s, SOL_SOCKET, SO_STAFETO_HOLD, &on, sizeof on) == 0);
	REQUIRE(recv(s, buf, 1, 0) == 1);
	REQUIRE(pthread_create(&releaser, NULL, release_hold, &s) == 0);
	REQUIRE(ep_wait(ep, ev, 5000) == 1 && ev[0].data.u64 == 7);
	REQUIRE(pthread_join(releaser, &status) == 0 && status == NULL);
	REQUIRE(recv(s, buf, 1, 0) == 1);
	/* The same with no time: the byte that is queued is reported at once. */
	for (int round = 0; round < 3; round++) {
		REQUIRE(send(c, "ab", 2, 0) == 2);
		REQUIRE(ep_wait(ep, ev, 2000) == 1);
		REQUIRE(setsockopt(s, SOL_SOCKET, SO_STAFETO_HOLD, &on, sizeof on) == 0);
		REQUIRE(recv(s, buf, 1, 0) == 1);
		REQUIRE(pthread_create(&releaser, NULL, release_hold, &s) == 0);
		int n = ep_wait(ep, ev, 0);
		REQUIRE(pthread_join(releaser, &status) == 0 && status == NULL);
		REQUIRE(n == 1 && "a zero wait with steps held reports the queued byte");
		REQUIRE(recv(s, buf, 1, 0) == 1);
	}
	unsetenv("STAFETO_NET_PROBE");
	REQUIRE(close(c) == 0 && close(s) == 0 && close(ep) == 0 && close(lis) == 0);
}

/* By edge a report comes with new bytes, and the bytes left bring none. */
static void epoll_et(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	nonblock(s);
	int ep = ep_new();
	struct epoll_event ev[64];
	ep_add(ep, s, EPOLLIN | EPOLLET, 9);
	REQUIRE(ep_wait(ep, ev, 0) == 0);
	REQUIRE(send(c, "a", 1, 0) == 1);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 9);
	REQUIRE(ep_wait(ep, ev, 200) == 0);
	REQUIRE(send(c, "b", 1, 0) == 1);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 9);
	/* Two bytes wait; one is read; no new bytes, no report. */
	char buf[2];
	REQUIRE(recv(s, buf, 1, 0) == 1);
	REQUIRE(ep_wait(ep, ev, 200) == 0);
	drain(s);
	REQUIRE(ep_wait(ep, ev, 100) == 0);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(ep) == 0 && close(lis) == 0);
}

/* #826: a stream by edge whose record is listed while its events go. A report carries IN and
 * OUT; more bytes list the record again; the program reads them and fills the send queue (no
 * event is left, the record is still listed) and a wait finds nothing; the peer reads, and the
 * acknowledgements that free room are no change of the place: OUT must be reported all the
 * same. On the loopback the window updates of the reading peer bring a look at the place with
 * no events before the room comes, which forgets `last` by itself, so the check does not fail
 * without the fix (the host test of the interest tables does); it holds the sequence. */
static void epoll_et_out(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	nonblock(s);
	nonblock(c);
	int ep = ep_new();
	struct epoll_event ev[64];
	static char block[16384];
	char buf[4096];
	memset(block, 'x', sizeof block);
	REQUIRE(send(c, "a", 1, 0) == 1);
	pause_ms(100);
	ep_add(ep, s, EPOLLIN | EPOLLOUT | EPOLLET, 9);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 9);
	REQUIRE((ev[0].events & (EPOLLIN | EPOLLOUT)) == (EPOLLIN | EPOLLOUT));
	/* More bytes: the record is listed again, and not taken. */
	REQUIRE(send(c, "b", 1, 0) == 1);
	pause_ms(100);
	/* Read them, and fill the send queue until the socket says EAGAIN. */
	while (recv(s, buf, sizeof buf, 0) > 0)
		;
	size_t sent = 0;
	int stalls = 0;
	while (stalls < 10) {
		ssize_t n = send(s, block, sizeof block, MSG_NOSIGNAL);
		if (n < 0) {
			REQUIRE(errno == EAGAIN);
			/* The stream moves bytes on to the peer meanwhile: full is the same
			 * answer for 10 tries in 20 ms steps. */
			stalls++;
			pause_ms(20);
			continue;
		}
		stalls = 0;
		sent += (size_t)n;
		REQUIRE(sent < (size_t)64 << 20);
	}
	pause_ms(100);
	/* A wait finds nothing: IN and OUT are both gone. */
	int first = ep_wait(ep, ev, 0);
	if (first != 0)
		printf("posix-net: epoll-et-out: a wait after the fill gave %d events %#x, sent %zu\n", first,
		       first > 0 ? ev[0].events : 0, sent);
	REQUIRE(first == 0);
	/* The peer reads everything: the acknowledgements free room. */
	size_t got = 0;
	long until = now_ms() + 20000;
	int out = 0;
	while (!out && now_ms() < until) {
		ssize_t n;
		while ((n = recv(c, buf, sizeof buf, 0)) > 0)
			got += (size_t)n;
		int k = ep_wait(ep, ev, 100);
		out = k == 1 && (ev[0].events & EPOLLOUT) != 0;
	}
	if (!out)
		printf("posix-net: epoll-et-out: the peer read %zu of %zu bytes and OUT never came\n", got, sent);
	REQUIRE(out && "EPOLLOUT is reported after the acknowledgements freed room");
	REQUIRE(close(c) == 0 && close(s) == 0 && close(ep) == 0 && close(lis) == 0);
}

/* A pipe by edge: the second message wakes the wait after the reader found
 * nothing (EAGAIN). */
static void epoll_et_pipe(void)
{
	int p[2];
	REQUIRE(pipe(p) == 0);
	nonblock(p[0]);
	int ep = ep_new();
	struct epoll_event ev[64];
	ep_add(ep, p[0], EPOLLIN | EPOLLET, 5);
	REQUIRE(write(p[1], "one", 3) == 3);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 5);
	REQUIRE(ep_wait(ep, ev, 100) == 0);
	drain(p[0]);
	REQUIRE(write(p[1], "two", 3) == 3);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 5);
	drain(p[0]);
	/* A socket pair of AF_UNIX the same way. */
	int u[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0);
	nonblock(u[0]);
	ep_add(ep, u[0], EPOLLIN | EPOLLET, 6);
	REQUIRE(write(u[1], "m1", 2) == 2);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 6);
	drain(u[0]);
	REQUIRE(write(u[1], "m2", 2) == 2);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 6);
	REQUIRE(close(p[0]) == 0 && close(p[1]) == 0 && close(ep) == 0);
	REQUIRE(close(u[0]) == 0 && close(u[1]) == 0);
}

static void epoll_oneshot(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int ep = ep_new();
	struct epoll_event ev[64];
	ep_add(ep, s, EPOLLIN | EPOLLONESHOT, 3);
	REQUIRE(send(c, "a", 1, 0) == 1);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 3);
	/* The bytes are still there, and the record is off. */
	REQUIRE(ep_wait(ep, ev, 200) == 0);
	ep_do(ep, EPOLL_CTL_MOD, s, EPOLLIN | EPOLLONESHOT, 4);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 4);
	REQUIRE(ep_wait(ep, ev, 200) == 0);
	/* A pipe the same way. */
	int p[2];
	REQUIRE(pipe(p) == 0);
	ep_add(ep, p[0], EPOLLIN | EPOLLONESHOT, 8);
	REQUIRE(write(p[1], "x", 1) == 1);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 8);
	REQUIRE(ep_wait(ep, ev, 200) == 0);
	REQUIRE(close(p[0]) == 0 && close(p[1]) == 0);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(ep) == 0 && close(lis) == 0);
}

/* A number that closed is no longer reported, and its record does not
 * name the socket that takes the number. */
static void epoll_close(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int ep = ep_new();
	struct epoll_event ev[64];
	ep_add(ep, s, EPOLLIN, 1);
	/* The description lives on in a copy, and the number closes. */
	int d = dup(s);
	REQUIRE(d >= 0);
	REQUIRE(close(s) == 0);
	REQUIRE(send(c, "a", 1, 0) == 1);
	REQUIRE(ep_wait(ep, ev, 300) == 0);
	errno = 0;
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_DEL, s, NULL) == -1 && errno == EBADF);
	/* The copy of the description is another number: it can be added, and
	 * the byte that came is reported for it. */
	ep_add(ep, d, EPOLLIN, 3);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 3);
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_DEL, d, NULL) == 0);
	/* The lowest number is s again, a new socket's. */
	int n = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(n == s);
	struct sockaddr_in a = at(LOOPBACK, port);
	REQUIRE(connect(n, (struct sockaddr *)&a, sizeof a) == 0);
	int peer = accept(lis, NULL, NULL);
	REQUIRE(peer >= 0);
	REQUIRE(send(peer, "b", 1, 0) == 1);
	struct pollfd pf = { n, POLLIN, 0 };
	REQUIRE(poll(&pf, 1, 2000) == 1);
	REQUIRE(ep_wait(ep, ev, 300) == 0);
	/* No record of the old number is in the way of the new one. */
	ep_add(ep, n, EPOLLIN, 2);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 2);
	REQUIRE(close(n) == 0);
	/* Sockets that come and go on the same numbers and places leave no
	 * records behind. */
	for (int k = 0; k < 40; k++) {
		int cc = socket(AF_INET, SOCK_STREAM, 0);
		REQUIRE(cc >= 0);
		REQUIRE(connect(cc, (struct sockaddr *)&a, sizeof a) == 0);
		int ss = accept(lis, NULL, NULL);
		REQUIRE(ss >= 0);
		ep_add(ep, ss, EPOLLIN, (uint64_t)(100 + k));
		REQUIRE(close(ss) == 0);
		REQUIRE(close(cc) == 0);
	}
	REQUIRE(close(peer) == 0 && close(d) == 0 && close(c) == 0);
	REQUIRE(close(ep) == 0 && close(lis) == 0);
}

/* The child of a fork has the epoll descriptor but not the set: EBADF; its
 * close succeeds; the parent's wait goes on. */
static void epoll_fork(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int ep = ep_new();
	struct epoll_event ev[64];
	ep_add(ep, s, EPOLLIN, 12);
	pid_t child = fork();
	REQUIRE(child >= 0);
	if (child == 0) {
		int bad = 0;
		errno = 0;
		if (epoll_wait(ep, ev, 8, 0) != -1 || errno != EBADF)
			bad |= 1;
		errno = 0;
		struct epoll_event e = { EPOLLIN, { .u64 = 1 } };
		if (epoll_ctl(ep, EPOLL_CTL_ADD, c, &e) != -1 || errno != EBADF)
			bad |= 2;
		if (close(ep) != 0)
			bad |= 4;
		/* The parent is waiting: this byte wakes it. */
		if (send(c, "z", 1, 0) != 1)
			bad |= 8;
		_exit(bad);
	}
	REQUIRE(ep_wait(ep, ev, 10000) == 1 && ev[0].data.u64 == 12);
	REQUIRE(wait_exit(child) == 0);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(ep) == 0 && close(lis) == 0);
}

static int epoll_child(int fd)
{
	errno = 0;
	if (fcntl(fd, F_GETFD) != -1 || errno != EBADF)
		return 1;
	/* The number is free: the next descriptor takes it. */
	int p[2];
	if (pipe(p) != 0 || p[0] > fd)
		return 2;
	return 0;
}

/* An epoll descriptor closes at exec whatever its flags: the number is free
 * in the new image. */
static void epoll_exec(void)
{
	int ep = ep_new();
	char number[16];
	snprintf(number, sizeof number, "%d", ep);
	pid_t child = fork();
	REQUIRE(child >= 0);
	if (child == 0) {
		char *argv[] = { (char *)self, "epoll-child", number, NULL };
		execv(self, argv);
		_exit(99);
	}
	REQUIRE(wait_exit(child) == 0);
	REQUIRE(close(ep) == 0);
}

static void epoll_errors(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int ep = ep_new();
	struct epoll_event e = { EPOLLIN, { .u64 = 1 } };
	ep_add(ep, s, EPOLLIN, 1);
	errno = 0;
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_ADD, s, &e) == -1 && errno == EEXIST);
	errno = 0;
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_MOD, c, &e) == -1 && errno == ENOENT);
	errno = 0;
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_DEL, c, NULL) == -1 && errno == ENOENT);
	int file = open(self, O_RDONLY);
	REQUIRE(file >= 0);
	errno = 0;
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_ADD, file, &e) == -1 && errno == EPERM);
	/* EPOLLEXCLUSIVE: an ADD with the bits Linux allows with it goes (nginx
	 * adds its listening sockets so); MOD and other bits are EINVAL. */
	struct epoll_event ex = { EPOLLIN | EPOLLEXCLUSIVE, { .u64 = 1 } };
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_ADD, c, &ex) == 0);
	errno = 0;
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_MOD, c, &ex) == -1 && errno == EINVAL);
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_DEL, c, NULL) == 0);
	struct epoll_event bad = { EPOLLIN | EPOLLEXCLUSIVE | EPOLLONESHOT, { .u64 = 1 } };
	errno = 0;
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_ADD, c, &bad) == -1 && errno == EINVAL);
	bad.events = EPOLLIN | EPOLLEXCLUSIVE | EPOLLRDHUP;
	errno = 0;
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_ADD, c, &bad) == -1 && errno == EINVAL);
	errno = 0;
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_ADD, ep, &e) == -1 && errno == EINVAL);
	int ep2 = ep_new();
	errno = 0;
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_ADD, ep2, &e) == -1 && errno == EINVAL);
	errno = 0;
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_ADD, 999, &e) == -1 && errno == EBADF);
	errno = 0;
	REQUIRE(epoll_ctl(s, EPOLL_CTL_ADD, c, &e) == -1 && errno == EINVAL);
	errno = 0;
	REQUIRE(epoll_ctl(ep, 9, c, &e) == -1 && errno == EINVAL);
	errno = 0;
	REQUIRE(epoll_wait(ep, &e, 0, 0) == -1 && errno == EINVAL);
	errno = 0;
	REQUIRE(epoll_create1(1) == -1 && errno == EINVAL);
	REQUIRE(close(file) == 0 && close(ep2) == 0 && close(ep) == 0);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(lis) == 0);
}

static void epoll_rdhup(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int ep = ep_new();
	struct epoll_event ev[64];
	ep_add(ep, s, EPOLLIN | EPOLLRDHUP, 1);
	REQUIRE(ep_wait(ep, ev, 0) == 0);
	REQUIRE(shutdown(c, SHUT_WR) == 0);
	REQUIRE(ep_wait(ep, ev, 2000) == 1);
	REQUIRE((ev[0].events & EPOLLRDHUP) && (ev[0].events & EPOLLIN));
	REQUIRE(close(c) == 0 && close(s) == 0 && close(ep) == 0 && close(lis) == 0);
}

/* A reset is an error of the socket, once. */
static void epoll_err_rst(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int ep = ep_new();
	struct epoll_event ev[64];
	ep_add(ep, c, EPOLLIN, 1);
	REQUIRE(send(c, "x", 1, 0) == 1);
	struct pollfd pf = { s, POLLIN, 0 };
	REQUIRE(poll(&pf, 1, 2000) == 1);
	/* The server closes with a byte unread: the client is reset. */
	REQUIRE(close(s) == 0);
	REQUIRE(ep_wait(ep, ev, 5000) == 1);
	REQUIRE(ev[0].events & EPOLLERR);
	int err = 0;
	socklen_t len = sizeof err;
	REQUIRE(getsockopt(c, SOL_SOCKET, SO_ERROR, &err, &len) == 0);
	REQUIRE(err == ECONNRESET);
	len = sizeof err;
	REQUIRE(getsockopt(c, SOL_SOCKET, SO_ERROR, &err, &len) == 0);
	REQUIRE(err == 0);
	REQUIRE(close(c) == 0 && close(ep) == 0 && close(lis) == 0);
}

static volatile int alarms;

static void on_alarm(int sig)
{
	(void)sig;
	alarms++;
}

/* A signal ends the wait with EINTR even with SA_RESTART; the mask of
 * epoll_pwait holds one back for the time of the wait. */
static void epoll_signal(void)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = on_alarm;
	sa.sa_flags = SA_RESTART;
	sigemptyset(&sa.sa_mask);
	REQUIRE(sigaction(SIGALRM, &sa, NULL) == 0);
	int ep = ep_new();
	int p[2];
	REQUIRE(pipe(p) == 0);
	ep_add(ep, p[0], EPOLLIN, 1);
	struct epoll_event ev[4];
	alarms = 0;
	alarm(1);
	errno = 0;
	long began = now_ms();
	REQUIRE(epoll_wait(ep, ev, 4, 8000) == -1 && errno == EINTR);
	REQUIRE(alarms == 1 && now_ms() - began < 6000);
	/* The signal is blocked; the mask of epoll_pwait lets it in for the
	 * time of the wait, and the blocked mask is back after. */
	sigset_t held, empty, after;
	sigemptyset(&held);
	sigaddset(&held, SIGALRM);
	sigemptyset(&empty);
	REQUIRE(sigprocmask(SIG_BLOCK, &held, NULL) == 0);
	alarm(1);
	errno = 0;
	REQUIRE(epoll_pwait(ep, ev, 4, 8000, &empty) == -1 && errno == EINTR);
	REQUIRE(alarms == 2);
	REQUIRE(sigprocmask(SIG_SETMASK, NULL, &after) == 0 && sigismember(&after, SIGALRM) == 1);
	/* And without the mask the same signal waits until it is unblocked. */
	alarm(1);
	REQUIRE(epoll_wait(ep, ev, 4, 1500) == 0);
	REQUIRE(alarms == 2);
	REQUIRE(sigprocmask(SIG_UNBLOCK, &held, NULL) == 0);
	for (int i = 0; i < 100 && alarms < 3; i++)
		pause_ms(20);
	REQUIRE(alarms == 3);
	sa.sa_handler = SIG_DFL;
	REQUIRE(sigaction(SIGALRM, &sa, NULL) == 0);
	REQUIRE(close(p[0]) == 0 && close(p[1]) == 0 && close(ep) == 0);
}

/* The wait of a set whose list of ready records holds 500 that report
 * nothing now (their bytes were read; more than the start and the take of a wait look at, 2 * 128): the byte that comes for the last of
 * them wakes the wait. */
static void epoll_stale_list(void)
{
	int port, lis = listener(4, &port);
	static int client[500], server[500];
	int ep = ep_new();
	for (int i = 0; i < 500; i++) {
		pair(lis, port, &client[i], &server[i]);
		nonblock(server[i]);
		ep_add(ep, server[i], EPOLLIN, (uint64_t)i);
		REQUIRE(send(client[i], "x", 1, 0) == 1);
	}
	struct epoll_event ev[64];
	static unsigned char seen[500];
	int total = 0, last = -1;
	long end = now_ms() + 50000;
	while (total < 500) {
		REQUIRE(now_ms() < end);
		int n = ep_wait(ep, ev, 1000);
		REQUIRE(n >= 0);
		for (int i = 0; i < n; i++) {
			if (!seen[ev[i].data.u64]) {
				seen[ev[i].data.u64] = 1;
				total++;
			}
			last = (int)ev[i].data.u64;
		}
	}
	for (int i = 0; i < 500; i++)
		drain(server[i]);
	/* The last record reported is the last in the list. */
	REQUIRE(last >= 0);
	REQUIRE(send(client[last], "y", 1, 0) == 1);
	long began = now_ms();
	int n = ep_wait(ep, ev, 5000);
	REQUIRE(n == 1 && ev[0].data.u64 == (uint64_t)last);
	REQUIRE(now_ms() - began < 1000);
	for (int i = 0; i < 500; i++) {
		REQUIRE(close(client[i]) == 0);
		REQUIRE(close(server[i]) == 0);
	}
	REQUIRE(close(ep) == 0 && close(lis) == 0);
}

/* A record by edge for IN and OUT: OUT comes once, and a byte brings IN
 * alone; a write to a full buffer, drained by the peer, brings OUT again. */
static void epoll_et_inout(void)
{
	int u[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0);
	nonblock(u[0]);
	int ep = ep_new();
	struct epoll_event ev[64];
	ep_add(ep, u[0], EPOLLIN | EPOLLOUT | EPOLLET, 1);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].events == EPOLLOUT);
	REQUIRE(write(u[1], "b", 1) == 1);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].events == EPOLLIN);
	REQUIRE(ep_wait(ep, ev, 200) == 0);
	drain(u[0]);
	/* A socket of the service the same way: fill, drain, one OUT. */
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	nonblock(c);
	nonblock(s);
	ep_add(ep, c, EPOLLIN | EPOLLOUT | EPOLLET, 2);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 2 && ev[0].events == EPOLLOUT);
	static char block[800];
	memset(block, 'f', sizeof block);
	/* Write until EAGAIN; room that came while the buffer filled is reported
	 * (once) and written again, until a write finds none and all is quiet. */
	int quiet = 0;
	size_t sent = 0;
	for (int round = 0; round < 30 && !quiet; round++) {
		for (;;) {
			ssize_t n = send(c, block, sizeof block, 0);
			if (n < 0) {
				REQUIRE(errno == EAGAIN);
				break;
			}
			sent += (size_t)n;
		}
		quiet = ep_wait(ep, ev, 300) == 0;
	}
	REQUIRE(quiet);
	/* Read every byte that was sent: data still in flight must not end the
	 * drain early and leave a second OUT for the check below. */
	drain_bytes(s, sent);
	REQUIRE(ep_wait(ep, ev, 3000) == 1 && ev[0].data.u64 == 2 && (ev[0].events & EPOLLOUT));
	REQUIRE(ep_wait(ep, ev, 300) == 0);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(lis) == 0);
	REQUIRE(close(u[0]) == 0 && close(u[1]) == 0 && close(ep) == 0);
}

/* A listening socket in a set: two connections are one report by level,
 * and none once both are accepted. */
static void epoll_listener(void)
{
	int port, lis = listener(4, &port);
	int ep = ep_new();
	struct epoll_event ev[64];
	ep_add(ep, lis, EPOLLIN, 1);
	REQUIRE(ep_wait(ep, ev, 0) == 0);
	struct sockaddr_in a = at(LOOPBACK, port);
	int c1 = socket(AF_INET, SOCK_STREAM, 0);
	int c2 = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(c1 >= 0 && c2 >= 0);
	REQUIRE(connect(c1, (struct sockaddr *)&a, sizeof a) == 0);
	REQUIRE(connect(c2, (struct sockaddr *)&a, sizeof a) == 0);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && ev[0].data.u64 == 1 && (ev[0].events & EPOLLIN));
	int s1 = accept(lis, NULL, NULL);
	REQUIRE(s1 >= 0);
	REQUIRE(ep_wait(ep, ev, 2000) == 1);
	int s2 = accept(lis, NULL, NULL);
	REQUIRE(s2 >= 0);
	REQUIRE(ep_wait(ep, ev, 300) == 0);
	REQUIRE(close(c1) == 0 && close(c2) == 0 && close(s1) == 0 && close(s2) == 0);
	REQUIRE(close(ep) == 0 && close(lis) == 0);
}

static int thread_ep;
static int thread_events;
static int thread_errno;

static void *thread_waiter(void *arg)
{
	(void)arg;
	struct epoll_event ev[8];
	thread_events = epoll_wait(thread_ep, ev, 8, 5000);
	thread_errno = errno;
	return NULL;
}

/* One thread waits while another adds a socket that is ready already: the
 * event reaches the waiter (it is not lost between the add and its answer). */
static void epoll_threads(void)
{
	int port, lis = listener(4, &port);
	thread_ep = ep_new();
	for (int round = 0; round < 40; round++) {
		int c, s;
		pair(lis, port, &c, &s);
		REQUIRE(send(c, "t", 1, 0) == 1);
		struct pollfd pf = { s, POLLIN, 0 };
		REQUIRE(poll(&pf, 1, 2000) == 1);
		pthread_t waiter;
		thread_events = -2;
		REQUIRE(pthread_create(&waiter, NULL, thread_waiter, NULL) == 0);
		pause_ms(round % 4);
		ep_add(thread_ep, s, EPOLLIN | EPOLLET, (uint64_t)round);
		REQUIRE(pthread_join(waiter, NULL) == 0);
		if (thread_events != 1) {
			/* The add reported it, or the wait did: one of them has it. */
			struct epoll_event ev[8];
			printf("posix-net: epoll-threads failed: the waiter got %d, errno %d\n", thread_events, thread_errno);
			REQUIRE(thread_events == 0 || thread_events == -1);
			REQUIRE(ep_wait(thread_ep, ev, 0) == 0);
			fail("an event of an add was lost");
		}
		REQUIRE(epoll_ctl(thread_ep, EPOLL_CTL_DEL, s, NULL) == 0);
		REQUIRE(close(c) == 0 && close(s) == 0);
	}
	REQUIRE(close(thread_ep) == 0 && close(lis) == 0);
}

/* The writer of wait-churn: bytes on a socket of the network service and on a
 * socket of the pipe service at odd moments, so that the answers to the waits
 * of the main thread come late, from the other CPU. */
static volatile int churn_stop;
static int churn_tcp, churn_unix;

static void *churn_writer(void *arg)
{
	(void)arg;
	for (unsigned n = 0; !churn_stop; n++) {
		struct timespec t = { 0, (long)(n % 4) * 100000L };
		nanosleep(&t, NULL);
		(void)send(churn_tcp, "t", 1, MSG_DONTWAIT);
		(void)send(churn_unix, "u", 1, MSG_DONTWAIT);
	}
	return NULL;
}

/* Many waits with short timeouts while answers come late: every poll, select
 * and epoll_wait leaves its notification sessions behind on the thread's
 * channel, and with 1 024 places taken the next wait failed with EAGAIN
 * (stafeto-design#569). None may fail. */
static void wait_churn(void)
{
	int port, lis = listener(4, &port);
	int c, s, u[2];
	pair(lis, port, &c, &s);
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0);
	nonblock(s);
	nonblock(u[1]);
	int ep = ep_new();
	ep_add(ep, s, EPOLLIN, 1);
	ep_add(ep, u[1], EPOLLIN, 2);
	churn_tcp = c;
	churn_unix = u[0];
	churn_stop = 0;
	pthread_t writer;
	REQUIRE(pthread_create(&writer, NULL, churn_writer, NULL) == 0);
	char buf[256];
	for (int i = 0; i < 4000; i++) {
		int n = -1;
		switch (i % 3) {
		case 0: {
			struct pollfd pf[2] = { { s, POLLIN, 0 }, { u[1], POLLIN, 0 } };
			n = poll(pf, 2, 1);
			break;
		}
		case 1: {
			struct epoll_event ev[8];
			n = epoll_wait(ep, ev, 8, 1);
			break;
		}
		default: {
			fd_set rd;
			FD_ZERO(&rd);
			FD_SET(s, &rd);
			FD_SET(u[1], &rd);
			struct timeval tv = { 0, 1000 };
			n = select((s > u[1] ? s : u[1]) + 1, &rd, NULL, NULL, &tv);
			break;
		}
		}
		if (n < 0) {
			printf("posix-net: wait-churn failed at wait %d: errno %d\n", i, errno);
			fflush(stdout);
		}
		REQUIRE(n >= 0);
		while (recv(s, buf, sizeof buf, MSG_DONTWAIT) > 0)
			;
		while (recv(u[1], buf, sizeof buf, MSG_DONTWAIT) > 0)
			;
	}
	churn_stop = 1;
	REQUIRE(pthread_join(writer, NULL) == 0);
	REQUIRE(close(ep) == 0 && close(c) == 0 && close(s) == 0);
	REQUIRE(close(u[0]) == 0 && close(u[1]) == 0 && close(lis) == 0);
}

#define PAIRS 500
static int cl[PAIRS], sv[PAIRS];

/* PAIRS connections through one listener. */
static void many_pairs(void)
{
	int port, lis = listener(4, &port);
	for (int i = 0; i < PAIRS; i++)
		pair(lis, port, &cl[i], &sv[i]);
	REQUIRE(close(lis) == 0);
}

static void close_pairs(void)
{
	for (int i = 0; i < PAIRS; i++) {
		REQUIRE(close(cl[i]) == 0);
		REQUIRE(close(sv[i]) == 0);
	}
}

/* A poll of 1 000 descriptors goes through the service's engine. */
static void poll_1000(void)
{
	many_pairs();
	static struct pollfd fds[2 * PAIRS];
	for (int i = 0; i < PAIRS; i++) {
		fds[2 * i] = (struct pollfd){ cl[i], POLLIN, 0 };
		fds[2 * i + 1] = (struct pollfd){ sv[i], POLLIN, 0 };
	}
	REQUIRE(poll(fds, 2 * PAIRS, 0) == 0);
	for (int i = 0; i < 10; i++)
		REQUIRE(send(cl[i * 50], "x", 1, 0) == 1);
	/* The bytes cross the loopback: wait until all ten are in. */
	long began = now_ms();
	int ready = 0;
	while (ready < 10 && now_ms() - began < 5000) {
		for (int i = 0; i < 2 * PAIRS; i++)
			fds[i].revents = 0;
		ready = poll(fds, 2 * PAIRS, 1000);
		REQUIRE(ready >= 0);
	}
	long took = now_ms() - began;
	REQUIRE(ready == 10);
	for (int i = 0; i < 2 * PAIRS; i++) {
		int want = (i % 2 == 1 && (i / 2) % 50 == 0);
		REQUIRE((fds[i].revents != 0) == want);
		if (want)
			REQUIRE(fds[i].revents == POLLIN);
	}
	printf("posix-net: poll-1000 took %ld ms\n", took);
	/* Every socket can send. */
	for (int i = 0; i < 2 * PAIRS; i++) {
		fds[i].events = POLLOUT;
		fds[i].revents = 0;
	}
	REQUIRE(poll(fds, 2 * PAIRS, 1000) == 2 * PAIRS);
	for (int i = 0; i < 2 * PAIRS; i++)
		REQUIRE(fds[i].revents == POLLOUT);
	/* A descriptor that is no descriptor, and a number twice. */
	fds[0] = (struct pollfd){ 1020, POLLIN, 0 };
	fds[1] = (struct pollfd){ sv[0], POLLIN, 0 };
	fds[2] = (struct pollfd){ sv[0], POLLOUT, 0 };
	for (int i = 3; i < 2 * PAIRS; i++)
		fds[i] = (struct pollfd){ -1, 0, 0 };
	REQUIRE(poll(fds, 2 * PAIRS, 1000) == 3);
	REQUIRE(fds[0].revents == POLLNVAL && fds[1].revents == POLLIN && fds[2].revents == POLLOUT);
	/* Two numbers of one description. */
	int copy = dup(sv[0]);
	REQUIRE(copy >= 0);
	fds[0] = (struct pollfd){ sv[0], POLLIN, 0 };
	fds[1] = (struct pollfd){ copy, POLLIN | POLLOUT, 0 };
	fds[2] = (struct pollfd){ -1, 0, 0 };
	REQUIRE(poll(fds, 2 * PAIRS, 1000) == 2);
	REQUIRE(fds[0].revents == POLLIN && fds[1].revents == (POLLIN | POLLOUT));
	REQUIRE(close(copy) == 0);
	close_pairs();
}

static void select_high(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	REQUIRE(dup2(s, 900) == 900);
	fd_set rd;
	struct timeval none = { 0, 0 };
	FD_ZERO(&rd);
	FD_SET(900, &rd);
	REQUIRE(select(901, &rd, NULL, NULL, &none) == 0);
	REQUIRE(send(c, "a", 1, 0) == 1);
	struct timeval first = { 2, 0 };
	FD_ZERO(&rd);
	FD_SET(900, &rd);
	REQUIRE(select(901, &rd, NULL, NULL, &first) == 1 && FD_ISSET(900, &rd));
	/* More than 64 named: seventy sockets and the high number. */
	static int a[35], b[35];
	for (int i = 0; i < 35; i++)
		pair(lis, port, &a[i], &b[i]);
	REQUIRE(send(a[20], "q", 1, 0) == 1);
	struct timeval wait = { 3, 0 };
	FD_ZERO(&rd);
	for (int i = 0; i < 35; i++) {
		FD_SET(a[i], &rd);
		FD_SET(b[i], &rd);
	}
	FD_SET(900, &rd);
	int n = select(901, &rd, NULL, NULL, &wait);
	REQUIRE(n == 2);
	REQUIRE(FD_ISSET(b[20], &rd) && FD_ISSET(900, &rd));
	for (int i = 0; i < 35; i++) {
		REQUIRE(close(a[i]) == 0);
		REQUIRE(close(b[i]) == 0);
	}
	REQUIRE(close(900) == 0 && close(c) == 0 && close(s) == 0 && close(lis) == 0);
}

/* The bytes ready to read of a stream, and the next datagram's length. */
static void fionread(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int n = -1;
	REQUIRE(ioctl(s, FIONREAD, &n) == 0 && n == 0);
	static char block[4096];
	memset(block, 'k', sizeof block);
	REQUIRE(send(c, block, sizeof block, MSG_WAITALL) == (ssize_t)sizeof block);
	long end = now_ms() + 5000;
	for (;;) {
		REQUIRE(ioctl(s, FIONREAD, &n) == 0);
		if (n == 4096 || now_ms() > end)
			break;
		pause_ms(10);
	}
	REQUIRE(n == 4096);
	char buf[100];
	REQUIRE(recv(s, buf, sizeof buf, 0) == (ssize_t)sizeof buf);
	REQUIRE(ioctl(s, FIONREAD, &n) == 0 && n == 4096 - 100);
	int u1 = socket(AF_INET, SOCK_DGRAM, 0);
	int u2 = socket(AF_INET, SOCK_DGRAM, 0);
	REQUIRE(u1 >= 0 && u2 >= 0);
	struct sockaddr_in a = at(LOOPBACK, 0);
	REQUIRE(bind(u2, (struct sockaddr *)&a, sizeof a) == 0);
	socklen_t len = sizeof a;
	REQUIRE(getsockname(u2, (struct sockaddr *)&a, &len) == 0);
	REQUIRE(ioctl(u2, FIONREAD, &n) == 0 && n == 0);
	REQUIRE(sendto(u1, block, 300, 0, (struct sockaddr *)&a, sizeof a) == 300);
	end = now_ms() + 5000;
	for (;;) {
		REQUIRE(ioctl(u2, FIONREAD, &n) == 0);
		if (n == 300 || now_ms() > end)
			break;
		pause_ms(10);
	}
	REQUIRE(n == 300);
	REQUIRE(recv(u2, block, sizeof block, 0) == 300);
	REQUIRE(ioctl(u2, FIONREAD, &n) == 0 && n == 0);
	int p[2];
	REQUIRE(pipe(p) == 0);
	errno = 0;
	REQUIRE(ioctl(p[0], FIONREAD, &n) == -1 && errno == ENOTTY);
	REQUIRE(close(p[0]) == 0 && close(p[1]) == 0);
	REQUIRE(close(u1) == 0 && close(u2) == 0);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(lis) == 0);
}

/* 1 000 sockets in one set: each gets a byte from its peer and every event
 * comes. The time from the writes to the last event is printed. */
static void epoll_1000(void)
{
	many_pairs();
	static unsigned char seen[2 * PAIRS];
	int ep = ep_new();
	for (int i = 0; i < PAIRS; i++) {
		nonblock(cl[i]);
		nonblock(sv[i]);
		ep_add(ep, cl[i], EPOLLIN | EPOLLET, (uint64_t)(2 * i));
		ep_add(ep, sv[i], EPOLLIN | EPOLLET, (uint64_t)(2 * i + 1));
	}
	struct epoll_event ev[64];
	REQUIRE(ep_wait(ep, ev, 0) == 0);
	long began = now_ms();
	for (int i = 0; i < PAIRS; i++) {
		REQUIRE(send(cl[i], "c", 1, 0) == 1);
		REQUIRE(send(sv[i], "s", 1, 0) == 1);
	}
	collect(ep, 2 * PAIRS, seen, 2 * PAIRS, 60000);
	long took = now_ms() - began;
	REQUIRE(ep_wait(ep, ev, 200) == 0);
	printf("posix-net: epoll-1000 took %ld ms\n", took);
	REQUIRE(close(ep) == 0);
	close_pairs();
}


/* ---- stage P4a-3: servers and SCM_RIGHTS ---- */

#define SO_STAFETO_PASSES 0x7350

/* The handles of passes the pipe service holds, as `fd` (a socket of AF_UNIX)
 * tells. */
static int passes_held(int fd)
{
	int value = -1;
	socklen_t len = sizeof value;
	REQUIRE(getsockopt(fd, SOL_SOCKET, SO_STAFETO_PASSES, &value, &len) == 0);
	return value;
}

/* Waits until the pass count seen through `fd` is `want` (the handles of
 * messages whose socket went close in steps of their own). */
static void passes_become(int fd, int want, long ms)
{
	long end = now_ms() + ms;
	while (passes_held(fd) != want) {
		REQUIRE(now_ms() < end);
		pause_ms(10);
	}
}

/* Whether the peer `c` of a socket sees the end of the stream: its other
 * end was closed by every holder (`ms` to see it). */
static int sees_end(int c, long ms)
{
	struct pollfd pf = { c, POLLIN, 0 };
	if (poll(&pf, 1, (int)ms) != 1)
		return 0;
	char b;
	return recv(c, &b, 1, 0) == 0;
}

/* Sends the descriptors `fds` (n of them) in one message of one byte. */
static ssize_t send_fds(int u, const int *fds, int n)
{
	char data = 'm';
	struct iovec iov = { &data, 1 };
	char ctl[CMSG_SPACE(sizeof(int) * 8)];
	memset(ctl, 0, sizeof ctl);
	struct msghdr m;
	memset(&m, 0, sizeof m);
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	m.msg_control = ctl;
	m.msg_controllen = CMSG_SPACE(sizeof(int) * n);
	struct cmsghdr *h = CMSG_FIRSTHDR(&m);
	h->cmsg_level = SOL_SOCKET;
	h->cmsg_type = SCM_RIGHTS;
	h->cmsg_len = CMSG_LEN(sizeof(int) * n);
	memcpy(CMSG_DATA(h), fds, sizeof(int) * n);
	return sendmsg(u, &m, 0);
}

/* Receives one message into `fds` (room for `room`); the count, -1 on an
 * error; `flags` gets msg_flags. */
static int recv_fds(int u, int *fds, int room, int *flags)
{
	char data;
	struct iovec iov = { &data, 1 };
	char ctl[CMSG_SPACE(sizeof(int) * 8)];
	memset(ctl, 0, sizeof ctl);
	struct msghdr m;
	memset(&m, 0, sizeof m);
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	m.msg_control = ctl;
	/* Room for exactly `room` descriptors: CMSG_SPACE would pad to one more. */
	m.msg_controllen = CMSG_LEN(sizeof(int) * room);
	if (recvmsg(u, &m, 0) != 1)
		return -1;
	if (flags)
		*flags = m.msg_flags;
	struct cmsghdr *h = CMSG_FIRSTHDR(&m);
	if (!h)
		return 0;
	REQUIRE(h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS);
	int n = (int)((h->cmsg_len - CMSG_LEN(0)) / sizeof(int));
	memcpy(fds, CMSG_DATA(h), sizeof(int) * n);
	return n;
}

/* A second `listen` with a larger backlog builds the queue up to it: six
 * connections complete with nobody accepting. */
static void listen_again(void)
{
	int port, lis = listener(1, &port);
	REQUIRE(listen(lis, 6) == 0);
	struct sockaddr_in a = at(LOOPBACK, port);
	int c[6];
	for (int i = 0; i < 6; i++) {
		c[i] = socket(AF_INET, SOCK_STREAM, 0);
		REQUIRE(c[i] >= 0);
		nonblock(c[i]);
		errno = 0;
		REQUIRE(connect(c[i], (struct sockaddr *)&a, sizeof a) == -1 && errno == EINPROGRESS);
	}
	for (int i = 0; i < 6; i++) {
		struct pollfd pf = { c[i], POLLOUT, 0 };
		REQUIRE(poll(&pf, 1, 700) == 1 && (pf.revents & POLLOUT) && !(pf.revents & (POLLERR | POLLHUP)));
	}
	int s[6];
	for (int i = 0; i < 6; i++) {
		s[i] = accept(lis, NULL, NULL);
		REQUIRE(s[i] >= 0);
	}
	for (int i = 0; i < 6; i++)
		REQUIRE(close(c[i]) == 0 && close(s[i]) == 0);
	REQUIRE(close(lis) == 0);
}

/* A SYN to a full queue is dropped without a reset: the second
 * connect stays under way and goes through once an accept makes room. */
static void syn_full(void)
{
	int port, lis = listener(1, &port);
	struct sockaddr_in a = at(LOOPBACK, port);
	int c1 = socket(AF_INET, SOCK_STREAM, 0);
	int c2 = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(c1 >= 0 && c2 >= 0);
	REQUIRE(connect(c1, (struct sockaddr *)&a, sizeof a) == 0);
	nonblock(c2);
	errno = 0;
	REQUIRE(connect(c2, (struct sockaddr *)&a, sizeof a) == -1 && errno == EINPROGRESS);
	/* No reset: nothing is reported on c2 for a while. */
	struct pollfd pf = { c2, POLLOUT, 0 };
	REQUIRE(poll(&pf, 1, 400) == 0);
	int err = -1;
	socklen_t len = sizeof err;
	REQUIRE(getsockopt(c2, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0);
	int s1 = accept(lis, NULL, NULL);
	REQUIRE(s1 >= 0);
	/* The SYN comes again and finds room. */
	pf.revents = 0;
	REQUIRE(poll(&pf, 1, 8000) == 1 && (pf.revents & POLLOUT) && !(pf.revents & POLLERR));
	int s2 = accept(lis, NULL, NULL);
	REQUIRE(s2 >= 0);
	exchange(c2, s2, 'w');
	REQUIRE(close(c1) == 0 && close(c2) == 0 && close(s1) == 0 && close(s2) == 0);
	REQUIRE(close(lis) == 0);
}

/* A new connection on the four of a connection the server closed first (in
 * TIME-WAIT) is accepted at once. */
static void timewait_syn(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	struct sockaddr_in me;
	socklen_t len = sizeof me;
	REQUIRE(getsockname(c, (struct sockaddr *)&me, &len) == 0);
	exchange(c, s, 'a');
	/* The server closes first and stays in TIME-WAIT; the client follows. */
	REQUIRE(close(s) == 0);
	REQUIRE(sees_end(c, 3000));
	REQUIRE(close(c) == 0);
	pause_ms(100);
	int c2 = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(c2 >= 0);
	int one = 1;
	REQUIRE(setsockopt(c2, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0);
	REQUIRE(bind(c2, (struct sockaddr *)&me, sizeof me) == 0);
	struct sockaddr_in a = at(LOOPBACK, port);
	nonblock(c2);
	long began = now_ms();
	errno = 0;
	REQUIRE(connect(c2, (struct sockaddr *)&a, sizeof a) == -1 && errno == EINPROGRESS);
	struct pollfd pf = { c2, POLLOUT, 0 };
	REQUIRE(poll(&pf, 1, 800) == 1 && (pf.revents & POLLOUT) && !(pf.revents & POLLERR));
	REQUIRE(now_ms() - began < 800);
	int s2 = accept(lis, NULL, NULL);
	REQUIRE(s2 >= 0);
	exchange(c2, s2, 'b');
	REQUIRE(close(c2) == 0 && close(s2) == 0 && close(lis) == 0);
}

/* A connection reset by the close of the client with unread bytes leaves the server end closed
 * and held by the program. A later client on the same source port (the same four) is accepted:
 * its SYN does not go to the closed end. The closed end still reports its error and closes. */
static void closed_four_once(int fillers)
{
	/* Sockets that stand before the listener move the places of its queue socket and of the
	 * replacement the accept gives it: the closed end and the sockets that listen then stand in
	 * sets of the service that differ for some number of them. */
	int fill[8];
	for (int i = 0; i < fillers; i++) {
		fill[i] = socket(AF_INET, SOCK_STREAM, 0);
		REQUIRE(fill[i] >= 0);
	}
	int port, lis = listener(1, &port);
	int c, s;
	pair(lis, port, &c, &s);
	struct sockaddr_in me;
	socklen_t len = sizeof me;
	REQUIRE(getsockname(c, (struct sockaddr *)&me, &len) == 0);
	/* The client closes with a byte it did not read: the connection is reset. */
	REQUIRE(send(s, "u", 1, 0) == 1);
	pause_ms(100);
	REQUIRE(close(c) == 0);
	struct pollfd pf = { s, POLLIN, 0 };
	REQUIRE(poll(&pf, 1, 2000) == 1 && (pf.revents & (POLLERR | POLLHUP | POLLIN)));
	pause_ms(100);
	int c2 = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(c2 >= 0);
	int one = 1;
	REQUIRE(setsockopt(c2, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0);
	REQUIRE(bind(c2, (struct sockaddr *)&me, sizeof me) == 0);
	struct sockaddr_in a = at(LOOPBACK, port);
	nonblock(c2);
	errno = 0;
	REQUIRE(connect(c2, (struct sockaddr *)&a, sizeof a) == -1 && errno == EINPROGRESS);
	struct pollfd pc = { c2, POLLOUT, 0 };
	REQUIRE(poll(&pc, 1, 3000) == 1 && (pc.revents & POLLOUT) && !(pc.revents & POLLERR));
	int err = -1;
	len = sizeof err;
	REQUIRE(getsockopt(c2, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0);
	int s2 = accept(lis, NULL, NULL);
	REQUIRE(s2 >= 0);
	exchange(c2, s2, 'z');
	/* The closed end reports the reset once and closes. */
	char got;
	errno = 0;
	REQUIRE(recv(s, &got, 1, MSG_DONTWAIT) == -1 && errno == ECONNRESET);
	REQUIRE(close(s) == 0 && close(c2) == 0 && close(s2) == 0 && close(lis) == 0);
	for (int i = 0; i < fillers; i++)
		REQUIRE(close(fill[i]) == 0);
}

static void closed_four(void)
{
	for (int fillers = 0; fillers < 8; fillers++)
		closed_four_once(fillers);
}

/* A listener of the group of SO_REUSEPORT in a child: it accepts what the
 * circle of the group gives it and reports each with its index on `report`; it
 * ends after a quiet second. */
static void group_member(int index, int port, int report, int ready)
{
	int lis = socket(AF_INET, SOCK_STREAM, 0);
	if (lis < 0)
		_exit(10);
	int one = 1;
	if (setsockopt(lis, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) != 0)
		_exit(11);
	struct sockaddr_in a = at(INADDR_ANY, port);
	if (bind(lis, (struct sockaddr *)&a, sizeof a) != 0)
		_exit(12);
	if (listen(lis, 16) != 0)
		_exit(13);
	char r = 'R';
	if (write(ready, &r, 1) != 1)
		_exit(14);
	for (;;) {
		struct pollfd pf = { lis, POLLIN, 0 };
		int n = poll(&pf, 1, 1500);
		if (n == 0)
			_exit(0);
		if (n < 0)
			_exit(15);
		int s = accept(lis, NULL, NULL);
		if (s < 0)
			_exit(16);
		char tag = (char)index;
		if (write(report, &tag, 1) != 1)
			_exit(17);
		/* The connection stays open until the child ends. */
	}
}

/* Four processes listen on one port; 256 connections from different ports
 * are shared out evenly: the service names the next member of the circle that
 * has room, so each gets 64 and a share is never outside 48..80 (a quarter
 * either way). The connections stay open until the end: 256 clients, 256
 * accepted and 64 sockets of the queues. */
static void reuseport_4(void)
{
	enum { CONNS = 256 };
	int ready[2], report[2];
	REQUIRE(pipe(ready) == 0 && pipe(report) == 0);
	int port = 18090;
	pid_t kids[4];
	for (int i = 0; i < 4; i++) {
		kids[i] = fork();
		REQUIRE(kids[i] >= 0);
		if (kids[i] == 0) {
			close(ready[0]);
			close(report[0]);
			group_member(i, port, report[1], ready[1]);
		}
	}
	/* The parent keeps no write end: a member that ended early ends the read. */
	REQUIRE(close(ready[1]) == 0 && close(report[1]) == 0);
	for (int i = 0; i < 4; i++) {
		char r = 0;
		if (read(ready[0], &r, 1) != 1 || r != 'R') {
			for (int k = 0; k < 4; k++) {
				int status = 0;
				if (waitpid(kids[k], &status, WNOHANG) == kids[k])
					printf("posix-net: reuseport-4 note: member %d ended with %d\n", k, WEXITSTATUS(status));
			}
			fail("a member of the group is not listening");
		}
	}
	struct sockaddr_in a = at(LOOPBACK, port);
	int c[CONNS];
	long began = now_ms();
	for (int i = 0; i < CONNS; i++) {
		c[i] = socket(AF_INET, SOCK_STREAM, 0);
		REQUIRE(c[i] >= 0);
		REQUIRE(connect(c[i], (struct sockaddr *)&a, sizeof a) == 0);
		long at_ms = now_ms() - began;
		if (at_ms > 500 && i % 16 == 0)
			printf("posix-net: reuseport-4 note: connect %d done at %ld ms\n", i, at_ms);
	}
	int count[4] = { 0, 0, 0, 0 };
	for (int i = 0; i < CONNS; i++) {
		char tag = 99;
		if (read(report[0], &tag, 1) != 1) {
			printf("posix-net: reuseport-4 note: got %d of %d reports (%d %d %d %d) at %ld ms\n", i, CONNS,
			       count[0], count[1], count[2], count[3], now_ms() - began);
			for (int k = 0; k < 4; k++) {
				int status = 0;
				if (waitpid(kids[k], &status, WNOHANG) == kids[k])
					printf("posix-net: reuseport-4 note: member %d ended with %d\n", k, WEXITSTATUS(status));
			}
			fail("a connection was not accepted");
		}
		REQUIRE(tag >= 0 && tag < 4);
		count[(int)tag]++;
	}
	printf("posix-net: reuseport-4 note: shares %d %d %d %d\n", count[0], count[1], count[2], count[3]);
	for (int i = 0; i < 4; i++)
		REQUIRE(count[i] >= 48 && count[i] <= 80);
	for (int i = 0; i < 4; i++)
		REQUIRE(wait_exit(kids[i]) == 0);
	for (int i = 0; i < CONNS; i++)
		REQUIRE(close(c[i]) == 0);
	REQUIRE(close(ready[0]) == 0 && close(report[0]) == 0);
}

/* A listening description of the group, the way a reload of nginx hands it on:
 * the process that made it forks a successor that inherits the description
 * and ends at once, with nothing taken from the queue. The successor of
 * member 3 starts to accept 1.5 s late (its queue is only 2 long and fills:
 * the circle skips it), the others at once. A successor must accept a
 * connection within 2 s of its first `accept`; it reports each on `report`
 * and 100 + index when it waited in vain, and ends after a quiet second. */
static void handoff_successor(int index, int lis, int report)
{
	if (index == 3)
		pause_ms(1500);
	int first = 1;
	for (;;) {
		struct pollfd pf = { lis, POLLIN, 0 };
		int n = poll(&pf, 1, first ? 2000 : 1000);
		if (n == 0) {
			char bad = (char)(100 + index);
			if (first && write(report, &bad, 1) != 1)
				_exit(30);
			_exit(first ? 31 : 0);
		}
		if (n < 0)
			_exit(32);
		int s = accept(lis, NULL, NULL);
		if (s < 0)
			_exit(33);
		first = 0;
		char tag = (char)index;
		if (write(report, &tag, 1) != 1)
			_exit(34);
	}
}

static void handoff_report(int report, int seen[4], int *bad)
{
	for (;;) {
		struct pollfd pf = { report, POLLIN, 0 };
		if (poll(&pf, 1, 0) != 1)
			return;
		char tag = 0;
		if (read(report, &tag, 1) != 1)
			return;
		if (tag >= 100)
			(*bad)++;
		else if (tag >= 0 && tag < 4)
			seen[(int)tag]++;
	}
}

/* One connection every 50 ms reaches every successor within 2 s, and a fifth
 * description that joins the group gets one within 2 s as well. */
static void reuseport_handoff(void)
{
	enum { FIRST = 40, SECOND = 40 };
	int ready[2], report[2];
	REQUIRE(pipe(ready) == 0 && pipe(report) == 0);
	int port = 18092;
	for (int i = 0; i < 4; i++) {
		pid_t maker = fork();
		REQUIRE(maker >= 0);
		if (maker == 0) {
			close(ready[0]);
			close(report[0]);
			int lis = socket(AF_INET, SOCK_STREAM, 0);
			int one = 1;
			if (lis < 0 || setsockopt(lis, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) != 0)
				_exit(10);
			struct sockaddr_in any = at(INADDR_ANY, port);
			if (bind(lis, (struct sockaddr *)&any, sizeof any) != 0)
				_exit(12);
			if (listen(lis, i == 3 ? 2 : 16) != 0)
				_exit(13);
			pid_t successor = fork();
			if (successor < 0)
				_exit(14);
			if (successor == 0) {
				close(ready[1]);
				handoff_successor(i, lis, report[1]);
			}
			char r = 'R';
			if (write(ready[1], &r, 1) != 1)
				_exit(15);
			_exit(0);
		}
		REQUIRE(wait_exit(maker) == 0);
	}
	REQUIRE(close(ready[1]) == 0);
	char r[4];
	REQUIRE(read(ready[0], r, 4) == 4);
	REQUIRE(close(ready[0]) == 0);
	REQUIRE(close(report[1]) == 0);
	struct sockaddr_in a = at(LOOPBACK, port);
	int seen[4] = { 0, 0, 0, 0 }, bad = 0;
	int c[FIRST + SECOND];
	for (int i = 0; i < FIRST; i++) {
		c[i] = socket(AF_INET, SOCK_STREAM, 0);
		REQUIRE(c[i] >= 0);
		long t = now_ms();
		REQUIRE(connect(c[i], (struct sockaddr *)&a, sizeof a) == 0);
		/* A SYN that met a full queue waits for its second try. */
		if (now_ms() - t > 800)
			fail("a connection waited for a queue nobody takes from");
		handoff_report(report[0], seen, &bad);
		pause_ms(50);
	}
	/* The fifth description joins the group. */
	int fifth = socket(AF_INET, SOCK_STREAM, 0);
	int one = 1;
	REQUIRE(fifth >= 0 && setsockopt(fifth, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) == 0);
	struct sockaddr_in any = at(INADDR_ANY, port);
	REQUIRE(bind(fifth, (struct sockaddr *)&any, sizeof any) == 0);
	REQUIRE(listen(fifth, 16) == 0);
	REQUIRE(fcntl(fifth, F_SETFL, O_NONBLOCK) == 0);
	long joined = now_ms();
	long got_fifth = -1;
	for (int i = FIRST; i < FIRST + SECOND; i++) {
		c[i] = socket(AF_INET, SOCK_STREAM, 0);
		REQUIRE(c[i] >= 0);
		long t = now_ms();
		REQUIRE(connect(c[i], (struct sockaddr *)&a, sizeof a) == 0);
		if (now_ms() - t > 800)
			fail("a connection waited for a queue nobody takes from");
		int s = accept(fifth, NULL, NULL);
		if (s >= 0) {
			if (got_fifth < 0)
				got_fifth = now_ms() - joined;
			REQUIRE(close(s) == 0);
		}
		handoff_report(report[0], seen, &bad);
		pause_ms(50);
	}
	printf("posix-net: reuseport-handoff note: successors %d %d %d %d, the fifth at %ld ms\n", seen[0], seen[1],
	       seen[2], seen[3], got_fifth);
	REQUIRE(got_fifth >= 0 && got_fifth <= 2000);
	/* The successors end after a quiet second; the pipe ends then. */
	for (;;) {
		struct pollfd pf = { report[0], POLLIN, 0 };
		if (poll(&pf, 1, 4000) != 1)
			fail("the successors did not end");
		char tag;
		ssize_t n = read(report[0], &tag, 1);
		if (n == 0)
			break;
		REQUIRE(n == 1);
		if (tag >= 100)
			bad++;
		else if (tag >= 0 && tag < 4)
			seen[(int)tag]++;
	}
	REQUIRE(bad == 0);
	for (int i = 0; i < 4; i++)
		REQUIRE(seen[i] >= 1);
	for (int i = 0; i < FIRST + SECOND; i++)
		REQUIRE(close(c[i]) == 0);
	REQUIRE(close(fifth) == 0 && close(report[0]) == 0);
}

/* A member of a group that accepts and closes, over and over: the sets of
 * places its queue sockets stood in go back to the service each time, so the
 * 320 sets last through 400 rounds (a set that stayed with a dead member would
 * run out and `listen` would fail). */
static void reuseport_churn(void)
{
	int one = 1;
	for (int i = 0; i < 400; i++) {
		int port = 19000 + i;
		int lis = socket(AF_INET, SOCK_STREAM, 0);
		REQUIRE(lis >= 0);
		REQUIRE(setsockopt(lis, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) == 0);
		struct sockaddr_in any = at(INADDR_ANY, port);
		REQUIRE(bind(lis, (struct sockaddr *)&any, sizeof any) == 0);
		REQUIRE(listen(lis, 1) == 0);
		struct sockaddr_in a = at(LOOPBACK, port);
		int c = socket(AF_INET, SOCK_STREAM, 0);
		REQUIRE(c >= 0);
		REQUIRE(connect(c, (struct sockaddr *)&a, sizeof a) == 0);
		int s = accept(lis, NULL, NULL);
		REQUIRE(s >= 0);
		REQUIRE(close(c) == 0 && close(s) == 0 && close(lis) == 0);
	}
}

/* The port of a group is held by one user: a process of another user that asks
 * for the same port is refused, and so is one that did not ask for sharing. */
static void reuseport_uid(void)
{
	int one = 1;
	int lis = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(lis >= 0);
	REQUIRE(setsockopt(lis, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) == 0);
	struct sockaddr_in a = at(INADDR_ANY, 18091);
	REQUIRE(bind(lis, (struct sockaddr *)&a, sizeof a) == 0);
	REQUIRE(listen(lis, 4) == 0);
	/* The option after bind is refused. */
	int late = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(late >= 0);
	struct sockaddr_in other = at(INADDR_ANY, 0);
	REQUIRE(bind(late, (struct sockaddr *)&other, sizeof other) == 0);
	errno = 0;
	REQUIRE(setsockopt(late, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) == -1 && errno == EINVAL);
	REQUIRE(close(late) == 0);
	/* The same user may join. */
	int mate = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(mate >= 0);
	REQUIRE(setsockopt(mate, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) == 0);
	REQUIRE(bind(mate, (struct sockaddr *)&a, sizeof a) == 0);
	/* One that did not ask for sharing may not. */
	int plain = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(plain >= 0);
	errno = 0;
	REQUIRE(bind(plain, (struct sockaddr *)&a, sizeof a) == -1 && errno == EADDRINUSE);
	pid_t kid = fork();
	REQUIRE(kid >= 0);
	if (kid == 0) {
		if (setuid(1000) != 0)
			_exit(20);
		int s = socket(AF_INET, SOCK_STREAM, 0);
		if (s < 0)
			_exit(21);
		int on = 1;
		if (setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &on, sizeof on) != 0)
			_exit(22);
		errno = 0;
		if (bind(s, (struct sockaddr *)&a, sizeof a) != -1 || errno != EADDRINUSE)
			_exit(23);
		/* An address that only overlaps is the same: the rule is the user's. */
		struct sockaddr_in lo = at(LOOPBACK, 18091);
		int t = socket(AF_INET, SOCK_STREAM, 0);
		if (t < 0 || setsockopt(t, SOL_SOCKET, SO_REUSEPORT, &on, sizeof on) != 0)
			_exit(24);
		errno = 0;
		if (bind(t, (struct sockaddr *)&lo, sizeof lo) != -1 || errno != EADDRINUSE)
			_exit(25);
		_exit(0);
	}
	REQUIRE(wait_exit(kid) == 0);
	REQUIRE(close(lis) == 0 && close(mate) == 0 && close(plain) == 0);
}

/* SO_LINGER with a time of 0: the close resets the connection. */
static void linger_0(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	struct linger l = { 1, 0 };
	REQUIRE(setsockopt(s, SOL_SOCKET, SO_LINGER, &l, sizeof l) == 0);
	struct linger back = { 0, 7 };
	socklen_t len = sizeof back;
	REQUIRE(getsockopt(s, SOL_SOCKET, SO_LINGER, &back, &len) == 0);
	REQUIRE(len == sizeof back && back.l_onoff != 0 && back.l_linger == 0);
	exchange(c, s, 'l');
	REQUIRE(close(s) == 0);
	struct pollfd pf = { c, POLLIN, 0 };
	REQUIRE(poll(&pf, 1, 3000) == 1);
	char buf[8];
	errno = 0;
	REQUIRE(recv(c, buf, sizeof buf, 0) == -1 && errno == ECONNRESET);
	REQUIRE(close(c) == 0 && close(lis) == 0);
}

static int linger_peer;
static volatile ssize_t linger_total;

static void *late_reader(void *arg)
{
	(void)arg;
	pause_ms(450);
	char buf[2048];
	ssize_t total = 0;
	for (;;) {
		ssize_t n = recv(linger_peer, buf, sizeof buf, 0);
		if (n <= 0)
			break;
		total += n;
	}
	linger_total = total;
	return NULL;
}

/* A close with a linger time waits until the peer has taken what was sent:
 * the peer is a socket in the small tier (a window of 4 KiB) that reads late. */
static void linger_wait(void)
{
	int port, lis = listener(4, &port);
	int junk[300];
	for (int i = 0; i < 300; i++) {
		junk[i] = socket(AF_INET, SOCK_DGRAM, 0);
		REQUIRE(junk[i] >= 0);
	}
	int c, s;
	pair(lis, port, &c, &s);
	int win = 0;
	socklen_t len = sizeof win;
	REQUIRE(getsockopt(c, SOL_SOCKET, SO_RCVBUF, &win, &len) == 0 && win == 4096);
	struct linger l = { 1, 10 };
	REQUIRE(setsockopt(s, SOL_SOCKET, SO_LINGER, &l, sizeof l) == 0);
	static char block[16384];
	memset(block, 'L', sizeof block);
	linger_peer = c;
	linger_total = -1;
	/* The send fits the buffers of the sender and needs no reader; the reader
	 * starts after it, and the time is taken before the reader's delay begins,
	 * so that a late main thread cannot shorten what the close waits for. */
	REQUIRE(send(s, block, sizeof block, MSG_WAITALL) == (ssize_t)sizeof block);
	pthread_t reader;
	long began = now_ms();
	REQUIRE(pthread_create(&reader, NULL, late_reader, NULL) == 0);
	REQUIRE(close(s) == 0);
	long took = now_ms() - began;
	printf("posix-net: linger-wait took %ld ms\n", took);
	REQUIRE(took >= 250 && took < 5000);
	REQUIRE(pthread_join(reader, NULL) == 0);
	REQUIRE(linger_total == (ssize_t)sizeof block);
	REQUIRE(close(c) == 0);
	for (int i = 0; i < 300; i++)
		REQUIRE(close(junk[i]) == 0);
	REQUIRE(close(lis) == 0);
}

/* SO_RCVTIMEO: a receive and an accept end with EAGAIN after the time. */
static void rcvtimeo(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	struct timeval tv = { 0, 200000 };
	REQUIRE(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0);
	struct timeval back = { 9, 9 };
	socklen_t len = sizeof back;
	REQUIRE(getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &back, &len) == 0);
	REQUIRE(len == sizeof back && back.tv_sec == 0 && back.tv_usec == 200000);
	char buf[8];
	long began = now_ms();
	errno = 0;
	REQUIRE(recv(s, buf, sizeof buf, 0) == -1 && errno == EAGAIN);
	long took = now_ms() - began;
	printf("posix-net: rcvtimeo took %ld ms\n", took);
	REQUIRE(took >= 190 && took <= 700);
	/* Data that comes before the time is read. */
	REQUIRE(send(c, "d", 1, 0) == 1);
	REQUIRE(recv(s, buf, sizeof buf, 0) == 1);
	/* The time goes with the description: the listener's too. */
	REQUIRE(setsockopt(lis, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0);
	began = now_ms();
	errno = 0;
	REQUIRE(accept(lis, NULL, NULL) == -1 && errno == EAGAIN);
	took = now_ms() - began;
	REQUIRE(took >= 190 && took <= 700);
	/* No time: the receive waits (a late byte arrives). */
	struct timeval none = { 0, 0 };
	REQUIRE(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &none, sizeof none) == 0);
	REQUIRE(close(c) == 0);
	REQUIRE(recv(s, buf, sizeof buf, 0) == 0);
	REQUIRE(close(s) == 0 && close(lis) == 0);
}

/* SO_SNDTIMEO: a send into a full buffer ends with EAGAIN after the time. */
static void sndtimeo(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	struct timeval tv = { 0, 200000 };
	REQUIRE(setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) == 0);
	static char block[1024];
	memset(block, 'S', sizeof block);
	long total = 0;
	long began = 0;
	for (;;) {
		began = now_ms();
		ssize_t n = send(c, block, sizeof block, 0);
		if (n < 0) {
			REQUIRE(errno == EAGAIN);
			break;
		}
		total += n;
		REQUIRE(total < 200000);
	}
	long took = now_ms() - began;
	printf("posix-net: sndtimeo took %ld ms after %ld bytes\n", took, total);
	REQUIRE(total >= 16384);
	REQUIRE(took >= 190 && took <= 800);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(lis) == 0);
}

/* accept4 and socket with SOCK_CLOFORK: the descriptor is not the child's. */
static void accept_clofork(void)
{
	int port, lis = listener(4, &port);
	struct sockaddr_in a = at(LOOPBACK, port);
	int c = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(c >= 0);
	REQUIRE(connect(c, (struct sockaddr *)&a, sizeof a) == 0);
	int s = accept4(lis, NULL, NULL, SOCK_CLOFORK);
	REQUIRE(s >= 0);
	int flags = fcntl(s, F_GETFD);
	REQUIRE(flags >= 0 && (flags & FD_CLOFORK) && !(flags & FD_CLOEXEC));
	int plain = socket(AF_INET, SOCK_STREAM | SOCK_CLOFORK | SOCK_CLOEXEC, 0);
	REQUIRE(plain >= 0);
	flags = fcntl(plain, F_GETFD);
	REQUIRE(flags >= 0 && (flags & FD_CLOFORK) && (flags & FD_CLOEXEC));
	pid_t kid = fork();
	REQUIRE(kid >= 0);
	if (kid == 0) {
		errno = 0;
		if (fcntl(s, F_GETFD) != -1 || errno != EBADF)
			_exit(30);
		if (fcntl(plain, F_GETFD) != -1 || errno != EBADF)
			_exit(31);
		if (fcntl(lis, F_GETFD) < 0)
			_exit(32);
		_exit(0);
	}
	REQUIRE(wait_exit(kid) == 0);
	exchange(c, s, 'f');
	REQUIRE(close(c) == 0 && close(s) == 0 && close(plain) == 0 && close(lis) == 0);
}

/* A socket of TCP goes to another process in a message of AF_UNIX; the child
 * adds to the stream and the peer reads both parts in order. */
static void scm_net(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int u[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0);
	REQUIRE(passes_held(u[0]) == 0);
	pid_t kid = fork();
	REQUIRE(kid >= 0);
	if (kid == 0) {
		close(u[0]);
		close(s);
		close(c);
		close(lis);
		int got[4];
		int fl = 0;
		int n = recv_fds(u[1], got, 4, &fl);
		if (n != 1) {
			printf("posix-net: scm-net note: the child received %d, flags %d, errno %d\n", n, fl, errno);
			fflush(stdout);
			_exit(40);
		}
		if (write(got[0], "cd", 2) != 2)
			_exit(41);
		/* The pass is spent: the service holds none. */
		int value = -1;
		socklen_t len = sizeof value;
		if (getsockopt(u[1], SOL_SOCKET, SO_STAFETO_PASSES, &value, &len) != 0 || value != 0)
			_exit(42);
		close(got[0]);
		_exit(0);
	}
	close(u[1]);
	REQUIRE(send(s, "ab", 2, 0) == 2);
	REQUIRE(send_fds(u[0], &s, 1) == 1);
	REQUIRE(passes_held(u[0]) <= 1);
	REQUIRE(close(s) == 0);
	REQUIRE(wait_exit(kid) == 0);
	char buf[8];
	ssize_t got = 0;
	while (got < 4) {
		struct pollfd pf = { c, POLLIN, 0 };
		REQUIRE(poll(&pf, 1, 3000) == 1);
		ssize_t n = recv(c, buf + got, sizeof buf - got, 0);
		REQUIRE(n > 0);
		got += n;
	}
	REQUIRE(got == 4 && memcmp(buf, "abcd", 4) == 0);
	/* Both holders let go: the peer sees the end. */
	REQUIRE(sees_end(c, 3000));
	passes_become(u[0], 0, 3000);
	REQUIRE(close(c) == 0 && close(u[0]) == 0 && close(lis) == 0);
}

/* Five sockets in one message are too many; four go. */
static void scm_five(void)
{
	int port, lis = listener(8, &port);
	int c[5], s[5];
	for (int i = 0; i < 5; i++)
		pair(lis, port, &c[i], &s[i]);
	int u[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0);
	errno = 0;
	REQUIRE(send_fds(u[0], s, 5) == -1 && errno == ETOOMANYREFS);
	REQUIRE(passes_held(u[0]) == 0);
	/* The refusal left the sockets alone. */
	for (int i = 0; i < 5; i++)
		exchange(c[i], s[i], (char)('0' + i));
	REQUIRE(send_fds(u[0], s, 4) == 1);
	int got[8], flags = 0;
	REQUIRE(recv_fds(u[1], got, 8, &flags) == 4 && !(flags & MSG_CTRUNC));
	for (int i = 0; i < 4; i++) {
		REQUIRE(write(got[i], "k", 1) == 1);
		char b = 0;
		REQUIRE(recv(c[i], &b, 1, 0) == 1 && b == 'k');
		REQUIRE(close(got[i]) == 0);
	}
	for (int i = 0; i < 5; i++)
		REQUIRE(close(c[i]) == 0 && close(s[i]) == 0);
	REQUIRE(close(u[0]) == 0 && close(u[1]) == 0 && close(lis) == 0);
}

/* A pipe, a socket of TCP and a pipe in one message come in that order. */
static void scm_mixed(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int p[2], u[2];
	REQUIRE(pipe(p) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0);
	int out[3] = { p[0], s, p[1] };
	REQUIRE(send_fds(u[0], out, 3) == 1);
	int got[8];
	REQUIRE(recv_fds(u[1], got, 8, NULL) == 3);
	struct stat st;
	REQUIRE(fstat(got[0], &st) == 0 && S_ISFIFO(st.st_mode));
	REQUIRE(fstat(got[1], &st) == 0 && S_ISSOCK(st.st_mode));
	REQUIRE(fstat(got[2], &st) == 0 && S_ISFIFO(st.st_mode));
	/* The first is the read end and the third the write end of the pipe. */
	REQUIRE(write(p[1], "y", 1) == 1);
	char b = 0;
	REQUIRE(read(got[0], &b, 1) == 1 && b == 'y');
	REQUIRE(write(got[2], "x", 1) == 1);
	REQUIRE(read(p[0], &b, 1) == 1 && b == 'x');
	/* The second is the socket: it reaches the peer. */
	REQUIRE(write(got[1], "t", 1) == 1);
	REQUIRE(recv(c, &b, 1, 0) == 1 && b == 't');
	for (int i = 0; i < 3; i++)
		REQUIRE(close(got[i]) == 0);
	REQUIRE(close(p[0]) == 0 && close(p[1]) == 0 && close(s) == 0 && close(c) == 0);
	REQUIRE(close(u[0]) == 0 && close(u[1]) == 0 && close(lis) == 0);
}

static int wait_sender;
static int wait_socket;
static volatile int wait_done;
static volatile ssize_t wait_result;

static void *scm_sender(void *arg)
{
	(void)arg;
	wait_result = send_fds(wait_sender, &wait_socket, 1);
	wait_done = 1;
	return NULL;
}

/* The buffer of messages with descriptions is full (16): the seventeenth, with
 * a socket, waits, holding the pass, until the reader takes a message. */
static void scm_wait(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int u[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0);
	int p[2];
	REQUIRE(pipe(p) == 0);
	/* Sixteen messages with a description fill what a socket holds (the 16 are
	 * within the 32 descriptions in flight a root may have). */
	for (int i = 0; i < 16; i++)
		REQUIRE(send_fds(u[0], &p[0], 1) == 1);
	REQUIRE(passes_held(u[0]) == 0);
	wait_sender = u[0];
	wait_socket = s;
	wait_done = 0;
	wait_result = -2;
	pthread_t sender;
	REQUIRE(pthread_create(&sender, NULL, scm_sender, NULL) == 0);
	pause_ms(400);
	REQUIRE(wait_done == 0);
	/* The send that waits holds the pass. */
	REQUIRE(passes_held(u[0]) == 1);
	int got[4];
	REQUIRE(recv_fds(u[1], got, 4, NULL) == 1);
	REQUIRE(close(got[0]) == 0);
	long end = now_ms() + 3000;
	while (!wait_done) {
		REQUIRE(now_ms() < end);
		pause_ms(10);
	}
	REQUIRE(pthread_join(sender, NULL) == 0);
	REQUIRE(wait_result == 1);
	for (int i = 0; i < 15; i++) {
		REQUIRE(recv_fds(u[1], got, 4, NULL) == 1);
		REQUIRE(close(got[0]) == 0);
	}
	REQUIRE(recv_fds(u[1], got, 4, NULL) == 1);
	REQUIRE(write(got[0], "z", 1) == 1);
	char b = 0;
	REQUIRE(recv(c, &b, 1, 0) == 1 && b == 'z');
	REQUIRE(close(got[0]) == 0 && close(s) == 0);
	passes_become(u[0], 0, 3000);
	REQUIRE(sees_end(c, 3000));
	REQUIRE(close(c) == 0 && close(p[0]) == 0 && close(p[1]) == 0);
	REQUIRE(close(u[0]) == 0 && close(u[1]) == 0 && close(lis) == 0);
}

/* The process that was to receive a socket ends without reading: the socket
 * goes with its message, and the peer sees the end. */
static void scm_dead_receiver(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int u[2], gate[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0 && pipe(gate) == 0);
	pid_t kid = fork();
	REQUIRE(kid >= 0);
	if (kid == 0) {
		close(u[0]);
		close(gate[1]);
		close(s);
		close(c);
		close(lis);
		char b;
		/* Waits for the word, then ends without reading its socket. */
		if (read(gate[0], &b, 1) != 1)
			_exit(50);
		_exit(0);
	}
	close(u[1]);
	close(gate[0]);
	int before = passes_held(u[0]);
	REQUIRE(before == 0);
	REQUIRE(send_fds(u[0], &s, 1) == 1);
	REQUIRE(passes_held(u[0]) == 1);
	REQUIRE(close(s) == 0);
	/* The description lives in the message: no end seen. */
	REQUIRE(!sees_end(c, 300));
	REQUIRE(write(gate[1], "g", 1) == 1);
	REQUIRE(wait_exit(kid) == 0);
	passes_become(u[0], before, 3000);
	REQUIRE(sees_end(c, 3000));
	REQUIRE(close(c) == 0 && close(u[0]) == 0 && close(gate[1]) == 0 && close(lis) == 0);
}

/* The socket that holds a message with a socket closes: the pass goes. */
static void scm_close_socket(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int u[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0);
	int before = passes_held(u[0]);
	REQUIRE(send_fds(u[0], &s, 1) == 1);
	REQUIRE(passes_held(u[0]) == before + 1);
	REQUIRE(close(s) == 0);
	REQUIRE(!sees_end(c, 300));
	REQUIRE(close(u[1]) == 0);
	passes_become(u[0], before, 3000);
	REQUIRE(sees_end(c, 3000));
	REQUIRE(close(c) == 0 && close(u[0]) == 0 && close(lis) == 0);
}

/* A control buffer with room for one of two sockets: MSG_CTRUNC, one
 * descriptor, and the other socket is gone (its peer sees the end). */
static void scm_ctrunc(void)
{
	int port, lis = listener(4, &port);
	int c[2], s[2];
	for (int i = 0; i < 2; i++)
		pair(lis, port, &c[i], &s[i]);
	int u[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0);
	REQUIRE(send_fds(u[0], s, 2) == 1);
	REQUIRE(close(s[0]) == 0 && close(s[1]) == 0);
	int got[4], flags = 0;
	REQUIRE(recv_fds(u[1], got, 1, &flags) == 1);
	REQUIRE(flags & MSG_CTRUNC);
	REQUIRE(write(got[0], "1", 1) == 1);
	char b = 0;
	REQUIRE(recv(c[0], &b, 1, 0) == 1 && b == '1');
	REQUIRE(sees_end(c[1], 3000));
	REQUIRE(!sees_end(c[0], 200));
	passes_become(u[0], 0, 3000);
	REQUIRE(close(got[0]) == 0);
	REQUIRE(sees_end(c[0], 3000));
	for (int i = 0; i < 2; i++)
		REQUIRE(close(c[i]) == 0);
	REQUIRE(close(u[0]) == 0 && close(u[1]) == 0 && close(lis) == 0);
}

static void on_retry_alarm(int sig)
{
	(void)sig;
}

/* A send with a socket that waits is ended by a signal: the passes it held go,
 * and the same send made again (the library exports the socket again) goes
 * through once the reader has taken a message. */
static void scm_retry(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	int u[2], p[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0 && pipe(p) == 0);
	/* Sixteen messages fill the queue of a socket. */
	for (int i = 0; i < 16; i++)
		REQUIRE(send_fds(u[0], &p[0], 1) == 1);
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = on_retry_alarm;
	REQUIRE(sigaction(SIGALRM, &sa, NULL) == 0);
	alarm(1);
	errno = 0;
	REQUIRE(send_fds(u[0], &s, 1) == -1 && errno == EINTR);
	/* The handles the cancelled send held close in steps of the service. */
	passes_become(u[0], 0, 3000);
	REQUIRE(!sees_end(c, 200));
	int got[4];
	REQUIRE(recv_fds(u[1], got, 4, NULL) == 1);
	REQUIRE(close(got[0]) == 0);
	REQUIRE(send_fds(u[0], &s, 1) == 1);
	for (int i = 0; i < 15; i++) {
		REQUIRE(recv_fds(u[1], got, 4, NULL) == 1);
		REQUIRE(close(got[0]) == 0);
	}
	REQUIRE(recv_fds(u[1], got, 4, NULL) == 1);
	REQUIRE(write(got[0], "r", 1) == 1);
	char b = 0;
	REQUIRE(recv(c, &b, 1, 0) == 1 && b == 'r');
	REQUIRE(close(got[0]) == 0 && close(s) == 0);
	REQUIRE(sees_end(c, 3000));
	REQUIRE(close(c) == 0 && close(p[0]) == 0 && close(p[1]) == 0);
	REQUIRE(close(u[0]) == 0 && close(u[1]) == 0 && close(lis) == 0);
}

/* A root (a program and its children) holds eight passes at once: a ninth is
 * ENOBUFS, whichever of its processes sends it. */
static void scm_root(void)
{
	int port, lis = listener(16, &port);
	int c[10], s[10];
	for (int i = 0; i < 10; i++)
		pair(lis, port, &c[i], &s[i]);
	int u[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0);
	REQUIRE(send_fds(u[0], s, 4) == 1);
	REQUIRE(send_fds(u[0], s + 4, 4) == 1);
	REQUIRE(passes_held(u[0]) == 8);
	errno = 0;
	REQUIRE(send_fds(u[0], s + 8, 1) == -1 && errno == ENOBUFS);
	REQUIRE(passes_held(u[0]) == 8);
	/* The children of the root share its eight. */
	int v[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, v) == 0);
	pid_t kid = fork();
	REQUIRE(kid >= 0);
	if (kid == 0) {
		close(u[0]);
		close(u[1]);
		errno = 0;
		if (send_fds(v[0], s + 9, 1) != -1 || errno != ENOBUFS)
			_exit(60);
		_exit(0);
	}
	REQUIRE(wait_exit(kid) == 0);
	/* The reader takes both messages: the places come back. */
	int got[4];
	for (int i = 0; i < 2; i++) {
		REQUIRE(recv_fds(u[1], got, 4, NULL) == 4);
		for (int k = 0; k < 4; k++)
			REQUIRE(close(got[k]) == 0);
	}
	for (int i = 0; i < 10; i++)
		REQUIRE(close(s[i]) == 0);
	passes_become(u[0], 0, 3000);
	REQUIRE(send_fds(u[0], &c[0], 1) == 1);
	REQUIRE(recv_fds(u[1], got, 4, NULL) == 1);
	REQUIRE(close(got[0]) == 0);
	for (int i = 0; i < 10; i++)
		REQUIRE(close(c[i]) == 0);
	REQUIRE(close(u[0]) == 0 && close(u[1]) == 0 && close(v[0]) == 0 && close(v[1]) == 0);
	REQUIRE(close(lis) == 0);
}

static int depart_u;
static int depart_sock[8];

static void *depart_sender(void *arg)
{
	int k = (int)(intptr_t)arg;
	send_fds(depart_u, depart_sock + 4 * k, 4);
	return NULL;
}

/* A process ends with two sends of four sockets each waiting: the handles
 * they held go in steps, and the peers of the eight sockets see the end. */
static void scm_depart(void)
{
	int port, lis = listener(16, &port);
	int c[8], s[8];
	int u[2], p[2], gate[2];
	for (int i = 0; i < 8; i++)
		pair(lis, port, &c[i], &s[i]);
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0 && pipe(p) == 0 && pipe(gate) == 0);
	pid_t kid = fork();
	REQUIRE(kid >= 0);
	if (kid == 0) {
		close(gate[1]);
		/* Sixteen messages fill the queue of a socket. */
		for (int i = 0; i < 16; i++)
			if (send_fds(u[0], &p[0], 1) != 1)
				_exit(70);
		depart_u = u[0];
		memcpy(depart_sock, s, sizeof s);
		pthread_t t[2];
		for (int k = 0; k < 2; k++)
			if (pthread_create(&t[k], NULL, depart_sender, (void *)(intptr_t)k) != 0)
				_exit(71);
		char b;
		if (read(gate[0], &b, 1) != 1)
			_exit(72);
		_exit(0);
	}
	close(gate[0]);
	for (int i = 0; i < 8; i++)
		REQUIRE(close(s[i]) == 0);
	/* Both sends wait with their eight handles. */
	long end = now_ms() + 3000;
	while (passes_held(u[1]) != 8) {
		REQUIRE(now_ms() < end);
		pause_ms(10);
	}
	REQUIRE(write(gate[1], "g", 1) == 1);
	REQUIRE(wait_exit(kid) == 0);
	passes_become(u[1], 0, 5000);
	for (int i = 0; i < 8; i++)
		REQUIRE(sees_end(c[i], 3000));
	for (int i = 0; i < 8; i++)
		REQUIRE(close(c[i]) == 0);
	REQUIRE(close(u[0]) == 0 && close(u[1]) == 0 && close(p[0]) == 0 && close(p[1]) == 0);
	REQUIRE(close(gate[1]) == 0 && close(lis) == 0);
}

static int excl_ep[2];
static volatile int excl_woke;

static void *excl_waiter(void *arg)
{
	int k = (int)(intptr_t)arg;
	struct epoll_event ev[4];
	int n = epoll_wait(excl_ep[k], ev, 4, 2500);
	if (n == 1)
		excl_woke++;
	return NULL;
}

/* Two sets wait on one listening socket with EPOLLEXCLUSIVE: one connection
 * wakes one of them, the next wakes the other. */
static void epoll_exclusive(void)
{
	int port, lis = listener(4, &port);
	for (int i = 0; i < 2; i++) {
		excl_ep[i] = ep_new();
		ep_add(excl_ep[i], lis, EPOLLIN | EPOLLEXCLUSIVE, (uint64_t)i);
	}
	excl_woke = 0;
	pthread_t t[2];
	for (int i = 0; i < 2; i++)
		REQUIRE(pthread_create(&t[i], NULL, excl_waiter, (void *)(intptr_t)i) == 0);
	pause_ms(300);
	struct sockaddr_in a = at(LOOPBACK, port);
	int c1 = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(c1 >= 0);
	REQUIRE(connect(c1, (struct sockaddr *)&a, sizeof a) == 0);
	pause_ms(600);
	if (excl_woke != 1)
		printf("posix-net: epoll-exclusive note: %d sets woke after the first connection\n", excl_woke);
	REQUIRE(excl_woke == 1);
	int c2 = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(c2 >= 0);
	REQUIRE(connect(c2, (struct sockaddr *)&a, sizeof a) == 0);
	for (int i = 0; i < 2; i++)
		REQUIRE(pthread_join(t[i], NULL) == 0);
	if (excl_woke != 2)
		printf("posix-net: epoll-exclusive note: %d sets woke after the second connection\n", excl_woke);
	REQUIRE(excl_woke == 2);
	REQUIRE(close(c1) == 0 && close(c2) == 0);
	for (int i = 0; i < 2; i++)
		REQUIRE(close(excl_ep[i]) == 0);
	REQUIRE(close(lis) == 0);
}

/* ---------------------------------------------------------------- stage P4b-1:
 * the shared buffer with the network service, the owner of a socket's
 * signals and RDHUP of AF_UNIX. */

#define SO_STAFETO_BUFFERS 0x7351
#define SO_STAFETO_BUFFERED 0x7352
#define SO_STAFETO_LATE_READY 0x7359

/* The byte at `i` of the streams of these checks. */
static unsigned char stream_byte(size_t i, unsigned salt)
{
	return (unsigned char)(i * 7u + (i >> 9) + salt);
}

static void fill(unsigned char *p, size_t from, size_t n, unsigned salt)
{
	for (size_t k = 0; k < n; k++)
		p[k] = stream_byte(from + k, salt);
}

/* Whether `n` bytes at `p` are the stream's from `from`. */
static int same(const unsigned char *p, size_t from, size_t n, unsigned salt)
{
	for (size_t k = 0; k < n; k++)
		if (p[k] != stream_byte(from + k, salt))
			return 0;
	return 1;
}

/* SO_STAFETO_BUFFERS (the sessions with a buffer, bits 0-15) or
 * SO_STAFETO_BUFFERED (KiB) through socket `fd`. */
static unsigned buffers_word(int fd, int name)
{
	unsigned value = 0;
	socklen_t len = sizeof value;
	REQUIRE(getsockopt(fd, SOL_SOCKET, name, &value, &len) == 0 && len == 4);
	return value;
}

/* A socket of the service to ask the two options through. */
static unsigned buffers_now(int name)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	REQUIRE(fd >= 0);
	unsigned value = buffers_word(fd, name);
	REQUIRE(close(fd) == 0);
	return value;
}

/* Zero-timeout waits of many threads at once, while the steps of the network service are held and
 * a receive has left bytes queued: the service parked 16 such waits behind its steps and refused
 * the others (BUSY), which the client asked again 64 times and then reported nothing for. Now
 * the service keeps a place for each thread, and every wait reports the byte that is queued.
 * A session has 4 epoll sets, so 4 sockets with a set each serve the threads, 12 on each; the
 * calls are epoll_wait, poll and select in turn. The service counts the refusals (`posix-net
 * stat`), and none came. */
#define SO_STAFETO_ZERO_BUSY 0x735a
#define SO_STAFETO_ZERO_OUT 0x735b
#define ZERO_THREADS 48
#define ZERO_SETS 4
#define ZERO_ROUNDS 40

static struct { int c, s, ep; } zero_set[ZERO_SETS];
static int zero_go;
static int zero_misses[3];
/* The counters of the workers go under a lock: an atomic add of four bytes would need a helper
 * of the compiler (__aarch64_ldadd4_relax) that libc.so does not export. */
static pthread_mutex_t count_lock = PTHREAD_MUTEX_INITIALIZER;
static void count_one(int *n)
{
	pthread_mutex_lock(&count_lock);
	(*n)++;
	pthread_mutex_unlock(&count_lock);
}
static int counted(int *n)
{
	pthread_mutex_lock(&count_lock);
	int v = *n;
	pthread_mutex_unlock(&count_lock);
	return v;
}

static void *zero_worker(void *arg)
{
	int i = (int)(intptr_t)arg % ZERO_SETS;
	struct epoll_event ev[4];
	while (!__atomic_load_n(&zero_go, __ATOMIC_ACQUIRE))
		sched_yield();
	for (int k = 0; k < ZERO_ROUNDS; k++) {
		for (int kind = 0; kind < 3; kind++) {
			int n;
			if (kind == 0) {
				n = epoll_wait(zero_set[i].ep, ev, 4, 0);
				if (n == 1 && ev[0].data.u64 != (uint64_t)i + 1)
					n = -1;
			} else if (kind == 1) {
				struct pollfd pf = {.fd = zero_set[i].s, .events = POLLIN};
				n = poll(&pf, 1, 0);
			} else {
				fd_set rfds;
				FD_ZERO(&rfds);
				FD_SET(zero_set[i].s, &rfds);
				struct timeval none = {0, 0};
				n = select(zero_set[i].s + 1, &rfds, NULL, NULL, &none);
			}
			if (n != 1)
				count_one(&zero_misses[kind]);
		}
	}
	return NULL;
}

static void epoll_zero_many(void)
{
	int port, lis = listener(4, &port);
	struct epoll_event ev[4];
	char buf[2];
	for (int i = 0; i < ZERO_SETS; i++) {
		pair(lis, port, &zero_set[i].c, &zero_set[i].s);
		zero_set[i].ep = ep_new();
		ep_add(zero_set[i].ep, zero_set[i].s, EPOLLIN, (uint64_t)i + 1);
		REQUIRE(send(zero_set[i].c, "ab", 2, 0) == 2);
		REQUIRE(ep_wait(zero_set[i].ep, ev, 2000) == 1);
		REQUIRE(recv(zero_set[i].s, buf, 1, 0) == 1);
	}
	unsigned busy = buffers_now(SO_STAFETO_ZERO_BUSY);
	unsigned out = buffers_now(SO_STAFETO_ZERO_OUT);
	REQUIRE(setenv("STAFETO_NET_PROBE", "1", 1) == 0);
	unsigned on = 1, off = 0;
	int held = setsockopt(zero_set[0].s, SOL_SOCKET, SO_STAFETO_HOLD, &on, sizeof on) == 0;
	if (!held)
		printf("posix-net: epoll-zero-many note: the service has no probe build, its steps are not held\n");
	zero_go = 0;
	memset(zero_misses, 0, sizeof zero_misses);
	pthread_t workers[ZERO_THREADS];
	for (int i = 0; i < ZERO_THREADS; i++)
		REQUIRE(pthread_create(&workers[i], NULL, zero_worker, (void *)(intptr_t)i) == 0);
	__atomic_store_n(&zero_go, 1, __ATOMIC_RELEASE);
	for (int i = 0; i < ZERO_THREADS; i++)
		REQUIRE(pthread_join(workers[i], NULL) == 0);
	if (held)
		REQUIRE(setsockopt(zero_set[0].s, SOL_SOCKET, SO_STAFETO_HOLD, &off, sizeof off) == 0);
	unsetenv("STAFETO_NET_PROBE");
	unsigned busy_now = buffers_now(SO_STAFETO_ZERO_BUSY) - busy;
	unsigned out_now = buffers_now(SO_STAFETO_ZERO_OUT) - out;
	printf("posix-net: epoll-zero-many note: %d threads, misses epoll %d poll %d select %d, refusals %u, gave up %u\n",
	       ZERO_THREADS, zero_misses[0], zero_misses[1], zero_misses[2], busy_now, out_now);
	REQUIRE(zero_misses[0] == 0 && zero_misses[1] == 0 && zero_misses[2] == 0 &&
		"every zero wait reported the byte that was queued");
	REQUIRE(busy_now == 0 && out_now == 0 && "the service refused no wait that cannot block");
	for (int i = 0; i < ZERO_SETS; i++) {
		REQUIRE(recv(zero_set[i].s, buf, 1, 0) == 1);
		REQUIRE(close(zero_set[i].c) == 0 && close(zero_set[i].s) == 0 && close(zero_set[i].ep) == 0);
	}
	REQUIRE(close(lis) == 0);
}

/* More threads than the table of waits that cannot block held, all parked at once: the probe
 * build holds the steps of waking and of the answers (HOLD 5), so that nothing drains the table
 * while the calls come, and lets them go after the calls were sent. Each call has a byte
 * queued and must report it; the service refuses none (`zero_busy`, `zero_out`). */
#define PARK_THREADS 24
static int park_started;
static int park_misses;

static void *park_worker(void *arg)
{
	int i = (int)(intptr_t)arg % ZERO_SETS;
	struct epoll_event ev[4];
	while (!__atomic_load_n(&zero_go, __ATOMIC_ACQUIRE))
		sched_yield();
	count_one(&park_started);
	int n = epoll_wait(zero_set[i].ep, ev, 4, 0);
	if (n != 1 || ev[0].data.u64 != (uint64_t)i + 1)
		count_one(&park_misses);
	return NULL;
}

static void epoll_zero_parked(void)
{
	int port, lis = listener(4, &port);
	struct epoll_event ev[4];
	char buf[2];
	for (int i = 0; i < ZERO_SETS; i++) {
		pair(lis, port, &zero_set[i].c, &zero_set[i].s);
		zero_set[i].ep = ep_new();
		ep_add(zero_set[i].ep, zero_set[i].s, EPOLLIN, (uint64_t)i + 1);
		REQUIRE(send(zero_set[i].c, "ab", 2, 0) == 2);
		REQUIRE(ep_wait(zero_set[i].ep, ev, 2000) == 1);
		REQUIRE(recv(zero_set[i].s, buf, 1, 0) == 1);
	}
	REQUIRE(setenv("STAFETO_NET_PROBE", "1", 1) == 0);
	unsigned wake = 5, off = 0;
	if (setsockopt(zero_set[0].s, SOL_SOCKET, SO_STAFETO_HOLD, &off, sizeof off) != 0) {
		printf("posix-net: epoll-zero-parked note: skipped, the service has no probe build\n");
		unsetenv("STAFETO_NET_PROBE");
	} else {
		unsigned busy = buffers_now(SO_STAFETO_ZERO_BUSY);
		unsigned out = buffers_now(SO_STAFETO_ZERO_OUT);
		REQUIRE(setsockopt(zero_set[0].s, SOL_SOCKET, SO_STAFETO_HOLD, &wake, sizeof wake) == 0);
		zero_go = 0;
		park_started = 0;
		park_misses = 0;
		pthread_t workers[PARK_THREADS];
		for (int i = 0; i < PARK_THREADS; i++)
			REQUIRE(pthread_create(&workers[i], NULL, park_worker, (void *)(intptr_t)i) == 0);
		__atomic_store_n(&zero_go, 1, __ATOMIC_RELEASE);
		long until = now_ms() + 20000;
		while (counted(&park_started) < PARK_THREADS && now_ms() < until)
			pause_ms(10);
		/* Time for every call to reach the service and park (or be refused). */
		pause_ms(300);
		REQUIRE(setsockopt(zero_set[0].s, SOL_SOCKET, SO_STAFETO_HOLD, &off, sizeof off) == 0);
		for (int i = 0; i < PARK_THREADS; i++)
			REQUIRE(pthread_join(workers[i], NULL) == 0);
		unsetenv("STAFETO_NET_PROBE");
		unsigned busy_now = buffers_now(SO_STAFETO_ZERO_BUSY) - busy;
		unsigned out_now = buffers_now(SO_STAFETO_ZERO_OUT) - out;
		printf("posix-net: epoll-zero-parked note: %d threads, misses %d, refusals %u, gave up %u\n",
		       PARK_THREADS, park_misses, busy_now, out_now);
		REQUIRE(park_misses == 0 && "every parked zero wait reported the byte that was queued");
		REQUIRE(busy_now == 0 && out_now == 0 && "the service refused no wait that cannot block");
	}
	for (int i = 0; i < ZERO_SETS; i++) {
		REQUIRE(recv(zero_set[i].s, buf, 1, 0) == 1);
		REQUIRE(close(zero_set[i].c) == 0 && close(zero_set[i].s) == 0 && close(zero_set[i].ep) == 0);
	}
	REQUIRE(close(lis) == 0);
}

/* Hold the two workers off accept for one burst. Measure from each connect
 * until POLLOUT with SO_ERROR zero. A delayed completion is a retry proxy. */
static int nginx_burst(int first, int second)
{
	enum { N = 64 };
	struct pollfd pf[N];
	long started[N];
	struct sockaddr_in a = at(LOOPBACK, 80);
	check = "nginx-burst";
	REQUIRE(first > 1 && second > 1 && first != second);
	for (int i = 0; i < N; i++) {
		pf[i] = (struct pollfd){ socket(AF_INET, SOCK_STREAM, 0), POLLOUT, 0 };
		REQUIRE(pf[i].fd >= 0);
		nonblock(pf[i].fd);
	}
	REQUIRE(kill(first, SIGSTOP) == 0 && kill(second, SIGSTOP) == 0);
	for (int i = 0; i < N; i++) {
		started[i] = now_ms();
		int r = connect(pf[i].fd, (struct sockaddr *)&a, sizeof a);
		REQUIRE(r == 0 || (r < 0 && errno == EINPROGRESS));
	}
	long resume = now_ms() + 150;
	int left = N, delayed = 0, resumed = 0;
	while (left && now_ms() - started[0] < 5000) {
		if (!resumed && now_ms() >= resume) {
			REQUIRE(kill(first, SIGCONT) == 0 && kill(second, SIGCONT) == 0);
			resumed = 1;
		}
		REQUIRE(poll(pf, N, 20) >= 0);
		long end = now_ms();
		for (int i = 0; i < N; i++) {
			if (!pf[i].revents)
				continue;
			int error = -1;
			socklen_t len = sizeof error;
			REQUIRE(pf[i].revents & POLLOUT);
			REQUIRE(getsockopt(pf[i].fd, SOL_SOCKET, SO_ERROR, &error, &len) == 0 && error == 0);
			delayed += end - started[i] > 500;
			pf[i].fd = -1;
			left--;
		}
	}
	if (!resumed)
		REQUIRE(kill(first, SIGCONT) == 0 && kill(second, SIGCONT) == 0);
	printf("posix-net: burst connected %d delayed %d launch_ms %ld\n",
	       N - left, delayed, started[N - 1] - started[0]);
	return left || delayed;
}

/* The accept queue of a listener (16 sockets requested here) fills
 * with connections that wait for accept; one more SYN finds no room and is
 * dropped. Then each of the 16 is reset by its peer before accept: their
 * sockets in the queue are closed, and 16 more connections, none accepted
 * before the last, each find a closed socket and have it replaced. The
 * counters of the listener are asked for while it stands (the build for the
 * steps says them on the console; xtask judges). */
static void reap_queue(void)
{
	enum { Q = 16 };
	int port, lis = listener(Q, &port);
	struct sockaddr_in a = at(LOOPBACK, port);
	struct linger rst = { 1, 0 };
	int c[Q];
	for (int i = 0; i < Q; i++) {
		c[i] = socket(AF_INET, SOCK_STREAM, 0);
		REQUIRE(c[i] >= 0);
		REQUIRE(connect(c[i], (struct sockaddr *)&a, sizeof a) == 0);
	}
	int extra = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(extra >= 0);
	nonblock(extra);
	errno = 0;
	REQUIRE(connect(extra, (struct sockaddr *)&a, sizeof a) == -1 && errno == EINPROGRESS);
	struct pollfd pf = { extra, POLLOUT, 0 };
	REQUIRE(poll(&pf, 1, 300) == 0);
	REQUIRE(close(extra) == 0);
	for (int i = 0; i < Q; i++) {
		REQUIRE(setsockopt(c[i], SOL_SOCKET, SO_LINGER, &rst, sizeof rst) == 0);
		REQUIRE(close(c[i]) == 0);
	}
	pause_ms(300);
	/* No accept between the connections: each SYN finds the queue without a
	 * socket that listens (the accept that follows a connection gives one) and
	 * has a closed one replaced. */
	int n[Q];
	for (int i = 0; i < Q; i++) {
		n[i] = socket(AF_INET, SOCK_STREAM, 0);
		REQUIRE(n[i] >= 0);
		REQUIRE(connect(n[i], (struct sockaddr *)&a, sizeof a) == 0);
	}
	for (int i = 0; i < Q; i++) {
		int s = accept(lis, NULL, NULL);
		REQUIRE(s >= 0);
		REQUIRE(close(s) == 0 && close(n[i]) == 0);
	}
	(void)buffers_now(SO_STAFETO_BUFFERED);
	pause_ms(200);
	printf("posix-net: reap-queue note: port %d resets %d\n", port, Q);
	REQUIRE(close(lis) == 0);
}

/* A reader of a stream on its own thread: `want` bytes in pieces of
 * `piece`, a pause of `pause_ms` after each, checked against `salt`. */
struct reader {
	int fd;
	size_t want;
	size_t piece;
	long pause_ms;
	unsigned salt;
	size_t got;
	int bad;
	int error;
};

/* The places the readers read into, one for each of four at once. */
static unsigned char read_space[4][16384];
static pthread_mutex_t read_space_lock = PTHREAD_MUTEX_INITIALIZER;
static int read_space_used[4];

static void *read_all(void *arg)
{
	struct reader *r = arg;
	int slot = -1;
	pthread_mutex_lock(&read_space_lock);
	for (int i = 0; i < 4 && slot < 0; i++)
		if (!read_space_used[i]) {
			read_space_used[i] = 1;
			slot = i;
		}
	pthread_mutex_unlock(&read_space_lock);
	if (slot < 0) {
		r->bad = 1;
		shutdown(r->fd, SHUT_RDWR);
		return NULL;
	}
	unsigned char *chunk = read_space[slot];
	while (r->got < r->want) {
		size_t ask = r->piece < sizeof read_space[0] ? r->piece : sizeof read_space[0];
		ssize_t n = recv(r->fd, chunk, ask, 0);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			r->error = n < 0 ? errno : -1;
			break;
		}
		if (!same(chunk, r->got, (size_t)n, r->salt))
			r->bad = 1;
		r->got += (size_t)n;
		if (r->pause_ms)
			pause_ms(r->pause_ms);
	}
	/* A reader that stops lets its sender go. */
	if (r->got < r->want)
		shutdown(r->fd, SHUT_RDWR);
	pthread_mutex_lock(&read_space_lock);
	read_space_used[slot] = 0;
	pthread_mutex_unlock(&read_space_lock);
	return NULL;
}

/* 64 KiB one way with one blocking send; the reader takes them on a thread. */
static void buffer_send(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	static unsigned char out[65536];
	fill(out, 0, sizeof out, 1);
	unsigned before = buffers_word(c, SO_STAFETO_BUFFERED);
	struct reader r = { s, sizeof out, 4096, 0, 1, 0, 0, 0 };
	pthread_t t;
	REQUIRE(pthread_create(&t, NULL, read_all, &r) == 0);
	long began = now_ms();
	REQUIRE(send(c, out, sizeof out, 0) == (ssize_t)sizeof out);
	REQUIRE(pthread_join(t, NULL) == 0);
	long took = now_ms() - began;
	REQUIRE(r.got == sizeof out && !r.bad);
	printf("posix-net: buffer-send took %ld ms\n", took);
	unsigned after = buffers_word(c, SO_STAFETO_BUFFERED);
	REQUIRE(after - before >= 64);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(lis) == 0);
}

struct writer {
	int fd;
	size_t total;
	size_t piece;
	unsigned salt;
	int bad;
};

static void *write_all(void *arg)
{
	struct writer *w = arg;
	unsigned char chunk[4096];
	size_t done = 0;
	if (w->piece > sizeof chunk) {
		w->bad = 1;
		return NULL;
	}
	while (done < w->total) {
		size_t n = w->total - done < w->piece ? w->total - done : w->piece;
		fill(chunk, done, n, w->salt);
		ssize_t sent = send(w->fd, chunk, n, 0);
		if (sent <= 0) {
			w->bad = 1;
			break;
		}
		done += (size_t)sent;
	}
	return NULL;
}

/* 64 KiB in one recv with MSG_WAITALL. */
static void buffer_recv(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	static unsigned char in[65536];
	struct writer w = { c, sizeof in, 3000, 2, 0 };
	pthread_t t;
	REQUIRE(pthread_create(&t, NULL, write_all, &w) == 0);
	REQUIRE(recv(s, in, sizeof in, MSG_WAITALL) == (ssize_t)sizeof in);
	/* The bytes before the join: a wrong count leaves the writer waiting. */
	REQUIRE(same(in, 0, sizeof in, 2));
	REQUIRE(pthread_join(t, NULL) == 0);
	REQUIRE(!w.bad);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(lis) == 0);
}

/* A non-blocking send of 256 KiB takes what the socket has room for; the
 * edge of EPOLLOUT comes when the reader makes room, and all of it arrives. */
static void buffer_nonblock(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	REQUIRE(fcntl(c, F_SETFL, fcntl(c, F_GETFL) | O_NONBLOCK) == 0);
	static unsigned char out[262144];
	static unsigned char in[16384];
	fill(out, 0, sizeof out, 3);
	int ep = ep_new();
	struct epoll_event ev[4];
	ep_add(ep, c, EPOLLOUT | EPOLLET, 7);
	REQUIRE(ep_wait(ep, ev, 2000) == 1 && (ev[0].events & EPOLLOUT));
	ssize_t first = send(c, out, sizeof out, 0);
	REQUIRE(first > 0 && first < (ssize_t)sizeof out);
	REQUIRE(send(c, out + first, sizeof out - (size_t)first, 0) == -1 && errno == EAGAIN);
	size_t sent = (size_t)first, got = 0;
	long end = now_ms() + 20000;
	while (got < sizeof out) {
		REQUIRE(now_ms() < end);
		ssize_t n = recv(s, in, sizeof in, MSG_DONTWAIT);
		if (n > 0) {
			REQUIRE(same(in, got, (size_t)n, 3));
			got += (size_t)n;
		}
		if (sent < sizeof out) {
			if (n <= 0)
				pause_ms(1);
			if (ep_wait(ep, ev, 0) == 1) {
				REQUIRE(ev[0].events & EPOLLOUT);
				ssize_t more = send(c, out + sent, sizeof out - sent, 0);
				REQUIRE(more > 0 || errno == EAGAIN);
				if (more > 0)
					sent += (size_t)more;
			}
		} else if (n <= 0) {
			pause_ms(1);
		}
	}
	REQUIRE(sent == sizeof out);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(ep) == 0 && close(lis) == 0);
}

/* A header of 200 bytes and a body of 64 KiB in one writev: in order, and
 * through the buffer. */
static void buffer_writev(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	static unsigned char whole[200 + 65536];
	fill(whole, 0, sizeof whole, 4);
	struct iovec iov[2] = { { whole, 200 }, { whole + 200, 65536 } };
	unsigned before = buffers_word(c, SO_STAFETO_BUFFERED);
	struct reader r = { s, sizeof whole, 700, 0, 4, 0, 0, 0 };
	pthread_t t;
	REQUIRE(pthread_create(&t, NULL, read_all, &r) == 0);
	REQUIRE(writev(c, iov, 2) == (ssize_t)sizeof whole);
	REQUIRE(pthread_join(t, NULL) == 0);
	REQUIRE(r.got == sizeof whole && !r.bad);
	/* The reader read by messages (700 bytes): the counter grew by the send. */
	REQUIRE(buffers_word(c, SO_STAFETO_BUFFERED) - before >= 64);
	/* Eight parts of 700 bytes, each small enough for a message: as one
	 * send of 5 600 bytes they go through the buffer, part by part none
	 * would. */
	struct iovec small[8];
	for (int i = 0; i < 8; i++) {
		small[i].iov_base = whole + 700 * i;
		small[i].iov_len = 700;
	}
	before = buffers_word(c, SO_STAFETO_BUFFERED);
	r = (struct reader){ s, 5600, 700, 0, 4, 0, 0, 0 };
	REQUIRE(pthread_create(&t, NULL, read_all, &r) == 0);
	REQUIRE(writev(c, small, 8) == 5600);
	REQUIRE(pthread_join(t, NULL) == 0);
	REQUIRE(r.got == 5600 && !r.bad);
	REQUIRE(buffers_word(c, SO_STAFETO_BUFFERED) - before >= 5);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(lis) == 0);
}

struct sender {
	int fd;
	int bad;
	ssize_t sent;
	int error;
};

/* The bytes the four senders of `buffer-threads` send (salt 10). */
static unsigned char quarter[262144];

static void *send_quarter(void *arg)
{
	struct sender *x = arg;
	x->sent = send(x->fd, quarter, sizeof quarter, MSG_NOSIGNAL);
	x->error = errno;
	if (x->sent != (ssize_t)sizeof quarter)
		x->bad = 1;
	return NULL;
}

/* Four threads send 256 KiB each into four sockets to slow readers. */
static void buffer_threads(void)
{
	int port, lis = listener(8, &port);
	int c[4], s[4];
	pthread_t ts[4], tr[4];
	struct sender x[4];
	struct reader r[4];
	fill(quarter, 0, sizeof quarter, 10);
	for (int i = 0; i < 4; i++) {
		pair(lis, port, &c[i], &s[i]);
		x[i] = (struct sender){ c[i], 0, 0, 0 };
		r[i] = (struct reader){ s[i], 262144, 8192, 1, 10, 0, 0, 0 };
	}
	for (int i = 0; i < 4; i++) {
		REQUIRE(pthread_create(&tr[i], NULL, read_all, &r[i]) == 0);
		REQUIRE(pthread_create(&ts[i], NULL, send_quarter, &x[i]) == 0);
	}
	for (int i = 0; i < 4; i++) {
		REQUIRE(pthread_join(ts[i], NULL) == 0 && pthread_join(tr[i], NULL) == 0);
		if (x[i].bad || r[i].got != 262144 || r[i].bad)
			printf("posix-net: buffer-threads note: %d sent %ld errno %d, read %lu errno %d bad %d\n",
			       i, (long)x[i].sent, x[i].error, (unsigned long)r[i].got, r[i].error, r[i].bad);
		REQUIRE(!x[i].bad && r[i].got == 262144 && !r[i].bad);
		REQUIRE(close(c[i]) == 0 && close(s[i]) == 0);
	}
	REQUIRE(close(lis) == 0);
}

/* A forked child has no buffer of the parent's: it sends 64 KiB and the
 * service has one buffer more, its own. */
static void buffer_fork(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	static unsigned char out[65536];
	/* The parent has its buffer (the checks before took it). */
	fill(out, 0, sizeof out, 5);
	struct reader warm = { s, sizeof out, 16384, 0, 5, 0, 0, 0 };
	pthread_t t;
	REQUIRE(pthread_create(&t, NULL, read_all, &warm) == 0);
	REQUIRE(send(c, out, sizeof out, 0) == (ssize_t)sizeof out);
	REQUIRE(pthread_join(t, NULL) == 0 && !warm.bad);
	unsigned base = buffers_word(c, SO_STAFETO_BUFFERS) & 0xFFFF;
	struct reader r = { s, sizeof out, 16384, 0, 6, 0, 0, 0 };
	REQUIRE(pthread_create(&t, NULL, read_all, &r) == 0);
	pid_t kid = fork();
	REQUIRE(kid >= 0);
	if (kid == 0) {
		fill(out, 0, sizeof out, 6);
		if (send(c, out, sizeof out, 0) != (ssize_t)sizeof out)
			_exit(71);
		unsigned now = buffers_word(c, SO_STAFETO_BUFFERS) & 0xFFFF;
		_exit(now == base + 1 ? 0 : 72);
	}
	REQUIRE(wait_exit(kid) == 0);
	REQUIRE(pthread_join(t, NULL) == 0);
	REQUIRE(r.got == sizeof out && !r.bad);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(lis) == 0);
}

/* A stream through the loopback of this process, 64 KiB through it, and the
 * buffers of the service after. */
static unsigned send_own_64k(void)
{
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	static unsigned char out[65536];
	fill(out, 0, sizeof out, 8);
	struct reader r = { s, sizeof out, 700, 0, 8, 0, 0, 0 };
	pthread_t t;
	REQUIRE(pthread_create(&t, NULL, read_all, &r) == 0);
	REQUIRE(send(c, out, sizeof out, 0) == (ssize_t)sizeof out);
	REQUIRE(pthread_join(t, NULL) == 0 && r.got == sizeof out && !r.bad);
	unsigned now = buffers_word(c, SO_STAFETO_BUFFERS) & 0xFFFF;
	REQUIRE(close(c) == 0 && close(s) == 0 && close(lis) == 0);
	return now;
}

/* The image after `exec` in `buffer-exec`: the service let the old image's
 * buffer go, and this image takes its own at its first large send. */
static int buffer_exec_child(unsigned base)
{
	check = "buffer-exec";
	unsigned after_exec = buffers_now(SO_STAFETO_BUFFERS) & 0xFFFF;
	if (after_exec != base) {
		printf("posix-net: buffer-exec failed: %u buffers after exec, %u before the child's errno 0\n",
		       after_exec, base);
		return 73;
	}
	return send_own_64k() == base + 1 ? 0 : 74;
}

/* A process with a buffer runs `exec` of itself. */
static void buffer_exec(void)
{
	unsigned base = buffers_now(SO_STAFETO_BUFFERS) & 0xFFFF;
	pid_t kid = fork();
	REQUIRE(kid >= 0);
	if (kid == 0) {
		if (send_own_64k() != base + 1)
			_exit(75);
		char number[16];
		snprintf(number, sizeof number, "%u", base);
		char *args[] = { (char *)self, "buffer-exec-child", number, NULL };
		execve(self, args, environ);
		_exit(76);
	}
	REQUIRE(wait_exit(kid) == 0);
}

static volatile sig_atomic_t interrupted;
static void on_usr1(int sig)
{
	(void)sig;
	interrupted = 1;
}

struct poke {
	pthread_t target;
	long after_ms;
};

static void *poke_later(void *arg)
{
	struct poke *p = arg;
	pause_ms(p->after_ms);
	pthread_kill(p->target, SIGUSR1);
	return NULL;
}

/* The reader of `buffer-signal`: nothing until the signal came, so that the
 * send waits for room when it comes, then everything. */
static void *read_after_signal(void *arg)
{
	while (!interrupted)
		pause_ms(5);
	return read_all(arg);
}

/* A signal without SA_RESTART in the middle of a blocking send of 1 MiB:
 * the count of the bytes that went, and a second send takes the rest. */
static void buffer_signal(void)
{
	struct sigaction sa, old;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = on_usr1;
	REQUIRE(sigaction(SIGUSR1, &sa, &old) == 0);
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	static unsigned char out[1048576];
	fill(out, 0, sizeof out, 9);
	struct reader r = { s, sizeof out, 16384, 0, 9, 0, 0, 0 };
	pthread_t tr, tp;
	struct poke p = { pthread_self(), 150 };
	interrupted = 0;
	REQUIRE(pthread_create(&tr, NULL, read_after_signal, &r) == 0);
	REQUIRE(pthread_create(&tp, NULL, poke_later, &p) == 0);
	ssize_t first = send(c, out, sizeof out, 0);
	REQUIRE(pthread_join(tp, NULL) == 0);
	REQUIRE(interrupted);
	REQUIRE(first > 0 && first < (ssize_t)sizeof out);
	REQUIRE(send(c, out + first, sizeof out - (size_t)first, 0) ==
		(ssize_t)(sizeof out - (size_t)first));
	REQUIRE(pthread_join(tr, NULL) == 0);
	REQUIRE(r.got == sizeof out && !r.bad);
	REQUIRE(sigaction(SIGUSR1, &old, NULL) == 0);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(lis) == 0);
}

#ifndef F_SETOWN
#error "relibc has no F_SETOWN"
#endif
#ifndef TCP_CORK
#include <netinet/tcp.h>
#endif

/* F_SETOWN and F_GETOWN on a socket of the pipe service and one of the
 * network service, FIOASYNC and FIONBIO on the first. */
/* The second network device goes to a program only where /etc/netd.conf
 * says `handover 1`: in this image (one device, no such line) the claim of
 * the superuser is EPERM, before the service looks for the device (which
 * would answer ENODEV). */
static void fast_claim_off(void)
{
	struct stafeto_fast_claim c;
	errno = 0;
	REQUIRE(stafeto_fast_claim(&c, STAFETO_FAST_ONCE) == -1 && errno == EPERM);
}

static void fsetown(void)
{
	int u[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0);
	int n = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(n >= 0);
	int fds[2] = { u[0], n };
	for (int i = 0; i < 2; i++) {
		REQUIRE(fcntl(fds[i], F_GETOWN) == 0);
		REQUIRE(fcntl(fds[i], F_SETOWN, getpid()) == 0);
		REQUIRE(fcntl(fds[i], F_GETOWN) == getpid());
	}
	/* The owner belongs to its descriptor. */
	REQUIRE(fcntl(u[1], F_GETOWN) == 0);
	int on = 1;
	REQUIRE(ioctl(u[0], FIOASYNC, &on) == 0);
	REQUIRE(ioctl(u[0], FIONBIO, &on) == 0);
	REQUIRE(fcntl(u[0], F_GETFL) & O_NONBLOCK);
	char byte;
	REQUIRE(recv(u[0], &byte, 1, 0) == -1 && errno == EAGAIN);
	/* A file has no owner of signals. */
	int p[2];
	REQUIRE(pipe(p) == 0);
	REQUIRE(fcntl(p[0], F_SETOWN, getpid()) == -1 && errno == EINVAL);
	REQUIRE(ioctl(p[0], FIOASYNC, &on) == -1 && errno == ENOTTY);
	/* TCP_CORK is known and not taken. */
	REQUIRE(setsockopt(n, IPPROTO_TCP, TCP_CORK, &on, sizeof on) == -1 && errno == ENOPROTOOPT);
	REQUIRE(close(u[0]) == 0 && close(u[1]) == 0 && close(n) == 0);
	REQUIRE(close(p[0]) == 0 && close(p[1]) == 0);
	/* A descriptor that closed lets its record go: the number again has none. */
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0);
	REQUIRE(fcntl(u[0], F_GETOWN) == 0);
	REQUIRE(close(u[0]) == 0 && close(u[1]) == 0);
}

/* nginx's own check of EPOLLRDHUP: a pair of AF_UNIX, one end closed; and
 * POLLRDHUP of poll on the other. */
static void epoll_rdhup_unix(void)
{
	int u[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, u) == 0);
	int ep = ep_new();
	struct epoll_event ee;
	ee.events = EPOLLET | EPOLLIN | EPOLLRDHUP;
	ee.data.u64 = 0;
	REQUIRE(epoll_ctl(ep, EPOLL_CTL_ADD, u[0], &ee) == 0);
	REQUIRE(close(u[1]) == 0);
	long began = now_ms();
	REQUIRE(epoll_wait(ep, &ee, 1, 1000) == 1);
	REQUIRE(now_ms() - began < 1000);
	REQUIRE((ee.events & EPOLLRDHUP) && (ee.events & EPOLLIN));
	struct pollfd pf = { u[0], POLLIN | POLLRDHUP, 0 };
	REQUIRE(poll(&pf, 1, 1000) == 1 && (pf.revents & POLLRDHUP));
	/* Not asked for, not given. */
	pf.events = POLLIN;
	REQUIRE(poll(&pf, 1, 1000) == 1 && !(pf.revents & POLLRDHUP));
	REQUIRE(close(u[0]) == 0 && close(ep) == 0);
	/* POLLRDHUP of a stream of the network service. */
	int port, lis = listener(4, &port);
	int c, s;
	pair(lis, port, &c, &s);
	REQUIRE(shutdown(c, SHUT_WR) == 0);
	struct pollfd pn = { s, POLLRDHUP, 0 };
	REQUIRE(poll(&pn, 1, 2000) == 1 && (pn.revents & POLLRDHUP));
	REQUIRE(close(c) == 0 && close(s) == 0 && close(lis) == 0);
}


/* ---------------------------------------------------------------- stack instances:
 * the service runs an instance of its stack on each CPU of its mask, and a process's
 * session gets its home at its first call that makes a socket, the instance on the CPU of
 * the calling thread. One worker on each CPU of the process (three on CPUs 1 to 3 in the
 * pinned image) makes a listener, connects to the next worker's and accepts the
 * previous one's, so every connection but a single CPU's own is a loopback connection
 * between two instances, and sends a byte round the ring and back. Each worker then reads
 * its home (the number of the instance that holds its session) and the count of its calls
 * that were made from another CPU than the home's: both are compared. The check runs
 * in a process of its own (`posix-net ADDRESS instances`): a process that has made sockets
 * is homed already, and so are the children it forks. */

#define SO_STAFETO_HOME 0x7353
#define SO_STAFETO_CALLS 0x7354
#define SO_STAFETO_REMOTE 0x7355
#define SO_STAFETO_COUNT 0x7356
#define WORKERS 4

struct worker_report {
	int cpu, home;
	unsigned calls, remote, round;
};

static unsigned stafeto_opt(int fd, int name)
{
	unsigned v = 0;
	socklen_t len = sizeof v;
	REQUIRE(getsockopt(fd, SOL_SOCKET, name, &v, &len) == 0);
	return v;
}

/* The CPUs the process may run on, in order. */
static int process_cpus(int *list)
{
	cpu_set_t set;
	int n = 0;

	CPU_ZERO(&set);
	REQUIRE(sched_getaffinity(0, sizeof set, &set) == 0);
	for (int c = 0; c < 8 && n < WORKERS; c++)
		if (CPU_ISSET(c, &set))
			list[n++] = c;
	return n;
}

static void worker_run(int rank, int count, int cpu, int up, int down)
{
	struct worker_report rep;
	int ports[WORKERS], port;

	memset(&rep, 0, sizeof rep);
	/* The first call that makes a socket homes the session by this thread's CPU. */
	rep.cpu = sched_getcpu();
	int lis = listener(8, &port);
	int one = 1;
	REQUIRE(setsockopt(lis, SOL_SOCKET, SO_STAFETO_COUNT, &one, sizeof one) == 0);
	REQUIRE(write(up, &port, sizeof port) == (ssize_t)sizeof port);
	REQUIRE(read(down, ports, sizeof ports) == (ssize_t)sizeof ports);
	int next = (rank + 1) % count, prev = (rank + count - 1) % count;
	int c = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(c >= 0);
	struct sockaddr_in a = at(LOOPBACK, ports[next]);
	REQUIRE(connect(c, (struct sockaddr *)&a, sizeof a) == 0);
	int s = accept(lis, NULL, NULL);
	REQUIRE(s >= 0);
	/* A byte round the ring and the answer back. */
	char out = (char)('a' + rank), in = 0;
	REQUIRE(write(c, &out, 1) == 1);
	REQUIRE(read(s, &in, 1) == 1 && in == (char)('a' + prev));
	out = (char)('A' + rank);
	REQUIRE(write(s, &out, 1) == 1);
	REQUIRE(read(c, &in, 1) == 1 && in == (char)('A' + next));
	/* And a round of the worker's own, between sockets of its instance. */
	int own_c, own_s;
	pair(lis, port, &own_c, &own_s);
	exchange(own_c, own_s, 'o');
	rep.home = (int)stafeto_opt(lis, SO_STAFETO_HOME);
	rep.calls = stafeto_opt(lis, SO_STAFETO_CALLS);
	rep.remote = stafeto_opt(lis, SO_STAFETO_REMOTE);
	rep.round = (unsigned)count;
	(void)cpu;
	REQUIRE(write(up, &rep, sizeof rep) == (ssize_t)sizeof rep);
	REQUIRE(close(own_c) == 0 && close(own_s) == 0);
	REQUIRE(close(c) == 0 && close(s) == 0 && close(lis) == 0);
	_exit(0);
}

static void instances(void)
{
	int cpus[WORKERS], n = process_cpus(cpus);
	cpu_set_t all;
	int up[WORKERS][2], down[WORKERS][2];
	pid_t pids[WORKERS];

	REQUIRE(n >= 1);
	CPU_ZERO(&all);
	REQUIRE(sched_getaffinity(0, sizeof all, &all) == 0);
	for (int i = 0; i < n; i++) {
		REQUIRE(pipe(up[i]) == 0 && pipe(down[i]) == 0);
		/* The child takes the mask of one CPU and is placed on it. */
		cpu_set_t one;
		CPU_ZERO(&one);
		CPU_SET(cpus[i], &one);
		REQUIRE(sched_setaffinity(0, sizeof one, &one) == 0);
		pids[i] = fork();
		REQUIRE(pids[i] >= 0);
		if (pids[i] == 0)
			worker_run(i, n, cpus[i], up[i][1], down[i][0]);
	}
	REQUIRE(sched_setaffinity(0, sizeof all, &all) == 0);
	int ports[WORKERS];
	for (int i = 0; i < n; i++)
		REQUIRE(read(up[i][0], &ports[i], sizeof ports[i]) == (ssize_t)sizeof ports[i]);
	int full[WORKERS] = { 0 };
	for (int i = 0; i < n; i++)
		full[i] = ports[i];
	for (int i = 0; i < n; i++)
		REQUIRE(write(down[i][1], full, sizeof full) == (ssize_t)sizeof full);
	unsigned calls_total = 0;
	for (int i = 0; i < n; i++) {
		struct worker_report rep;
		REQUIRE(read(up[i][0], &rep, sizeof rep) == (ssize_t)sizeof rep);
		int status = 0;
		REQUIRE(waitpid(pids[i], &status, 0) == pids[i]);
		REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		printf("posix-net: instances note: worker %d cpu %d home %d calls %u remote %u\n",
		       i, rep.cpu, rep.home, rep.calls, rep.remote);
		/* The worker stood on the CPU its mask names, its home is the instance of that CPU,
		 * and no call it made crossed to another CPU. */
		REQUIRE(rep.cpu == cpus[i]);
		REQUIRE(rep.home == cpus[i]);
		REQUIRE(rep.remote == 0);
		calls_total += rep.calls;
	}
	REQUIRE(calls_total > 0);
}

/* The home of a session: a call that reads the session (the second device's config, which makes
 * no socket) waits while another thread is in the middle of the ask of the home (HOMING 1, set
 * by the probe), because the reply replaces the session and closes the old handle. A fork waits
 * the same way, so a child never starts with an ask that no thread of its own will finish. */
#define SO_STAFETO_HOMING 0x7357

static volatile int config_done;

static void *config_thread(void *arg)
{
	struct stafeto_fast_config c;

	(void)arg;
	(void)stafeto_fast_config(&c);
	config_done = 1;
	return NULL;
}

static void home_fork(void)
{
	int port, lis = listener(8, &port);
	unsigned one = 1, zero = 0;

	/* The hook is open only where the environment names it. */
	unsigned state = 0;
	socklen_t slen = sizeof state;
	REQUIRE(getsockopt(lis, SOL_SOCKET, SO_STAFETO_HOMING, &state, &slen) != 0);
	REQUIRE(setenv("STAFETO_NET_PROBE", "1", 1) == 0);
	REQUIRE(setsockopt(lis, SOL_SOCKET, SO_STAFETO_HOMING, &one, sizeof one) == 0);
	pthread_t reader;
	REQUIRE(pthread_create(&reader, NULL, config_thread, NULL) == 0);
	struct timespec nap = { 0, 200 * 1000 * 1000 };
	nanosleep(&nap, NULL);
	REQUIRE(config_done == 0);
	/* A spawn does not wait for the ask (nor does an exec, whose other threads are stopped and
	 * never end it): the child comes and goes while the flag stands at 1. */
	{
		int p[2];
		char number[16], *args[] = { NULL, (char *)"spawn-child", number, NULL };
		pid_t kid;

		REQUIRE(pipe(p) == 0);
		snprintf(number, sizeof number, "%d", p[1]);
		args[0] = (char *)self;
		alarm(30);
		REQUIRE(posix_spawn(&kid, self, NULL, NULL, args, environ) == 0);
		REQUIRE(wait_exit(kid) == 0);
		char b = 0;
		REQUIRE(read(p[0], &b, 1) == 1 && b == 'x');
		alarm(0);
		close(p[0]);
		close(p[1]);
	}
	REQUIRE(setsockopt(lis, SOL_SOCKET, SO_STAFETO_HOMING, &zero, sizeof zero) == 0);
	REQUIRE(pthread_join(reader, NULL) == 0 && config_done == 1);
	unsetenv("STAFETO_NET_PROBE");
	/* With the ask done a fork child makes its socket at once. */
	pid_t child = fork();
	REQUIRE(child >= 0);
	if (child == 0) {
		alarm(10);
		int s = socket(AF_INET, SOCK_STREAM, 0);
		_exit(s < 0 ? 3 : 0);
	}
	int status = 0;
	REQUIRE(waitpid(child, &status, 0) == child);
	REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	REQUIRE(close(lis) == 0);
}

/* `posix-net stat`: the two options of the shared buffers. */
static int stat_buffers(void)
{
	unsigned buffers = buffers_now(SO_STAFETO_BUFFERS);
	unsigned kib = buffers_now(SO_STAFETO_BUFFERED);
	printf("posix-net: buffers %u limit %u buffered %u KiB\n", buffers & 0xFFFF, buffers >> 16, kib);
	printf("posix-net: late_ready %u\n", buffers_now(SO_STAFETO_LATE_READY));
	printf("posix-net: zero_busy %u zero_out %u\n", buffers_now(SO_STAFETO_ZERO_BUSY),
	       buffers_now(SO_STAFETO_ZERO_OUT));
	return 0;
}

/* `posix-net dump`: HOLD 4 of the service (its feature probe-dump) for each instance of the
 * service: the home of a session is the CPU of its first call, so one child on each CPU of the
 * process makes the call that lands on the instance of that CPU. */
static int dump_interest(void)
{
	unsigned dump = 4;
	int cpus[WORKERS], n = process_cpus(cpus), bad = 0;
	cpu_set_t all;
	if (setenv("STAFETO_NET_PROBE", "1", 1) != 0 || n < 1)
		return 1;
	CPU_ZERO(&all);
	if (sched_getaffinity(0, sizeof all, &all) != 0)
		return 1;
	for (int i = 0; i < n; i++) {
		cpu_set_t one;
		CPU_ZERO(&one);
		CPU_SET(cpus[i], &one);
		if (sched_setaffinity(0, sizeof one, &one) != 0)
			return 1;
		pid_t child = fork();
		if (child < 0)
			return 1;
		if (child == 0) {
			int fd = socket(AF_INET, SOCK_DGRAM, 0);
			int rc = fd < 0 ? -1 : setsockopt(fd, SOL_SOCKET, SO_STAFETO_HOLD, &dump, sizeof dump);
			printf("posix-net: dump on cpu %d %s, errno %d\n", cpus[i],
			       rc == 0 ? "done" : "refused: the service has no probe-dump build", rc == 0 ? 0 : errno);
			fflush(stdout);
			_exit(rc == 0 ? 0 : 1);
		}
		int status = 0;
		if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
			bad = 1;
	}
	if (sched_setaffinity(0, sizeof all, &all) != 0)
		return 1;
	return bad;
}

/* `posix-net readfile PATH N`: N reads of the whole file PATH by pread in
 * pieces of 32 KiB, as nginx reads a file it sends (output_buffers 32k);
 * prints the time of one read of the file, the shortest and the longest. */
static int readfile(const char *path, int rounds)
{
	static char piece[32 * 1024];
	int fd = open(path, O_RDONLY);
	if (fd < 0 || rounds < 1) {
		printf("posix-net: readfile %s: %s\n", path, fd < 0 ? strerror(errno) : "no rounds");
		return 1;
	}
	long long total = 0, least = -1, most = 0, bytes = 0;
	for (int r = 0; r < rounds; r++) {
		struct timespec a, b;
		clock_gettime(CLOCK_MONOTONIC, &a);
		off_t at = 0;
		for (;;) {
			ssize_t n = pread(fd, piece, sizeof piece, at);
			if (n < 0) {
				printf("posix-net: readfile %s: pread at %lld: %s\n", path, (long long)at,
				       strerror(errno));
				return 1;
			}
			if (n == 0)
				break;
			at += n;
		}
		clock_gettime(CLOCK_MONOTONIC, &b);
		long long ns = (b.tv_sec - a.tv_sec) * 1000000000LL + (b.tv_nsec - a.tv_nsec);
		total += ns;
		least = least < 0 || ns < least ? ns : least;
		most = ns > most ? ns : most;
		bytes = at;
	}
	close(fd);
	printf("posix-net: readfile %lld bytes %d rounds mean %lld us least %lld us most %lld us\n",
	       bytes, rounds, total / rounds / 1000, least / 1000, most / 1000);
	return 0;
}

/* ---------------------------------------------------------------- the shares of the users
 * (#1837): user 1000 takes every clone the network service gives it, by a chain that no fork
 * bounds. Beside it the superuser still makes a socket and forks, and so does user 1001. On two
 * CPUs all of them stand on the second one, whose instance is away from the home of the sessions
 * they start with: this process makes no socket, so each child asks for its home itself. */
extern int stafeto_probe_clones_fill(unsigned service, int identified, int *refusal);

enum { NET_CLONES = 3, USER_SHARE = 192, UNNAMED_SHARE = 48 };

struct filled {
	int home, named, named_refusal, unnamed, unnamed_refusal;
};

static void on_last_cpu(void)
{
	cpu_set_t all, one;
	REQUIRE(sched_getaffinity(0, sizeof all, &all) == 0);
	int last = -1;
	for (int cpu = 0; cpu < CPU_SETSIZE; cpu++)
		if (CPU_ISSET(cpu, &all))
			last = cpu;
	REQUIRE(last >= 0);
	CPU_ZERO(&one);
	CPU_SET(last, &one);
	REQUIRE(sched_setaffinity(0, sizeof one, &one) == 0);
}

/* A child of `uid` that makes a socket, forks and waits for its child: 0, or the errno of the
 * step that failed. */
static int socket_and_fork(uid_t uid, const char *who)
{
	pid_t pid = fork();
	if (pid < 0) {
		int error = errno;
		printf("posix-net: clone-share note: a fork for %s beside the flood: errno %d\n", who,
		       error);
		return error;
	}
	if (pid == 0) {
		if (uid != 0 && setuid(uid) != 0)
			_exit(100);
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0)
			_exit(errno);
		printf("posix-net: clone-share note: %s has its home on instance %u\n", who,
		       stafeto_opt(fd, SO_STAFETO_HOME));
		fflush(stdout);
		pid_t kid = fork();
		if (kid < 0)
			_exit(errno);
		if (kid == 0)
			_exit(0);
		int status = 0;
		if (waitpid(kid, &status, 0) != kid || status != 0)
			_exit(ECHILD);
		_exit(0);
	}
	int status = 0;
	REQUIRE(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
	printf("posix-net: clone-share note: a fork of %s beside the flood: errno %d\n", who,
	       WEXITSTATUS(status));
	return WEXITSTATUS(status);
}

static void clone_share(void)
{
	cpu_set_t all;
	REQUIRE(sched_getaffinity(0, sizeof all, &all) == 0);
	on_last_cpu();
	int up[2], down[2];
	REQUIRE(pipe(up) == 0 && pipe(down) == 0);
	pid_t hog = fork();
	REQUIRE(hog >= 0);
	if (hog == 0) {
		close(up[0]);
		close(down[1]);
		struct filled took = { -2, -2, 0, 0, 0 };
		int own = socket(AF_INET, SOCK_STREAM, 0);
		if (own >= 0 && setuid(1000) == 0) {
			took.home = (int)stafeto_opt(own, SO_STAFETO_HOME);
			/* The requests with no identity first: a session that has shown one
			 * counts for its user whatever the next request brings. */
			took.unnamed = stafeto_probe_clones_fill(NET_CLONES, 0, &took.unnamed_refusal);
			took.named = stafeto_probe_clones_fill(NET_CLONES, 1, &took.named_refusal);
		}
		if (write(up[1], &took, sizeof took) != sizeof took)
			_exit(2);
		char go;
		_exit(read(down[0], &go, 1) == 0 ? 0 : 3);
	}
	close(up[1]);
	close(down[0]);
	struct filled took = { -3, -3, 0, 0, 0 };
	REQUIRE(read(up[0], &took, sizeof took) == sizeof took);
	close(up[0]);
	printf("posix-net: clone-share note: user 1000 on instance %d holds %d (errno %d) and %d unnamed (errno %d)\n",
	       took.home, took.named, took.named_refusal, took.unnamed, took.unnamed_refusal);
	fflush(stdout);
	int error = socket_and_fork(0, "the superuser");
	REQUIRE(error == 0);
	error = socket_and_fork(1001, "user 1001");
	REQUIRE(error == 0);
	REQUIRE(took.named == USER_SHARE && took.named_refusal == EAGAIN);
	REQUIRE(took.unnamed == UNNAMED_SHARE && took.unnamed_refusal == EAGAIN);
	close(down[1]);
	REQUIRE(wait_exit(hog) == 0);
	REQUIRE(sched_setaffinity(0, sizeof all, &all) == 0);
}

extern int stafeto_probe_net_askers_make(unsigned sessions);
extern int stafeto_probe_net_askers_ask(void);

/* The queue of identities of the network service has 16 places. As many sessions of the
 * superuser ask whom they are for and never repeat their request; the superuser still forks
 * once the answers are old. */
static void stale_asks(void)
{
	int up[2], down[2];
	REQUIRE(pipe(up) == 0 && pipe(down) == 0);
	pid_t silent = fork();
	REQUIRE(silent >= 0);
	if (silent == 0) {
		close(up[0]);
		close(down[1]);
		int own = socket(AF_INET, SOCK_STREAM, 0);
		int asked = own >= 0 && stafeto_probe_net_askers_make(16) == 16
				    ? stafeto_probe_net_askers_ask()
				    : -2;
		if (write(up[1], &asked, sizeof asked) != sizeof asked)
			_exit(2);
		char go;
		_exit(read(down[0], &go, 1) == 0 ? 0 : 3);
	}
	close(up[1]);
	close(down[0]);
	int asked = -3;
	REQUIRE(read(up[0], &asked, sizeof asked) == sizeof asked);
	close(up[0]);
	printf("posix-net: stale-asks note: %d sessions asked and went silent\n", asked);
	fflush(stdout);
	REQUIRE(asked == 16);
	struct timespec old = { 0, 200000000 };
	REQUIRE(nanosleep(&old, NULL) == 0);
	REQUIRE(socket_and_fork(0, "the superuser") == 0);
	close(down[1]);
	REQUIRE(wait_exit(silent) == 0);
}

/* The same places against a client that does not go silent: the superuser makes 16 sessions,
 * becomes user 1000, and asks through each every 20 ms with its credentials moved each time, so
 * that no answer is ever the current one. The superuser and user 1001 still fork. */
enum { MOVED_FORKS = 5 };

static void moved_asks(void)
{
	int up[2];
	REQUIRE(pipe(up) == 0);
	pid_t asker = fork();
	REQUIRE(asker >= 0);
	if (asker == 0) {
		close(up[0]);
		int own = socket(AF_INET, SOCK_STREAM, 0);
		if (own < 0 || stafeto_probe_net_askers_make(16) != 16 || setuid(1000) != 0)
			_exit(2);
		struct timespec pause = { 0, 20000000 };
		for (int round = 0;; round++) {
			if (setuid(1000) != 0 || stafeto_probe_net_askers_ask() < 0)
				_exit(3);
			if (round == 10 && write(up[1], "a", 1) != 1)
				_exit(4);
			nanosleep(&pause, NULL);
		}
	}
	close(up[1]);
	char byte;
	REQUIRE(read(up[0], &byte, 1) == 1);
	close(up[0]);
	for (int i = 0; i < MOVED_FORKS; i++) {
		REQUIRE(socket_and_fork(0, "the superuser") == 0);
		REQUIRE(socket_and_fork(1001, "user 1001") == 0);
	}
	REQUIRE(kill(asker, SIGKILL) == 0);
	int status = 0;
	REQUIRE(waitpid(asker, &status, 0) == asker && WIFSIGNALED(status));
}

static const struct {
	const char *name;
	void (*run)(void);
} CHECKS[] = {
	{ "limits", limits },
	{ "nofile-low", nofile_low },
	{ "rcvbuf-tiers", rcvbuf_tiers },
	{ "fds-1000", fds_1000 },
	{ "fork-900", fork_900 },
	{ "clofork-many", clofork_many },
	{ "exec-64", exec_64 },
	{ "spawn-high", spawn_high },
	{ "sockets-1000", sockets_1000 },
	{ "ephemeral-block", ephemeral_block },
	{ "bind-reuse-accepted", bind_reuse_accepted },
	{ "epoll-basic", epoll_basic },
	{ "epoll-200", epoll_200 },
	{ "epoll-lt", epoll_lt },
	{ "epoll-zero-held", epoll_zero_held },
	{ "epoll-zero-many", epoll_zero_many },
	{ "epoll-zero-parked", epoll_zero_parked },
	{ "epoll-et", epoll_et },
	{ "epoll-et-out", epoll_et_out },
	{ "epoll-et-pipe", epoll_et_pipe },
	{ "epoll-oneshot", epoll_oneshot },
	{ "epoll-close", epoll_close },
	{ "epoll-fork", epoll_fork },
	{ "epoll-exec", epoll_exec },
	{ "epoll-errors", epoll_errors },
	{ "epoll-rdhup", epoll_rdhup },
	{ "epoll-err-rst", epoll_err_rst },
	{ "epoll-signal", epoll_signal },
	{ "epoll-stale-list", epoll_stale_list },
	{ "epoll-et-inout", epoll_et_inout },
	{ "epoll-listener", epoll_listener },
	{ "epoll-threads", epoll_threads },
	{ "poll-1000", poll_1000 },
	{ "select-high", select_high },
	{ "fionread", fionread },
	{ "epoll-1000", epoll_1000 },
	{ "listen-again", listen_again },
	{ "syn-full", syn_full },
	{ "timewait-syn", timewait_syn },
	{ "closed-four", closed_four },
	{ "reuseport-4", reuseport_4 },
	{ "reuseport-handoff", reuseport_handoff },
	{ "reuseport-churn", reuseport_churn },
	{ "reuseport-uid", reuseport_uid },
	{ "linger-0", linger_0 },
	{ "linger-wait", linger_wait },
	{ "rcvtimeo", rcvtimeo },
	{ "sndtimeo", sndtimeo },
	{ "accept-clofork", accept_clofork },
	{ "scm-net", scm_net },
	{ "scm-five", scm_five },
	{ "scm-mixed", scm_mixed },
	{ "scm-wait", scm_wait },
	{ "scm-dead-receiver", scm_dead_receiver },
	{ "scm-close-socket", scm_close_socket },
	{ "scm-ctrunc", scm_ctrunc },
	{ "scm-retry", scm_retry },
	{ "scm-root", scm_root },
	{ "scm-depart", scm_depart },
	{ "epoll-exclusive", epoll_exclusive },
	{ "buffer-send", buffer_send },
	{ "buffer-recv", buffer_recv },
	{ "buffer-nonblock", buffer_nonblock },
	{ "buffer-writev", buffer_writev },
	{ "buffer-threads", buffer_threads },
	{ "buffer-fork", buffer_fork },
	{ "buffer-exec", buffer_exec },
	{ "buffer-signal", buffer_signal },
	{ "fsetown", fsetown },
	{ "epoll-rdhup-unix", epoll_rdhup_unix },
	{ "fast-claim-off", fast_claim_off },
	{ "wait-churn", wait_churn },
	{ "home-fork", home_fork },
	{ "reap-queue", reap_queue },
	{ "clone-share", clone_share },
	{ "stale-asks", stale_asks },
	{ "moved-asks", moved_asks },
};

/* ---------------------------------------------------------------- a fork beside a flood
 * (#1837, #1825): user 1000 calls the process service from four threads without a pause. The
 * first fork of a process with a socket waits for a thread of netd to ask that service whom the
 * clone is for, and must not run out of pauses. */
enum { FLOODERS = 4, FLOOD_FORKS = 10 };

static void *flooder(void *unused)
{
	(void)unused;
	for (;;)
		if (kill(getpid(), 0) != 0)
			_exit(2);
	return NULL;
}

static void flood_fork(void)
{
	int up[2];
	REQUIRE(pipe(up) == 0);
	pid_t flood = fork();
	REQUIRE(flood >= 0);
	if (flood == 0) {
		close(up[0]);
		if (setuid(1000) != 0)
			_exit(3);
		pthread_t t[FLOODERS];
		for (int i = 0; i < FLOODERS; i++)
			if (pthread_create(&t[i], NULL, flooder, NULL) != 0)
				_exit(4);
		if (write(up[1], "f", 1) != 1)
			_exit(5);
		for (;;)
			pause();
	}
	close(up[1]);
	char byte;
	REQUIRE(read(up[0], &byte, 1) == 1);
	close(up[0]);
	int failed = 0;
	for (int i = 0; i < FLOOD_FORKS; i++)
		failed += socket_and_fork(1001, "user 1001") != 0;
	REQUIRE(kill(flood, SIGKILL) == 0);
	int status = 0;
	REQUIRE(waitpid(flood, &status, 0) == flood && WIFSIGNALED(status));
	printf("posix-net: flood-fork note: errors in %d of %d forks\n", failed, FLOOD_FORKS);
	REQUIRE(failed == 0);
}

/* ---------------------------------------------------------------- a flood of binds (#1848):
 * user 1000 binds sockets with SO_REUSEPORT without a pause from several processes, each of
 * which asks the process service whom the port is for. The image of this check has a network
 * service that takes 50 ms to learn a right to a port. Beside the binds the superuser measures a call of that
 * service that asks nobody, and binds a shared port itself. */
enum { BINDERS = 4, BIND_SAMPLES = 100, BIND_LATE_US = 25000, BIND_LATE_MOST = BIND_SAMPLES / 20 };

static void binder(int told, int refusals, int port)
{
	struct sockaddr_in a = at(LOOPBACK, port);
	int one = 1, said = 0;
	for (;;) {
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) != 0)
			_exit(2);
		if (bind(fd, (struct sockaddr *)&a, sizeof a) == 0) {
			if (!said++ && write(told, "b", 1) != 1)
				_exit(3);
		} else if (errno == ENOBUFS) {
			/* A byte each, as many as the pipe takes. */
			(void)!write(refusals, "e", 1);
		} else {
			printf("posix-net: bind-flood failed: a binder's bind errno %d\n", errno);
			fflush(stdout);
			_exit(4);
		}
		close(fd);
	}
}

static int by_value(const void *a, const void *b)
{
	long long x = *(const long long *)a, y = *(const long long *)b;
	return x < y ? -1 : x > y;
}

static void bind_flood(void)
{
	int up[2], refusals[2];
	REQUIRE(pipe(up) == 0 && pipe(refusals) == 0);
	nonblock(refusals[0]);
	nonblock(refusals[1]);
	pid_t children[BINDERS];
	for (int i = 0; i < BINDERS; i++) {
		children[i] = fork();
		REQUIRE(children[i] >= 0);
		if (children[i] == 0) {
			close(up[0]);
			if (setuid(1000) != 0)
				_exit(3);
			close(refusals[0]);
			binder(up[1], refusals[1], 7600 + i);
		}
	}
	close(up[1]);
	/* A byte of each binder that has bound once. */
	for (int i = 0; i < BINDERS; i++) {
		char byte;
		REQUIRE(read(up[0], &byte, 1) == 1);
	}
	close(up[0]);
	int own = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(own >= 0);
	static long long us[BIND_SAMPLES];
	int late = 0;
	for (int i = 0; i < BIND_SAMPLES; i++) {
		struct timespec pause = { 0, 2000000 }, a, b;
		nanosleep(&pause, NULL);
		struct sockaddr_in name;
		socklen_t len = sizeof name;
		clock_gettime(CLOCK_MONOTONIC, &a);
		REQUIRE(getsockname(own, (struct sockaddr *)&name, &len) == 0);
		clock_gettime(CLOCK_MONOTONIC, &b);
		us[i] = ((b.tv_sec - a.tv_sec) * 1000000000LL + (b.tv_nsec - a.tv_nsec)) / 1000;
		late += us[i] > BIND_LATE_US;
	}
	/* The superuser binds a shared port beside the flood of one user. */
	int one = 1;
	struct sockaddr_in a = at(LOOPBACK, 7700);
	REQUIRE(setsockopt(own, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) == 0);
	REQUIRE(bind(own, (struct sockaddr *)&a, sizeof a) == 0);
	close(own);
	for (int i = 0; i < BINDERS; i++) {
		int status = 0;
		/* Each is alive still: a binder that met another error has ended. */
		REQUIRE(waitpid(children[i], &status, WNOHANG) == 0);
		REQUIRE(kill(children[i], SIGKILL) == 0);
		REQUIRE(waitpid(children[i], &status, 0) == children[i] && WIFSIGNALED(status));
	}
	close(refusals[1]);
	long refused = 0;
	char said[256];
	for (ssize_t got; (got = read(refusals[0], said, sizeof said)) > 0;)
		refused += got;
	close(refusals[0]);
	printf("posix-net: bind-flood note: the binders met ENOBUFS %ld times\n", refused);
	qsort(us, BIND_SAMPLES, sizeof us[0], by_value);
	printf("posix-net: bind-flood note: getsockname beside the binds: median %lld us, p99 %lld us, most %lld us, %d of %d above %d us\n",
	       us[BIND_SAMPLES / 2], us[BIND_SAMPLES * 99 / 100], us[BIND_SAMPLES - 1], late,
	       BIND_SAMPLES, BIND_LATE_US);
	fflush(stdout);
	REQUIRE(late <= BIND_LATE_MOST);
}

/* The threads of `bind-repeat`, which bind one shared port at once: more than the places a
 * user has among those that wait for the process service. */
#define REPEATERS 16

static pthread_barrier_t bind_gate;

static void *repeat_binder(void *arg)
{
	struct sockaddr_in a = at(LOOPBACK, 7800);
	int one = 1, fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) != 0)
		return (void *)1000;
	pthread_barrier_wait(&bind_gate);
	int error = bind(fd, (struct sockaddr *)&a, sizeof a) == 0 ? 0 : errno;
	*(int *)arg = fd;
	return (void *)(intptr_t)error;
}

struct waiting_bind {
	int fd, error;
};

static void *bind_and_say(void *arg)
{
	struct waiting_bind *w = arg;
	struct sockaddr_in a = at(LOOPBACK, 7801);
	w->error = bind(w->fd, (struct sockaddr *)&a, sizeof a) == 0 ? 0 : errno;
	return NULL;
}

static int shared_bind(int port)
{
	struct sockaddr_in a = at(LOOPBACK, port);
	int one = 1, fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) != 0)
		return -1;
	if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) {
		int error = errno;
		close(fd);
		errno = error;
		return -1;
	}
	return fd;
}

/* The body of `bind-repeat`, run by user 1000. */
static int bind_repeat_as_user(void)
{
	/* 16 threads bind one port at once: every bind succeeds. */
	pthread_t threads[REPEATERS];
	int fds[REPEATERS], failed = 0, first = 0;
	if (pthread_barrier_init(&bind_gate, NULL, REPEATERS) != 0)
		return 2;
	for (int i = 0; i < REPEATERS; i++)
		if (pthread_create(&threads[i], NULL, repeat_binder, &fds[i]) != 0)
			return 3;
	for (int i = 0; i < REPEATERS; i++) {
		void *said;
		if (pthread_join(threads[i], &said) != 0)
			return 4;
		if (said != NULL && failed++ == 0)
			first = (int)(intptr_t)said;
	}
	printf("posix-net: bind-repeat note: %d of %d binds at once refused, the first with errno %d\n",
	       failed, REPEATERS, first);
	fflush(stdout);
	if (failed != 0)
		return 5;
	for (int i = 0; i < REPEATERS; i++)
		close(fds[i]);
	/* A thread closes the socket while its bind waits: the port stays free. */
	struct waiting_bind w = { socket(AF_INET, SOCK_STREAM, 0), 0 };
	int one = 1;
	if (w.fd < 0 || setsockopt(w.fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) != 0)
		return 6;
	pthread_t binding;
	struct timespec pause = { 0, 10000000 };
	if (pthread_create(&binding, NULL, bind_and_say, &w) != 0)
		return 7;
	nanosleep(&pause, NULL);
	if (close(w.fd) != 0 || pthread_join(binding, NULL) != 0)
		return 8;
	printf("posix-net: bind-repeat note: the bind of the closed socket said errno %d\n", w.error);
	fflush(stdout);
	int again = shared_bind(7801);
	if (again < 0)
		return 9;
	close(again);
	/* A process is killed while its bind waits: the port stays free. */
	pid_t child = fork();
	if (child < 0)
		return 10;
	if (child == 0) {
		(void)shared_bind(7802);
		_exit(0);
	}
	nanosleep(&pause, NULL);
	int status = 0;
	if (kill(child, SIGKILL) != 0 || waitpid(child, &status, 0) != child || !WIFSIGNALED(status))
		return 11;
	again = shared_bind(7802);
	if (again < 0)
		return 12;
	close(again);
	return 0;
}

static void bind_repeat(void)
{
	pid_t child = fork();
	REQUIRE(child >= 0);
	if (child == 0) {
		if (setuid(1000) != 0)
			_exit(1);
		_exit(bind_repeat_as_user());
	}
	int status = 0;
	REQUIRE(waitpid(child, &status, 0) == child);
	printf("posix-net: bind-repeat note: the child ended with status %d\n", status);
	fflush(stdout);
	REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* `bind-silent`, in an image whose netd never gets its session with the process service: a bind
 * that has to ask it ends with an error. */
static void bind_silent(void)
{
	struct timespec a, b;
	alarm(30);
	clock_gettime(CLOCK_MONOTONIC, &a);
	int fd = shared_bind(7803);
	int error = errno;
	clock_gettime(CLOCK_MONOTONIC, &b);
	alarm(0);
	printf("posix-net: bind-silent note: the bind answered errno %d after %lld s\n", error,
	       (long long)(b.tv_sec - a.tv_sec));
	fflush(stdout);
	REQUIRE(fd == -1 && error == EACCES);
	REQUIRE(b.tv_sec - a.tv_sec < 20);
}

/* `bind-late`, in an image whose netd gets that session once a bind has waited its whole time:
 * a second thread binds 2 s after the first, and its bind is answered when the session comes. */
static void *bind_later(void *arg)
{
	sleep(2);
	int fd = shared_bind(7805);
	*(int *)arg = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	return NULL;
}

static void bind_late(void)
{
	alarm(30);
	pthread_t second;
	int later = -1;
	REQUIRE(pthread_create(&second, NULL, bind_later, &later) == 0);
	int fd = shared_bind(7804);
	int error = errno;
	REQUIRE(fd == -1 && error == EACCES);
	REQUIRE(pthread_join(second, NULL) == 0);
	printf("posix-net: bind-late note: the second bind answered errno %d\n", later);
	fflush(stdout);
	REQUIRE(later == 0);
}

/* `fork-stall`, in an image whose netd takes 300 ms to learn the identity of a CLONE: a second
 * thread counts time while the first forks with a socket open. */
static volatile int stall_stop;
static long long stall_most_us;

static long long now_us(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000000LL + t.tv_nsec / 1000;
}

static void *stall_watch(void *arg)
{
	(void)arg;
	long long last = now_us();
	pthread_barrier_wait(&bind_gate);
	while (!stall_stop) {
		long long at_now = now_us();
		if (at_now - last > stall_most_us)
			stall_most_us = at_now - last;
		last = at_now;
		struct timespec pause = { 0, 1000000 };
		nanosleep(&pause, NULL);
	}
	return NULL;
}

static void fork_stall(void)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(fd >= 0);
	pthread_t watch;
	REQUIRE(pthread_barrier_init(&bind_gate, NULL, 2) == 0);
	REQUIRE(pthread_create(&watch, NULL, stall_watch, NULL) == 0);
	pthread_barrier_wait(&bind_gate);
	struct timespec pause = { 0, 20000000 };
	nanosleep(&pause, NULL);
	pid_t child = fork();
	int error = child < 0 ? errno : 0;
	if (child == 0)
		_exit(0);
	nanosleep(&pause, NULL);
	stall_stop = 1;
	REQUIRE(pthread_join(watch, NULL) == 0);
	if (child > 0) {
		int status = 0;
		REQUIRE(waitpid(child, &status, 0) == child);
	}
	printf("posix-net: fork-stall note: the fork said errno %d, the other thread stood %lld us at the most\n",
	       error, stall_most_us);
	fflush(stdout);
	REQUIRE(error == 0 || error == EAGAIN);
	REQUIRE(stall_most_us <= 100000);
	close(fd);
}

/* Checks that run alone, in a process that has made no socket yet (named on the line). */
static const struct {
	const char *name;
	void (*run)(void);
} SOLO[] = {
	{ "instances", instances },
	{ "flood-fork", flood_fork },
	{ "bind-flood", bind_flood },
	{ "bind-repeat", bind_repeat },
	{ "bind-silent", bind_silent },
	{ "bind-late", bind_late },
	{ "fork-stall", fork_stall },
};

/* xtask takes each limit from the ABI or the service that owns it. */
static void fill_boundary(int stream, int limit, int n)
{
	int f[2];
	if (stream)
		REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0);
	else
		REQUIRE(pipe(f) == 0);
	nonblock(f[0]);
	nonblock(f[1]);
	char data[256];
	memset(data, 'x', sizeof data);
	int used = 0;
	while (used < n) {
		int left = n - used;
		if (left > (int)sizeof data)
			left = sizeof data;
		ssize_t sent = write(f[1], data, left);
		if (used == limit) {
			REQUIRE(sent == -1 && errno == EAGAIN);
			break;
		}
		REQUIRE(sent > 0 && sent <= left);
		used += sent;
	}
	REQUIRE(used == (n > limit ? limit : n));
	while (used > 0) {
		ssize_t got = read(f[0], data, sizeof data);
		REQUIRE(got > 0 && got <= used);
		for (ssize_t j = 0; j < got; j++)
			REQUIRE(data[j] == 'x');
		used -= got;
	}
	REQUIRE(read(f[0], data, 1) == -1 && errno == EAGAIN);
	REQUIRE(close(f[0]) == 0 && close(f[1]) == 0);
}

static int boundary(const char *name, int limit)
{
	check = name;
	REQUIRE(limit > 1 && limit < 65536);
	alarm(30);
	for (int n = limit - 1; n <= limit + 1; n++) {
		if (strcmp(name, "descriptors") == 0) {
			int fd = dup2(1, n - 1);
			if (n <= limit) {
				REQUIRE(fd == n - 1);
				REQUIRE(close(fd) == 0);
			} else {
				REQUIRE(fd == -1 && errno == EBADF);
			}
		} else if (strcmp(name, "pipe") == 0 || strcmp(name, "stream") == 0) {
			fill_boundary(strcmp(name, "stream") == 0, limit, n);
		} else if (strcmp(name, "datagram") == 0) {
			int fd = socket(AF_INET, SOCK_DGRAM, 0);
			REQUIRE(fd >= 0);
			struct sockaddr_in a = at(LOOPBACK, 0);
			REQUIRE(bind(fd, (struct sockaddr *)&a, sizeof a) == 0);
			socklen_t len = sizeof a;
			REQUIRE(getsockname(fd, (struct sockaddr *)&a, &len) == 0);
			char *buf = malloc(n);
			REQUIRE(buf != NULL);
			memset(buf, 'x', n);
			ssize_t sent = sendto(fd, buf, n, 0, (struct sockaddr *)&a, len);
			if (n <= limit) {
				REQUIRE(sent == n);
				memset(buf, 0, n);
				REQUIRE(recv(fd, buf, n, 0) == n);
				for (int j = 0; j < n; j++)
					REQUIRE(buf[j] == 'x');
			} else {
				REQUIRE(sent == -1 && errno == EMSGSIZE);
			}
			free(buf);
			REQUIRE(close(fd) == 0);
		} else if (strcmp(name, "path") == 0) {
			char *path = malloc(n + 1);
			REQUIRE(path != NULL);
			memset(path, '/', n);
			path[n] = 0;
			struct stat st;
			int rc = stat(path, &st);
			if (n <= limit)
				REQUIRE(rc == 0 && S_ISDIR(st.st_mode));
			else
				REQUIRE(rc == -1 && errno == ENAMETOOLONG);
			free(path);
		} else if (strcmp(name, "local") == 0) {
			struct sockaddr_un addr = { .sun_family = AF_UNIX };
			snprintf(addr.sun_path, sizeof addr.sun_path, "/tmp/listen-%d-%d", getpid(), n);
			int fd = socket(AF_UNIX, SOCK_STREAM, 0);
			REQUIRE(fd >= 0);
			REQUIRE(bind(fd, (struct sockaddr *)&addr, sizeof addr) == 0);
			REQUIRE(listen(fd, n) == 0);
			int slots = n > limit ? limit : n;
			int *clients = calloc(slots + 1, sizeof *clients);
			REQUIRE(clients != NULL);
			for (int i = 0; i <= slots; i++) {
				clients[i] = socket(AF_UNIX, SOCK_STREAM, 0);
				REQUIRE(clients[i] >= 0);
				nonblock(clients[i]);
				int rc = connect(clients[i], (struct sockaddr *)&addr, sizeof addr);
				if (i == slots)
					REQUIRE(rc == -1 && errno == EAGAIN);
				else
					REQUIRE(rc == 0);
			}
			for (int i = 0; i < slots; i++) {
				int peer = accept(fd, NULL, NULL);
				REQUIRE(peer >= 0 && close(peer) == 0);
			}
			for (int i = 0; i <= slots; i++)
				REQUIRE(close(clients[i]) == 0);
			free(clients);
			REQUIRE(close(fd) == 0 && unlink(addr.sun_path) == 0);
		} else if (strcmp(name, "listen") == 0) {
			int fd = socket(AF_INET, SOCK_STREAM, 0);
			REQUIRE(fd >= 0);
			struct sockaddr_in a = at(LOOPBACK, 0);
			REQUIRE(bind(fd, (struct sockaddr *)&a, sizeof a) == 0);
			/* The service clamps excess backlog. The host checks the resulting size. */
			REQUIRE(listen(fd, n) == 0);
			REQUIRE(close(fd) == 0);
		} else {
			fail("unknown boundary");
		}
	}
	alarm(0);
	printf("posix-net: %s %d ok\n", name, limit);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc == 4 && strcmp(argv[1], "boundary") == 0)
		return boundary(argv[2], atoi(argv[3]));
	if (argc == 4 && strcmp(argv[1], "nginx-burst") == 0)
		return nginx_burst(atoi(argv[2]), atoi(argv[3]));
	if (argc >= 2 && strcmp(argv[1], "exec-child") == 0)
		return exec_child(argc, argv);
	if (argc >= 3 && strcmp(argv[1], "spawn-child") == 0)
		return spawn_child(atoi(argv[2]));
	if (argc >= 3 && strcmp(argv[1], "epoll-child") == 0)
		return epoll_child(atoi(argv[2]));
	if (argc >= 3 && strcmp(argv[1], "buffer-exec-child") == 0)
		return buffer_exec_child((unsigned)atoi(argv[2]));
	if (argc == 2 && strcmp(argv[1], "stat") == 0)
		return stat_buffers();
	if (argc == 2 && strcmp(argv[1], "dump") == 0)
		return dump_interest();
	if (argc == 4 && strcmp(argv[1], "readfile") == 0)
		return readfile(argv[2], atoi(argv[3]));
	if (argc != 2 && argc != 3) {
		printf("posix-net: usage: posix-net ADDRESS [NAME]\n");
		return 2;
	}
	if (argc == 3) {
		for (unsigned i = 0; i < sizeof SOLO / sizeof SOLO[0]; i++) {
			if (strcmp(argv[2], SOLO[i].name) != 0)
				continue;
			check = SOLO[i].name;
			SOLO[i].run();
			printf("posix-net: %s ok\n", SOLO[i].name);
			printf("posix-net: 1 checks ok\n");
			fflush(stdout);
			return 0;
		}
	}
	int count = (int)(sizeof CHECKS / sizeof CHECKS[0]);
	int ran = 0;
	for (int i = 0; i < count; i++) {
		if (argc == 3 && strcmp(argv[2], CHECKS[i].name) != 0)
			continue;
		check = CHECKS[i].name;
		CHECKS[i].run();
		printf("posix-net: %s ok\n", CHECKS[i].name);
		fflush(stdout);
		ran++;
	}
	printf("posix-net: %d checks ok\n", ran);
	return 0;
}
