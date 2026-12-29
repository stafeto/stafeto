// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

/*
 * A consumer of the network service's switch with no stack of its own
 * (stage Sh4b2): it attaches (<stafeto/fast.h>), drives the ring with
 * vnet_port_* (vnet.h) and sends frames the switch must refuse. Each mode
 * says how many frames of TX the switch refused (the counter of line 9 of
 * the ring, `tx_refused`), so that a probe of the host compares it with
 * what it expects and with the capture of the wire: a refused frame never
 * reaches the wire.
 *
 *   switch-probe attach          attach, print the answer, leave
 *   switch-probe refuse          every refusal below, then a good frame
 *   switch-probe MODE            one of: foreign-sport foreign-ip
 *                                foreign-mac rst-foreign icmp fragment
 *                                long flags syn-ok
 *   switch-probe broken-tx       publish a TX head beyond the ring: the
 *                                switch breaks the ring and tells (`broken ok`)
 *   switch-probe broken-fill     the same with FILL
 *   switch-probe hold PORT       hold TCP PORT, join, and wait 2 s (the group
 *                                is live: `joined ok`)
 *   switch-probe hold PORT PORT ...
 *                                one process for each port, all at once: the program
 *                                forks them itself, so that no command of the shell
 *                                holds the quota of its fork beside its own; it waits
 *                                for all, and ends with 1 when one of them failed
 *   switch-probe hold-nobody     drop to nobody (65534) and hold TCP 81:
 *                                `hold-nobody ok` for the refusal (EACCES)
 *   switch-probe join-bad        JOIN with a descriptor that holds no port:
 *                                `join-bad ok` for the refusal
 *   switch-probe saturate SECS   keep TX full of entries the switch refuses for SECS
 *                                seconds, so that the switch has work at every step:
 *                                `saturate ok N` (N entries written); it runs on CPUs 1 to 3
 *   switch-probe saturate-here SECS
 *                                the same on any CPU (`saturate` runs on CPUs 1 to 3 of a machine of
 *                                four): the form for the machine of one or two CPUs
 *   switch-probe saturate-paced SECS [PER_WAKE]
 *                                the same, but when TX is full, or PER_WAKE entries (256 when
 *                                none is given) are written since the last pause, the program
 *                                sleeps a millisecond and does not spin (at SCHED_FIFO 1, above
 *                                the ordinary programs): the switch finds a full
 *                                ring every millisecond and the program leaves the processor to
 *                                the others (a spinning program on the CPU of the switch keeps
 *                                the switch off the processor at the low level it falls to when
 *                                its budget is spent)
 *   switch-probe spin SECS       count the iterations of a loop for SECS seconds on CPU 0, a
 *                                level below the switch, and say them per 100 ms: each second
 *                                (`spin sec K rate N min10 M`: N the mean of the second, M the
 *                                least of its windows of 10 ms, in the same unit) and at the
 *                                end the whole run (`spin rate N min10 M`): the share of CPU 0
 *                                the levels below the switch get is this rate in a flood
 *                                against the rate of a quiet system
 *   switch-probe ask SECS        for SECS seconds, every 100 ms, ask the network service for an
 *                                option of a new socket (a socket, an option, a close: three
 *                                requests, the ones `posix-net stat` makes) and say the longest
 *                                wait of a request in the time of the guest at the end:
 *                                `ask calls N max_us M`
 *   switch-probe reporter        make the network service say its totals (the option the
 *                                `posix-net stat` asks for) each time the program gets SIGUSR1,
 *                                and say `reported`; on SIGUSR2 sleep 20 s of the clock and say
 *                                `quiet done` (a phase with no program in it; its first second ends
 *                                with a report of the service that the probe leaves out). The report of the
 *                                measurement of the switch's response, asked for without the
 *                                start of a program (an exec reads
 *                                its file through the RAM file service, which is the load the
 *                                measurement judges); says `reporter ready` first, and never ends
 *   switch-probe aligned REPS GRID_MS LEAD_US PER_KIND [CPUS]
 *                                the worst coincidence of the services' budgets, built on purpose
 *                                (the phase `aligned` of `cargo xtask switch-response`): PER_KIND
 *                                threads for each of four kinds of work (files of the RAM file
 *                                service, pipes, lines to the terminal, files of the data file
 *                                service) wait at a barrier; after 10 ms or more of silence the
 *                                barrier opens LEAD_US before the next multiple of GRID_MS of the
 *                                clock, the deadline the switch's sweep timer is set to in the
 *                                measurement build, and each thread makes the calls of its kind
 *                                that queue work for the service. REPS times; says `aligned done`.
 *                                With CPUS (a mask, bit n for CPU n) the threads run on those CPUs
 *                                alone: the clients on CPU 1 while the services and the switch
 *                                stand on CPU 0
 *   switch-probe load-files THREADS SECS PACE_US
 *   switch-probe load-pipes PAIRS SECS PACE_US
 *   switch-probe load-tty SECS PACE_US
 *                                the loads of the measurement of the switch's response (`cargo
 *                                xtask switch-response`), none of which uses the network: THREADS
 *                                threads that open, write 4 KiB, seek, read 4 KiB and close a file of
 *                                /tmp in a round, and every tenth file rename and unlink; PAIRS pairs
 *                                of processes that pass 512 bytes to and fro through two pipes; one
 *                                thread that writes lines of 80 bytes to its terminal. Each runs SECS
 *                                seconds of the guest's clock, with PACE_US microseconds between its
 *                                calls (an absolute deadline of `clock_nanosleep`) or none for 0, and
 *                                says `load FILES|PIPES|TTY done ops N`
 *   switch-probe orphan PORT FROM N
 *                                make N times the case of a SYN on the four of a stream that
 *                                has closed (the service counts `orphan_reused`): a request
 *                                to 127.0.0.1:PORT that keeps its end open holds the head of
 *                                the service's queue of closed streams, so the sweep frees
 *                                none behind it; then from the source port FROM+i a request
 *                                is made and read to its end, its connection is reset (the
 *                                service's stream closes), and the same source port connects
 *                                again at once: `orphan ok N`
 *
 * Lines: `switch-probe: attached c N g G addr A/P mac M block F+C`,
 * `switch-probe: MODE refused K` (K frames refused by the switch since the
 * line before), `switch-probe: counters rx_full N tx_refused M`,
 * `switch-probe: broken ok`. A failure prints `switch-probe: WHAT failed
 * errno N` and the exit code is 1. Built with -fno-builtin.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <vnet.h>

#define ETH 14
#define PAGE 4096u
/* The layout of proto_net::switch with the default sizes (1024 and 256). */
#define LINE 64u
#define TX_HEAD_AT (5 * LINE)
#define TX_TAIL_AT (6 * LINE)
#define FILL_HEAD_AT (1 * LINE)
#define FILL_TAIL_AT (2 * LINE)
#define TX_AT (4 * PAGE)
#define TX_CELLS_AT (517u * PAGE)
#define CELL 2048u
#define TX_SLOTS 256u
#define WAKE_BROKEN 2u

static struct stafeto_fast_claim claim;
static uint8_t *ring;
/* The entries of TX the program wrote (the index of the next). */
static uint32_t sent;
static uint16_t block_first;

static void fail(const char *what)
{
	printf("switch-probe: %s failed errno %d\n", what, errno);
	fflush(stdout);
	_exit(1);
}

#define REQUIRE(cond) do { if (!(cond)) fail(#cond); } while (0)

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static volatile uint32_t *word(uint32_t at)
{
	return (volatile uint32_t *)(ring + at);
}

static void pause_ms(unsigned ms)
{
	struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };

	nanosleep(&ts, NULL);
}

static uint32_t refused_count(void)
{
	uint32_t c[2] = { 0, 0 };

	vnet_port_counters(c);
	return c[1];
}

/* The header of an Ethernet frame from `src` (the shared MAC, or another) to a
 * unicast address that is no host's. */
static unsigned eth(uint8_t *f, const uint8_t *src, uint16_t type)
{
	static const uint8_t dst[6] = { 2, 0, 0, 0, 0, 0x99 };

	memcpy(f, dst, 6);
	memcpy(f + 6, src, 6);
	put16(f + 12, type);
	return ETH;
}

/* An IPv4 header of 20 bytes and `payload` bytes after it. */
static unsigned ipv4(uint8_t *f, const uint8_t *src_ip, uint8_t proto, unsigned payload, uint16_t frag)
{
	static const uint8_t dst_ip[4] = { 203, 0, 113, 9 };

	memset(f, 0, 20);
	f[0] = 0x45;
	put16(f + 2, (uint16_t)(20 + payload));
	put16(f + 6, frag);
	f[8] = 64;
	f[9] = proto;
	memcpy(f + 12, src_ip, 4);
	memcpy(f + 16, dst_ip, 4);
	return 20;
}

/* A TCP header: ports, flags, no options. */
static void tcp(uint8_t *t, uint16_t sport, uint16_t dport, uint8_t flags)
{
	memset(t, 0, 20);
	put16(t, sport);
	put16(t + 2, dport);
	t[12] = 5 << 4;
	t[13] = flags;
	put16(t + 14, 8192);
}

/* A frame of the mode into `f`; its length. */
static unsigned build(const char *mode, uint8_t *f)
{
	const uint8_t *mac = claim.config.mac;
	const uint8_t *ip = claim.config.address;
	static const uint8_t other_mac[6] = { 2, 0, 0, 0, 0, 0x77 };
	static const uint8_t other_ip[4] = { 198, 51, 100, 7 };
	unsigned n;

	memset(f, 0, 1600);
	if (!strcmp(mode, "foreign-mac")) {
		n = eth(f, other_mac, 0x0800);
		n += ipv4(f + n, ip, 6, 20, 0x4000);
		tcp(f + n, block_first, 80, 0x02);
		return n + 20;
	}
	n = eth(f, mac, 0x0800);
	if (!strcmp(mode, "foreign-ip")) {
		n += ipv4(f + n, other_ip, 6, 20, 0x4000);
		tcp(f + n, block_first, 80, 0x02);
		return n + 20;
	}
	if (!strcmp(mode, "icmp")) {
		n += ipv4(f + n, ip, 1, 8, 0x4000);
		f[n] = 8;
		return n + 8;
	}
	if (!strcmp(mode, "fragment")) {
		n += ipv4(f + n, ip, 6, 20, 0x2000);
		tcp(f + n, block_first, 80, 0x02);
		return n + 20;
	}
	if (!strcmp(mode, "long")) {
		n += ipv4(f + n, ip, 6, 1515 - ETH - 20, 0x4000);
		tcp(f + n, block_first, 80, 0x10);
		return 1515;
	}
	n += ipv4(f + n, ip, 6, 20, 0x4000);
	if (!strcmp(mode, "foreign-sport")) {
		tcp(f + n, 5, 80, 0x02);
	} else if (!strcmp(mode, "rst-foreign")) {
		/* A RST from a port of the block on a four-tuple that is no flow. */
		tcp(f + n, block_first, 80, 0x04);
	} else {
		/* syn-ok and flags: a SYN from the block. */
		tcp(f + n, block_first, 80, 0x02);
	}
	return n + 20;
}

/* One frame through the ring; `flags` other than 0 goes in the entry itself. */
static void send_frame(const uint8_t *f, unsigned len, uint16_t flags)
{
	if (flags == 0 && len <= 1514) {
		uint8_t *cell = vnet_port_tx_cell();

		REQUIRE(cell != NULL);
		memcpy(cell, f, len);
		vnet_port_tx_submit(len);
		sent++;
		if (vnet_port_tx_flush())
			stafeto_fast_poke();
		return;
	}
	/* An entry the library will not write: the program writes it, in the
	 * cell of its index. */
	uint32_t i = sent;
	volatile uint32_t *entry = word(TX_AT + (i % TX_SLOTS) * 8);

	memcpy(ring + TX_CELLS_AT + (i % TX_SLOTS) * CELL, f, len > CELL ? CELL : len);
	entry[0] = (uint32_t)len | (uint32_t)flags << 16;
	entry[1] = 0;
	sent++;
	__atomic_store_n(word(TX_HEAD_AT), sent, __ATOMIC_RELEASE);
	__atomic_thread_fence(__ATOMIC_SEQ_CST);
	stafeto_fast_poke();
}

static void send_mode(const char *mode)
{
	uint8_t f[1600];
	uint32_t before = refused_count();
	unsigned len = build(mode, f);

	send_frame(f, len, !strcmp(mode, "flags") ? 2 : 0);
	pause_ms(150);
	printf("switch-probe: %s refused %u\n", mode, refused_count() - before);
	fflush(stdout);
}

/* Entries the switch refuses (flags it does not know), written as fast as TX has room, for
 * `secs` seconds. The switch always finds the next entry waiting, so it never rests unless it
 * stops by its own rule. */
static void saturate(unsigned secs, int paced, unsigned per_wake)
{
	struct timespec t0, t;
	uint64_t entries = 0;
	unsigned since_pause = 0;
	uint8_t f[64];

	memset(f, 0, sizeof f);
	/* Above the programs of a load beside it: one of its own level that calls services keeps its
	 * slice of 4 ms, and the consumer would wake that seldom. */
	if (paced) {
		struct sched_param above = {.sched_priority = 1};
		if (sched_setscheduler(0, SCHED_FIFO, &above) == -1)
			fail("sched_setscheduler");
	}
	clock_gettime(CLOCK_MONOTONIC, &t0);
	for (;;) {
		uint32_t tail = __atomic_load_n(word(TX_TAIL_AT), __ATOMIC_ACQUIRE);

		if (paced && (sent - tail >= TX_SLOTS || since_pause >= per_wake)) {
			/* The switch is told once for the entries of the wake, so that they are the work
			 * of one period of its own (the measurement of its response calibrates the
			 * program by the entries of a wake). */
			if (since_pause) {
				__atomic_thread_fence(__ATOMIC_SEQ_CST);
				stafeto_fast_poke();
			}
			since_pause = 0;
			pause_ms(1);
			clock_gettime(CLOCK_MONOTONIC, &t);
			if (t.tv_sec - t0.tv_sec >= (time_t)secs)
				break;
		}
		if (sent - tail < TX_SLOTS) {
			uint32_t i = sent;
			volatile uint32_t *entry = word(TX_AT + (i % TX_SLOTS) * 8);

			memcpy(ring + TX_CELLS_AT + (i % TX_SLOTS) * CELL, f, sizeof f);
			entry[0] = (uint32_t)sizeof f | 2u << 16;
			entry[1] = 0;
			sent++;
			entries++;
			since_pause++;
			__atomic_store_n(word(TX_HEAD_AT), sent, __ATOMIC_RELEASE);
			if (!paced && (entries & 31) == 1) {
				__atomic_thread_fence(__ATOMIC_SEQ_CST);
				stafeto_fast_poke();
			}
		}
		if ((entries & 1023) == 0) {
			clock_gettime(CLOCK_MONOTONIC, &t);
			if (t.tv_sec - t0.tv_sec >= (time_t)secs)
				break;
		}
	}
	printf("switch-probe: saturate ok %llu\n", (unsigned long long)entries);
	fflush(stdout);
}

/* The program runs on the CPUs of `mask` (bit n for CPU n). */
static void pin(unsigned mask)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	for (unsigned n = 0; n < 8; n++)
		if (mask >> n & 1)
			CPU_SET(n, &set);
	if (sched_setaffinity(0, sizeof set, &set) != 0)
		fail("sched_setaffinity");
}

/* The iterations and the least window of the second that ends with window `w`. */
static uint64_t sec_iterations, sec_least = UINT64_MAX;

/* Window `w` of 10 ms ended with `iterations` counted in it. After the last of a second's 100
 * windows the loop says that second: `spin sec K rate N min10 M`, N the iterations of the second
 * per 100 ms and M the least window of it in the same unit. The first window, which the loop
 * enters part way, stays out of M. */
static void end_window(uint64_t w, uint64_t iterations)
{
	sec_iterations += iterations;
	if (w > 0 && iterations < sec_least)
		sec_least = iterations;
	if (w % 100 == 99) {
		printf("switch-probe: spin sec %llu rate %llu min10 %llu\n", (unsigned long long)(w / 100),
		       (unsigned long long)(sec_iterations / 10),
		       (unsigned long long)(sec_least == UINT64_MAX ? 0 : sec_least * 10));
		fflush(stdout);
		sec_iterations = 0;
		sec_least = UINT64_MAX;
	}
}

/* A loop that counts its iterations for `secs` seconds on CPU 0; what it gets of that CPU
 * is its rate. The clock is read every 1 024 iterations, so a starved loop takes longer than
 * `secs` to end, and the rate is the iterations over the time they took. Each second says its
 * rate and its least window of 10 ms (`end_window`); a window that saw no read counts 0. The
 * last line is `spin rate N min10 M` for the whole run (the last, partial second left out of M). */
static void spin(unsigned secs)
{
	enum { CHUNK = 1024 };
	const uint64_t window_ns = 10000000ull;
	struct timespec t0, t;
	volatile uint64_t acc = 0;
	uint64_t iterations = 0, ns, window = 0, in_window = 0, least = UINT64_MAX;

	pin(1);
	clock_gettime(CLOCK_MONOTONIC, &t0);
	for (;;) {
		for (unsigned i = 0; i < CHUNK; i++)
			acc += i;
		iterations += CHUNK;
		clock_gettime(CLOCK_MONOTONIC, &t);
		ns = (uint64_t)(t.tv_sec - t0.tv_sec) * 1000000000ull + (uint64_t)(t.tv_nsec - t0.tv_nsec);
		if (ns / window_ns != window) {
			uint64_t now = ns / window_ns;

			if (window > 0 && in_window < least)
				least = in_window;
			end_window(window, in_window);
			for (uint64_t w = window + 1; w < now; w++) {
				least = 0;
				end_window(w, 0);
			}
			window = now;
			in_window = 0;
		}
		in_window += CHUNK;
		if (ns >= (uint64_t)secs * 1000000000ull)
			break;
	}
	printf("switch-probe: spin rate %llu min10 %llu\n", (unsigned long long)(iterations * 100000000ull / ns),
	       (unsigned long long)(least == UINT64_MAX ? 0 : least * 10));
	fflush(stdout);
}

/* ---- the loads of the measurement of the switch's response ---- */

static uint64_t clock_ns(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

/* The pause between the calls of one thread: until the next multiple of `pace_us` after the last
 * one, on the absolute clock, so that a late call does not slide every later one. None for 0. */
struct pace {
	unsigned us;
	uint64_t next_ns;
};

static void pace_wait(struct pace *p)
{
	struct timespec ts;

	if (p->us == 0)
		return;
	p->next_ns += (uint64_t)p->us * 1000ull;
	ts.tv_sec = (time_t)(p->next_ns / 1000000000ull);
	ts.tv_nsec = (long)(p->next_ns % 1000000000ull);
	clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
}

static void pace_start(struct pace *p, unsigned us)
{
	p->us = us;
	p->next_ns = clock_ns();
}

struct file_load {
	unsigned id, pace_us;
	uint64_t until_ns, ops;
};

/* One thread of the file load: files /tmp/swl-ID-N for N in 0..9, a round of calls for each, and
 * after the tenth a rename and the unlinks. */
static void *file_thread(void *arg)
{
	struct file_load *l = arg;
	static const char block[4096] = { 1 };
	char buf[4096], path[48], path2[52];
	struct pace pace;
	unsigned n = 0;

	pace_start(&pace, l->pace_us);
	while (clock_ns() < l->until_ns) {
		int fd;

		snprintf(path, sizeof path, "/tmp/swl-%u-%u", l->id, n % 10);
		fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
		pace_wait(&pace);
		if (fd >= 0) {
			(void)!write(fd, block, sizeof block);
			pace_wait(&pace);
			lseek(fd, 0, SEEK_SET);
			pace_wait(&pace);
			(void)!read(fd, buf, sizeof buf);
			pace_wait(&pace);
			close(fd);
			pace_wait(&pace);
			l->ops += 5;
		}
		if (n % 10 == 9) {
			snprintf(path2, sizeof path2, "%s.r", path);
			rename(path, path2);
			pace_wait(&pace);
			unlink(path2);
			pace_wait(&pace);
			for (unsigned k = 0; k < 9; k++) {
				snprintf(path, sizeof path, "/tmp/swl-%u-%u", l->id, k);
				unlink(path);
				pace_wait(&pace);
			}
			l->ops += 11;
		}
		n++;
	}
	return NULL;
}

static void load_files(unsigned threads, unsigned secs, unsigned pace_us)
{
	pthread_t t[8];
	struct file_load l[8];
	uint64_t ops = 0, until = clock_ns() + (uint64_t)secs * 1000000000ull;

	if (threads > 8)
		threads = 8;
	for (unsigned i = 0; i < threads; i++) {
		l[i] = (struct file_load){ .id = i, .pace_us = pace_us, .until_ns = until };
		if (pthread_create(&t[i], NULL, file_thread, &l[i]) != 0)
			fail("pthread_create");
	}
	for (unsigned i = 0; i < threads; i++) {
		pthread_join(t[i], NULL);
		ops += l[i].ops;
	}
	printf("switch-probe: load FILES done ops %llu\n", (unsigned long long)ops);
	fflush(stdout);
}

/* A pair of processes: A writes 512 bytes to B and reads 512 back, until its time is up and it
 * closes the pipe; B returns what it reads until the end of the file. Exit status 0. */
static void pipe_pair(unsigned id, uint64_t until_ns, unsigned pace_us)
{
	int ab[2], ba[2];
	char buf[512];
	struct pace pace;
	uint64_t ops = 0;
	pid_t child;

	if (pipe(ab) != 0 || pipe(ba) != 0)
		fail("pipe");
	child = fork();
	if (child < 0)
		fail("fork");
	if (child == 0) {
		close(ab[1]);
		close(ba[0]);
		for (;;) {
			ssize_t n = read(ab[0], buf, sizeof buf);

			if (n <= 0)
				break;
			if (write(ba[1], buf, (size_t)n) != n)
				break;
		}
		_exit(0);
	}
	close(ab[0]);
	close(ba[1]);
	memset(buf, (int)id, sizeof buf);
	pace_start(&pace, pace_us);
	while (clock_ns() < until_ns) {
		if (write(ab[1], buf, sizeof buf) != (ssize_t)sizeof buf)
			break;
		pace_wait(&pace);
		if (read(ba[0], buf, sizeof buf) <= 0)
			break;
		pace_wait(&pace);
		ops += 2;
	}
	close(ab[1]);
	waitpid(child, NULL, 0);
	printf("switch-probe: load PIPES pair %u ops %llu\n", id, (unsigned long long)ops);
	fflush(stdout);
	_exit(0);
}

static void load_pipes(unsigned pairs, unsigned secs, unsigned pace_us)
{
	pid_t kids[4];
	uint64_t until = clock_ns() + (uint64_t)secs * 1000000000ull;

	if (pairs > 4)
		pairs = 4;
	fflush(stdout);
	for (unsigned i = 0; i < pairs; i++) {
		kids[i] = fork();
		if (kids[i] < 0)
			fail("fork");
		if (kids[i] == 0)
			pipe_pair(i, until, pace_us);
	}
	for (unsigned i = 0; i < pairs; i++)
		waitpid(kids[i], NULL, 0);
	printf("switch-probe: load PIPES done ops 0\n");
	fflush(stdout);
}

static void load_tty(unsigned secs, unsigned pace_us)
{
	char line[80];
	struct pace pace;
	uint64_t ops = 0, until = clock_ns() + (uint64_t)secs * 1000000000ull;

	memset(line, 'x', sizeof line);
	line[0] = 'L';
	line[sizeof line - 1] = '\n';
	pace_start(&pace, pace_us);
	while (clock_ns() < until) {
		(void)!write(1, line, sizeof line);
		pace_wait(&pace);
		ops++;
	}
	printf("switch-probe: load TTY done ops %llu\n", (unsigned long long)ops);
	fflush(stdout);
}

/* ---- the worst coincidence of the budgets (the phase `aligned`) ---- */

#define AL_KINDS 4
/* A process has at most 64 threads (PTHREAD_THREADS_MAX): 4 kinds of 15 and the main thread. */
#define AL_MAX 15

static struct {
	pthread_mutex_t m;
	pthread_cond_t go, done;
	unsigned gen, running;
} al = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0 };

struct al_worker {
	unsigned kind, id;
};

/* The calls of one thread in one repetition: enough work to queue for its service. */
static void al_burst(unsigned kind, unsigned id)
{
	static const char block[4096] = { 1 };
	char buf[4096], path[48], line[80];
	int fd, p[2];

	switch (kind) {
	case 0:
		snprintf(path, sizeof path, "/tmp/swa-%u", id);
		fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
		if (fd >= 0) {
			(void)!write(fd, block, sizeof block);
			lseek(fd, 0, SEEK_SET);
			(void)!read(fd, buf, sizeof buf);
			close(fd);
		}
		unlink(path);
		break;
	case 1:
		if (pipe(p) == 0) {
			(void)!write(p[1], block, 512);
			(void)!read(p[0], buf, 512);
			close(p[0]);
			close(p[1]);
		}
		break;
	case 2:
		memset(line, 'x', sizeof line);
		line[0] = 'A';
		line[sizeof line - 1] = '\n';
		for (unsigned i = 0; i < 4; i++)
			(void)!write(1, line, sizeof line);
		break;
	default:
		snprintf(path, sizeof path, "/data/swa-%u", id);
		fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
		if (fd >= 0) {
			(void)!write(fd, block, 512);
			close(fd);
			unlink(path);
		}
		break;
	}
}

static void *al_thread(void *arg)
{
	struct al_worker *w = arg;
	unsigned seen = 0;

	for (;;) {
		pthread_mutex_lock(&al.m);
		while (al.gen == seen)
			pthread_cond_wait(&al.go, &al.m);
		seen = al.gen;
		pthread_mutex_unlock(&al.m);
		if (seen == UINT32_MAX)
			return NULL;
		al_burst(w->kind, w->id);
		pthread_mutex_lock(&al.m);
		if (--al.running == 0)
			pthread_cond_signal(&al.done);
		pthread_mutex_unlock(&al.m);
	}
}

static void aligned(unsigned reps, unsigned grid_ms, unsigned lead_us, unsigned per_kind,
		    unsigned cpus)
{
	static pthread_t t[AL_KINDS * AL_MAX];
	static struct al_worker w[AL_KINDS * AL_MAX];
	static uint64_t at[1000], release[1000], opened[1000], finished[1000];
	uint64_t grid = (uint64_t)grid_ms * 1000000ull, bcast = 0;
	unsigned n = 0;

	if (per_kind > AL_MAX || reps > 1000 || grid_ms == 0)
		fail("aligned arguments");
	if (cpus != 0)
		pin(cpus);
	for (unsigned k = 0; k < AL_KINDS; k++)
		for (unsigned i = 0; i < per_kind; i++, n++) {
			w[n] = (struct al_worker){ .kind = k, .id = n };
			if (pthread_create(&t[n], NULL, al_thread, &w[n]) != 0)
				fail("pthread_create");
		}
	pause_ms(50);
	printf("switch-probe: aligned threads %u made\n", n);
	fflush(stdout);
	for (unsigned r = 0; r < reps; r++) {
		struct timespec ts;
		uint64_t now = clock_ns(), rel, t0;

		/* The next deadline of the switch's timer at least 10 ms away, the release a little
		 * earlier: by the time the barrier is open (`bcast` of the last repetition) the first
		 * call of a thread comes LEAD_US before the deadline. */
		at[r] = (now + 10000000ull) / grid * grid + grid;
		rel = at[r] - (uint64_t)lead_us * 1000ull - bcast;
		ts.tv_sec = (time_t)((rel - 300000ull) / 1000000000ull);
		ts.tv_nsec = (long)((rel - 300000ull) % 1000000000ull);
		clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
		while (clock_ns() < rel)
			;
		release[r] = clock_ns();
		pthread_mutex_lock(&al.m);
		al.running = n;
		al.gen++;
		t0 = clock_ns();
		pthread_cond_broadcast(&al.go);
		opened[r] = clock_ns();
		bcast = opened[r] - t0 + 10000ull;
		while (al.running != 0)
			pthread_cond_wait(&al.done, &al.m);
		pthread_mutex_unlock(&al.m);
		finished[r] = clock_ns();
		if (r < 2) {
			printf("switch-probe: aligned rep %u over\n", r);
			fflush(stdout);
		}
	}
	pthread_mutex_lock(&al.m);
	al.gen = UINT32_MAX;
	pthread_cond_broadcast(&al.go);
	pthread_mutex_unlock(&al.m);
	for (unsigned i = 0; i < n; i++)
		pthread_join(t[i], NULL);
	for (unsigned r = 0; r < reps; r++)
		printf("switch-probe: aligned rep %u deadline_ns %llu release_before_us %lld opened_after_us %llu done_after_us %llu\n",
		       r, (unsigned long long)at[r], (long long)(at[r] - release[r]) / 1000ll,
		       (unsigned long long)(opened[r] - release[r]) / 1000ull,
		       (unsigned long long)(finished[r] - release[r]) / 1000ull);
	printf("switch-probe: aligned done reps %u threads %u\n", reps, n);
	fflush(stdout);
}

/* ---- the report on demand ---- */

#define SO_STAFETO_BUFFERED 0x7352

static volatile sig_atomic_t report_wanted, quiet_wanted;

static void on_usr1(int sig)
{
	(void)sig;
	report_wanted = 1;
}

static void on_usr2(int sig)
{
	(void)sig;
	quiet_wanted = 1;
}

static void reporter(void)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	struct sigaction sa;

	if (fd < 0)
		fail("socket");
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = on_usr1;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGUSR1, &sa, NULL) != 0)
		fail("sigaction");
	sa.sa_handler = on_usr2;
	if (sigaction(SIGUSR2, &sa, NULL) != 0)
		fail("sigaction");
	printf("switch-probe: reporter ready\n");
	fflush(stdout);
	for (;;) {
		if (report_wanted) {
			unsigned value = 0;
			socklen_t len = sizeof value;

			report_wanted = 0;
			if (getsockopt(fd, SOL_SOCKET, SO_STAFETO_BUFFERED, &value, &len) != 0)
				fail("getsockopt");
			printf("switch-probe: reported\n");
			fflush(stdout);
		}
		if (quiet_wanted) {
			unsigned value = 0;
			socklen_t len = sizeof value;

			quiet_wanted = 0;
			/* The first second of the phase holds the start of the command that began it
			 * (the shell, the signal, the first wake-ups of this program), whatever the
			 * services above the switch do for them: a report, which the probe leaves
			 * out, ends it, and the rest of the 20 s is the phase. */
			pause_ms(1000);
			if (getsockopt(fd, SOL_SOCKET, SO_STAFETO_BUFFERED, &value, &len) != 0)
				fail("getsockopt");
			for (unsigned i = 1; i < 20; i++)
				pause_ms(1000);
			printf("switch-probe: quiet done\n");
			fflush(stdout);
		}
		pause_ms(5);
	}
}

static void counters(void)
{
	uint32_t c[2] = { 0, 0 };

	vnet_port_counters(c);
	printf("switch-probe: counters rx_full %u tx_refused %u\n", c[0], c[1]);
	fflush(stdout);
}

/* Waits up to `ms` for a notification with one of `bits`. */
static int wait_bits(uint32_t bits, unsigned ms)
{
	uint64_t until_ns = (uint64_t)ms * 1000000ull;

	while (until_ns > 0) {
		uint32_t got = 0;
		uint64_t step = until_ns > 50000000ull ? 50000000ull : until_ns;

		if (stafeto_fast_wait(step, &got) == 0 && (got & bits))
			return 1;
		until_ns -= step;
	}
	return 0;
}

static void broken(int fill)
{
	/* An index far ahead of the entries there are: the rule of the layout
	 * (head minus tail at most the size) fails at the next step. */
	if (fill)
		*word(FILL_HEAD_AT) = *word(FILL_TAIL_AT) + 100000u;
	else
		*word(TX_HEAD_AT) = *word(TX_TAIL_AT) + 100000u;
	__atomic_thread_fence(__ATOMIC_SEQ_CST);
	stafeto_fast_poke();
	if (wait_bits(WAKE_BROKEN, 2000))
		printf("switch-probe: broken ok\n");
	else
		printf("switch-probe: broken missing\n");
	fflush(stdout);
}

#define SO_STAFETO_BUFFERED 0x7352

static uint64_t now_us(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000000u + (uint64_t)t.tv_nsec / 1000u;
}

/* Every 100 ms for `secs` seconds a socket, an option and a close, each timed from the call to
 * its return; the line at the end says how many requests were made and the longest wait. */
static void ask(unsigned secs)
{
	uint64_t began = now_us(), max = 0, calls = 0, t;

	while (now_us() - began < (uint64_t)secs * 1000000u) {
		unsigned value = 0;
		socklen_t len = sizeof value;
		int fd;

		t = now_us();
		fd = socket(AF_INET, SOCK_DGRAM, 0);
		if (fd < 0)
			fail("socket");
		if (now_us() - t > max)
			max = now_us() - t;
		t = now_us();
		if (getsockopt(fd, SOL_SOCKET, SO_STAFETO_BUFFERED, &value, &len) != 0)
			fail("getsockopt");
		if (now_us() - t > max)
			max = now_us() - t;
		t = now_us();
		close(fd);
		if (now_us() - t > max)
			max = now_us() - t;
		calls += 3;
		pause_ms(100);
	}
	printf("switch-probe: ask calls %llu max_us %llu\n", (unsigned long long)calls,
	       (unsigned long long)max);
	fflush(stdout);
}

/* A GET of /index.html over 127.0.0.1:port from the source port `from` (0 for any), read to the
 * end of the answer; the descriptor is returned open. A bind or a connect that fails because the
 * four is still held (the reset of the stream before is on its way) is made again. */
static int get_open(uint16_t port, uint16_t from)
{
	static const char request[] = "GET /index.html HTTP/1.0\r\n\r\n";
	char buffer[512];
	int tries;

	for (tries = 0; tries < 200; tries++) {
		struct sockaddr_in a;
		int one = 1;
		int fd = socket(AF_INET, SOCK_STREAM, 0);

		if (fd < 0)
			fail("socket");
		memset(&a, 0, sizeof a);
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		if (from) {
			a.sin_port = htons(from);
			setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
			if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) {
				close(fd);
				pause_ms(10);
				continue;
			}
		}
		a.sin_port = htons(port);
		if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
			close(fd);
			pause_ms(10);
			continue;
		}
		REQUIRE(write(fd, request, sizeof request - 1) == (ssize_t)(sizeof request - 1));
		while (read(fd, buffer, sizeof buffer) > 0)
			;
		return fd;
	}
	fail("get_open");
	return -1;
}

static void orphan(uint16_t port, uint16_t from, unsigned rounds)
{
	struct linger reset = { 1, 0 };
	unsigned i;
	int holder = get_open(port, 0);

	for (i = 0; i < rounds; i++) {
		int first = get_open(port, (uint16_t)(from + i));
		int again;

		setsockopt(first, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
		close(first);
		again = get_open(port, (uint16_t)(from + i));
		close(again);
	}
	close(holder);
	printf("switch-probe: orphan ok %u\n", rounds);
	fflush(stdout);
}

/* One child for each of the `n` ports: in the child the port to hold. The
 * parent waits for all of them and ends here. */
static char *hold_each(int n, char **ports)
{
	int failed = 0;
	int status;

	for (int i = 0; i < n; i++) {
		pid_t pid = fork();

		REQUIRE(pid >= 0);
		if (pid == 0)
			return ports[i];
	}
	for (int i = 0; i < n; i++) {
		REQUIRE(wait(&status) > 0);
		if (status != 0)
			failed = 1;
	}
	exit(failed);
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "attach";
	static const char *const refusals[] = {
		"foreign-sport", "foreign-ip", "foreign-mac", "rst-foreign",
		"icmp", "fragment", "long", "flags",
	};
	const struct stafeto_fast_config *c;
	int hold = -1;

	if (!strcmp(mode, "spin") && argc > 2) {
		spin((unsigned)atoi(argv[2]));
		return 0;
	}
	if (!strcmp(mode, "reporter")) {
		reporter();
		return 0;
	}
	if (!strcmp(mode, "load-files") && argc > 4) {
		load_files((unsigned)atoi(argv[2]), (unsigned)atoi(argv[3]), (unsigned)atoi(argv[4]));
		return 0;
	}
	if (!strcmp(mode, "load-pipes") && argc > 4) {
		load_pipes((unsigned)atoi(argv[2]), (unsigned)atoi(argv[3]), (unsigned)atoi(argv[4]));
		return 0;
	}
	if (!strcmp(mode, "load-tty") && argc > 3) {
		load_tty((unsigned)atoi(argv[2]), (unsigned)atoi(argv[3]));
		return 0;
	}
	if (!strcmp(mode, "ask") && argc > 2) {
		ask((unsigned)atoi(argv[2]));
		return 0;
	}
	if (!strcmp(mode, "orphan") && argc > 4) {
		orphan((uint16_t)atoi(argv[2]), (uint16_t)atoi(argv[3]), (unsigned)atoi(argv[4]));
		return 0;
	}
	if (!strcmp(mode, "hold") && argc > 3)
		argv[2] = hold_each(argc - 2, argv + 2);
	if (!strcmp(mode, "saturate"))
		pin(0xe);
	if (!strcmp(mode, "hold-block")) {
		/* The eight programs that ran just before have detached, but the service
		 * frees their numbers and ring mappings step by step: an attach in that
		 * time is refused with EBUSY. Ask again for up to 30 s. */
		int tries = 0;
		int rc;

		while ((rc = stafeto_fast_attach(&claim)) != 0 && errno == EBUSY && ++tries < 300)
			pause_ms(100);
		REQUIRE(rc == 0);
	} else {
		REQUIRE(stafeto_fast_attach(&claim) == 0);
	}
	REQUIRE(claim.kind == STAFETO_FAST_PORT);
	c = &claim.config;
	block_first = (uint16_t)claim.snapshot[4];
	REQUIRE(vnet_port_open((void *)(uintptr_t)claim.window, claim.snapshot[2], claim.snapshot[3]) == 0);
	ring = (uint8_t *)(uintptr_t)claim.window;
	printf("switch-probe: attached c %u g %u addr %u.%u.%u.%u/%u mac %02x:%02x:%02x:%02x:%02x:%02x block %u+%u\n",
	       claim.snapshot[0], claim.snapshot[1], c->address[0], c->address[1], c->address[2],
	       c->address[3], c->prefix, c->mac[0], c->mac[1], c->mac[2], c->mac[3], c->mac[4],
	       c->mac[5], claim.snapshot[4], claim.snapshot[5]);
	fflush(stdout);
	if (!strcmp(mode, "attach")) {
		counters();
	} else if (!strcmp(mode, "refuse")) {
		/* The frames the library writes first, then the entries the program
		 * writes itself (long, flags), which the library's index does not
		 * follow. */
		for (unsigned i = 0; i < 6; i++)
			send_mode(refusals[i]);
		send_mode("syn-ok");
		send_mode("long");
		send_mode("flags");
		counters();
	} else if ((!strcmp(mode, "saturate") || !strcmp(mode, "saturate-here") ||
		    !strcmp(mode, "saturate-paced")) && argc > 2) {
		saturate((unsigned)atoi(argv[2]), !strcmp(mode, "saturate-paced"),
			 argc > 3 ? (unsigned)atoi(argv[3]) : TX_SLOTS);
	} else if (!strcmp(mode, "aligned") && argc > 5) {
		aligned((unsigned)atoi(argv[2]), (unsigned)atoi(argv[3]), (unsigned)atoi(argv[4]),
			(unsigned)atoi(argv[5]), argc > 6 ? (unsigned)atoi(argv[6]) : 0);
	} else if (!strcmp(mode, "broken-tx") || !strcmp(mode, "broken-fill")) {
		broken(mode[7] == 'f');
	} else if (!strcmp(mode, "hold") && argc > 2) {
		hold = stafeto_fast_port_hold((unsigned)atoi(argv[2]), 1);
		REQUIRE(hold >= 0);
		REQUIRE(stafeto_fast_port_join(hold) == 0);
		printf("switch-probe: joined ok\n");
		fflush(stdout);
		pause_ms(2000);
	} else if (!strcmp(mode, "hold-top")) {
		/* The last port of the range: the blocks of temporary ports sit at the top, so a
		 * block over it makes the hold "in use"; with none, the hold is made. Either way
		 * no wrapped port is held (port 2080 is still free after it). */
		int top = stafeto_fast_port_hold(65535, 0);
		int e = errno;

		if (top < 0 && e != EADDRINUSE) {
			printf("switch-probe: hold-top failed errno %d\n", e);
		} else {
			hold = stafeto_fast_port_hold(2080, 0);
			if (hold >= 0 && stafeto_fast_port_join(hold) == 0)
				printf("switch-probe: hold-top ok %s\n", top < 0 ? "in use" : "held");
			else
				printf("switch-probe: hold-top then 2080 failed errno %d\n", errno);
		}
		fflush(stdout);
	} else if (!strcmp(mode, "reuse-a") && argc > 2) {
		/* A consumer whose ring broke keeps its session. Once its number is a new
		 * consumer's (reuse-b), its JOIN and its close of the description (LEAVE)
		 * reach nothing of the new one. */
		hold = stafeto_fast_port_hold((unsigned)atoi(argv[2]), 1);
		REQUIRE(hold >= 0);
		REQUIRE(stafeto_fast_port_join(hold) == 0);
		broken(0);
		pause_ms(6000);
		if (stafeto_fast_port_join(hold) != 0)
			printf("switch-probe: reuse-a stale join refused errno %d\n", errno);
		else
			printf("switch-probe: reuse-a stale join accepted\n");
		close(hold);
		printf("switch-probe: reuse-a closed\n");
		fflush(stdout);
		pause_ms(1000);
	} else if (!strcmp(mode, "reuse-b") && argc > 2) {
		hold = stafeto_fast_port_hold((unsigned)atoi(argv[2]), 1);
		REQUIRE(hold >= 0);
		REQUIRE(stafeto_fast_port_join(hold) == 0);
		printf("switch-probe: reuse-b joined\n");
		fflush(stdout);
		pause_ms(5000);
	} else if (!strcmp(mode, "hold-block")) {
		/* A port inside the block of this consumer's temporary ports is not for a
		 * group: PORT_HOLD answers "in use" and leaves no group in the books. */
		hold = stafeto_fast_port_hold(block_first + 10u, 1);
		if (hold < 0 && errno == EADDRINUSE)
			printf("switch-probe: hold-block ok\n");
		else
			printf("switch-probe: hold-block held %d errno %d\n", hold, errno);
		fflush(stdout);
	} else if (!strcmp(mode, "hold-nobody")) {
		/* Below 1024 only the superuser holds a port: PORT_HOLD vouches for
		 * the user the process has when it asks. */
		REQUIRE(setuid(65534) == 0);
		hold = stafeto_fast_port_hold(81, 1);
		if (hold < 0 && errno == EACCES)
			printf("switch-probe: hold-nobody ok\n");
		else
			printf("switch-probe: hold-nobody held %d errno %d\n", hold, errno);
		fflush(stdout);
	} else if (!strcmp(mode, "join-bad")) {
		/* A socket of the service holds no port: JOIN with it is refused. */
		int s = socket(AF_INET, SOCK_STREAM, 0);

		REQUIRE(s >= 0);
		if (stafeto_fast_port_join(s) != 0)
			printf("switch-probe: join-bad ok errno %d\n", errno);
		else
			printf("switch-probe: join-bad accepted\n");
		fflush(stdout);
	} else {
		send_mode(mode);
		counters();
	}
	return 0;
}
