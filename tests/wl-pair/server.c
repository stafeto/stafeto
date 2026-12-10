/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The server of the pair probe (plan G8v, step 3): a libwayland server with the
 * wl_shm global and one interface of its own (probe.xml). It makes its runtime
 * directory, listens on a socket in it, starts the client with posix_spawn,
 * reads the pixels of every buffer the client submits from the shared pool and
 * answers with the result of a CRC-32 check, and runs a timer of 10 ms 50 times
 * on the loop. The loop's signal sources (signalfd) bring SIGCHLD, which
 * collects the client and checks its exit status, and SIGTERM, which the server
 * sends itself when the client says it is finished. The server leaves when both
 * have come and the timer has run its 50 ticks. The argument "file" makes the client take the files of the runtime
 * directory for its pools and leave memfd_create aside (WL_PAIR_FILE).
 */

#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <wayland-server.h>

#include "wl-pair-server-protocol.h"

#define TICKS 50
#define TICK_MS 10

struct pair {
	struct wl_display *display;
	struct wl_event_source *timer;
	int ticks;
	int checked;
	int matched;
	pid_t child;
	int peer_checked;
	int peer_matches;
	int term;
	int reaped;
	int child_status;
};

extern char **environ;

static uint32_t
crc32(const uint8_t *data, size_t len)
{
	uint32_t crc = 0xffffffffu;
	size_t i;
	int bit;

	for (i = 0; i < len; i++) {
		crc ^= data[i];
		for (bit = 0; bit < 8; bit++)
			crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
	}
	return ~crc;
}

static void
pair_submit(struct wl_client *client, struct wl_resource *resource,
	    struct wl_resource *buffer_resource, uint32_t expected)
{
	struct pair *pair = wl_resource_get_user_data(resource);
	struct wl_shm_buffer *buffer = wl_shm_buffer_get(buffer_resource);
	uint32_t matches = 0;

	if (buffer) {
		size_t len = (size_t) wl_shm_buffer_get_stride(buffer) *
			     wl_shm_buffer_get_height(buffer);

		wl_shm_buffer_begin_access(buffer);
		matches = crc32(wl_shm_buffer_get_data(buffer), len) == expected;
		wl_shm_buffer_end_access(buffer);
	}
	pair->checked++;
	pair->matched += matches;
	wl_pair_send_result(resource, matches);
}

static void
pair_finish(struct wl_client *client, struct wl_resource *resource)
{
	/* The client is done: the server sends itself SIGTERM, which the loop takes from its signalfd. */
	kill(getpid(), SIGTERM);
}

static const struct wl_pair_interface pair_implementation = {
	pair_submit,
	pair_finish,
};

static void
pair_bind(struct wl_client *client, void *data, uint32_t version, uint32_t id)
{
	struct pair *pair = data;
	struct wl_resource *resource =
		wl_resource_create(client, &wl_pair_interface, 1, id);
	pid_t pid = 0;
	uid_t uid;
	gid_t gid;

	/* SO_PEERCRED of the accepted socket: the client is the process spawned. */
	if (!pair->peer_checked) {
		pair->peer_checked = 1;
		wl_client_get_credentials(client, &pid, &uid, &gid);
		pair->peer_matches = pid == pair->child && pid != 0;
	}

	if (!resource) {
		wl_client_post_no_memory(client);
		return;
	}
	wl_resource_set_implementation(resource, &pair_implementation, data, NULL);
}

static void maybe_leave(struct pair *pair);

static int
tick(void *data)
{
	struct pair *pair = data;

	if (++pair->ticks < TICKS)
		wl_event_source_timer_update(pair->timer, TICK_MS);
	else
		maybe_leave(pair);
	return 0;
}

/* The server leaves once the client has finished (SIGTERM) and has been collected (SIGCHLD). */
static void
maybe_leave(struct pair *pair)
{
	/* A client that went with a failure ends the run at once: it will never say it is finished. */
	if (pair->reaped && (!WIFEXITED(pair->child_status) || WEXITSTATUS(pair->child_status) != 0))
		wl_display_terminate(pair->display);
	else if (pair->term && pair->reaped && pair->ticks >= TICKS)
		wl_display_terminate(pair->display);
}

static int
on_term(int signal_number, void *data)
{
	struct pair *pair = data;

	pair->term = 1;
	maybe_leave(pair);
	return 0;
}

static int
on_child(int signal_number, void *data)
{
	struct pair *pair = data;
	int status;

	if (!pair->reaped && pair->child > 0 &&
	    waitpid(pair->child, &status, WNOHANG) == pair->child) {
		pair->reaped = 1;
		pair->child_status = status;
	}
	maybe_leave(pair);
	return 0;
}

static int
spawn_client(struct pair *pair, const char *name, int file_mode)
{
	char display[64], runtime[64], file[32];
	char *envp[8];
	char *argv[] = { "wl-pair-client", NULL };
	posix_spawnattr_t attr;
	sigset_t none;
	int n = 0;

	snprintf(display, sizeof display, "WAYLAND_DISPLAY=%s", name);
	snprintf(runtime, sizeof runtime, "XDG_RUNTIME_DIR=%s", getenv("XDG_RUNTIME_DIR"));
	envp[n++] = display;
	envp[n++] = runtime;
	if (file_mode) {
		snprintf(file, sizeof file, "WL_PAIR_FILE=1");
		envp[n++] = file;
	}
	envp[n] = NULL;
	/* The loop blocks SIGCHLD and SIGTERM for its signalfds; the client starts with none blocked. */
	sigemptyset(&none);
	if (posix_spawnattr_init(&attr) != 0 ||
	    posix_spawnattr_setsigmask(&attr, &none) != 0 ||
	    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK) != 0)
		return -1;
	return posix_spawn(&pair->child, "/bin/wl-pair-client", NULL, &attr, argv, envp);
}

int
main(int argc, char **argv)
{
	struct pair pair = { 0 };
	struct wl_event_loop *loop;
	const char *name;
	int file_mode = argc > 1 && strcmp(argv[1], "file") == 0;

	/* The runtime directory of the user 0, with the mode the library demands (0700). */
	mkdir("/run", 0755);
	mkdir("/run/user", 0755);
	if (mkdir("/run/user/0", 0700) != 0 && errno != EEXIST)
		perror("wl-pair-server: mkdir");
	chmod("/run/user/0", 0700);
	setenv("XDG_RUNTIME_DIR", "/run/user/0", 1);

	pair.display = wl_display_create();
	if (!pair.display)
		return 1;
	name = wl_display_add_socket_auto(pair.display);
	if (!name) {
		fprintf(stderr, "wl-pair-server: no socket\n");
		return 1;
	}
	if (wl_display_init_shm(pair.display) < 0 ||
	    !wl_global_create(pair.display, &wl_pair_interface, 1, &pair, pair_bind))
		return 1;

	loop = wl_display_get_event_loop(pair.display);
	pair.timer = wl_event_loop_add_timer(loop, tick, &pair);
	if (!wl_event_loop_add_signal(loop, SIGTERM, on_term, &pair) ||
	    !wl_event_loop_add_signal(loop, SIGCHLD, on_child, &pair))
		return 1;
	if (!pair.timer)
		return 1;
	wl_event_source_timer_update(pair.timer, TICK_MS);

	printf("wl-pair-server: socket %s%s\n", name, file_mode ? " (files)" : "");
	fflush(stdout);
	if (spawn_client(&pair, name, file_mode) != 0) {
		fprintf(stderr, "wl-pair-server: cannot spawn the client\n");
		return 1;
	}
	wl_display_run(pair.display);
	printf("wl-pair-server: ticks %d checked %d matched %d\n",
	       pair.ticks, pair.checked, pair.matched);
	printf("wl-pair-server: peer pid matches child: %s\n", pair.peer_matches ? "yes" : "no");
	printf("wl-pair-server: child exit %d\n",
	       pair.reaped && WIFEXITED(pair.child_status) ? WEXITSTATUS(pair.child_status) : -1);
	fflush(stdout);
	wl_display_destroy(pair.display);
	return pair.checked > 0 && pair.matched == pair.checked && pair.peer_matches &&
	       pair.reaped && WIFEXITED(pair.child_status) && WEXITSTATUS(pair.child_status) == 0 ? 0 : 1;
}
