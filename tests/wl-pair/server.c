/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The server of the pair probe (plan G8v, step 3): a libwayland server with the
 * wl_shm global and one interface of its own (probe.xml). It listens on a
 * socket of XDG_RUNTIME_DIR, reads the pixels of every buffer a client submits
 * from the shared pool and answers with the result of a CRC-32 check, runs a
 * timer of 10 ms 50 times on the loop, and leaves on SIGTERM through the loop's
 * signal source (a signalfd) or when its client finishes.
 */

#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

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
};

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
	struct pair *pair = wl_resource_get_user_data(resource);

	wl_display_terminate(pair->display);
}

static const struct wl_pair_interface pair_implementation = {
	pair_submit,
	pair_finish,
};

static void
pair_bind(struct wl_client *client, void *data, uint32_t version, uint32_t id)
{
	struct wl_resource *resource =
		wl_resource_create(client, &wl_pair_interface, 1, id);

	if (!resource) {
		wl_client_post_no_memory(client);
		return;
	}
	wl_resource_set_implementation(resource, &pair_implementation, data, NULL);
}

static int
tick(void *data)
{
	struct pair *pair = data;

	if (++pair->ticks < TICKS)
		wl_event_source_timer_update(pair->timer, TICK_MS);
	return 0;
}

static int
on_term(int signal_number, void *data)
{
	struct pair *pair = data;

	wl_display_terminate(pair->display);
	return 0;
}

int
main(void)
{
	struct pair pair = { 0 };
	struct wl_event_loop *loop;
	const char *name;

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
	wl_event_loop_add_signal(loop, SIGTERM, on_term, &pair);
	if (!pair.timer)
		return 1;
	wl_event_source_timer_update(pair.timer, TICK_MS);

	printf("wl-pair-server: socket %s\n", name);
	fflush(stdout);
	wl_display_run(pair.display);
	printf("wl-pair-server: ticks %d checked %d matched %d\n",
	       pair.ticks, pair.checked, pair.matched);
	wl_display_destroy(pair.display);
	return pair.checked > 0 && pair.matched == pair.checked ? 0 : 1;
}
