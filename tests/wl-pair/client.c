/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The client of the pair probe (plan G8v, step 3): a libwayland client that
 * makes a pool of the wl_shm global from an anonymous file (memfd_create when
 * the C library has it, a file of XDG_RUNTIME_DIR that is unlinked at once when
 * it has not), writes a pattern, and has the server check it. Then the pool
 * grows (ftruncate and wl_shm_pool.resize) and a buffer in the grown part is
 * checked, and three pools go out in one flush (three descriptors in one
 * message).
 */

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>

#include <wayland-client.h>

#include "wl-pair-client-protocol.h"

#define WIDTH 64
#define HEIGHT 64
#define BUFFER_BYTES (WIDTH * HEIGHT * 4)

struct state {
	struct wl_shm *shm;
	struct wl_pair *pair;
	int results;
	int matches;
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
handle_global(void *data, struct wl_registry *registry, uint32_t id,
	      const char *interface, uint32_t version)
{
	struct state *state = data;

	if (strcmp(interface, wl_shm_interface.name) == 0)
		state->shm = wl_registry_bind(registry, id, &wl_shm_interface, 1);
	else if (strcmp(interface, wl_pair_interface.name) == 0)
		state->pair = wl_registry_bind(registry, id, &wl_pair_interface, 1);
}

static void
handle_global_remove(void *data, struct wl_registry *registry, uint32_t id)
{
}

static const struct wl_registry_listener registry_listener = {
	handle_global,
	handle_global_remove,
};

static void
handle_result(void *data, struct wl_pair *pair, uint32_t matches)
{
	struct state *state = data;

	state->results++;
	state->matches += matches;
}

static const struct wl_pair_listener pair_listener = {
	handle_result,
};

/* The anonymous file behind a pool: memfd_create, or a file of the runtime directory with WL_PAIR_FILE. */
static int
make_file(size_t size)
{
	int fd;

	/* WL_PAIR_FILE: a file of the runtime directory that is unlinked at once, as the clients do
	 * where memfd_create is missing. */
	if (getenv("WL_PAIR_FILE") != NULL) {
		const char *dir = getenv("XDG_RUNTIME_DIR");
		char path[256];

		snprintf(path, sizeof path, "%s/wl-pair-XXXXXX", dir ? dir : "/tmp");
		fd = mkostemp(path, 0);
		if (fd >= 0)
			unlink(path);
		/* libwayland asks F_GET_SEALS of every pool descriptor: on a file that is no memfd it
		 * must fail, or the server takes the file for one that cannot shrink. */
		if (fd >= 0 && fcntl(fd, F_GET_SEALS) != -1) {
			fprintf(stderr, "wl-pair-client: F_GET_SEALS of a file did not fail\n");
			exit(3);
		}
	} else {
		fd = memfd_create("wl-pair", MFD_CLOEXEC);
	}
	if (fd < 0 || ftruncate(fd, (off_t) size) < 0) {
		perror("wl-pair-client: file");
		exit(1);
	}
	return fd;
}

static void
fill(uint8_t *base, size_t len, unsigned salt)
{
	size_t i;

	for (i = 0; i < len; i++)
		base[i] = (uint8_t) (i * 7 + 3 + salt);
}

int
main(void)
{
	struct state state = { 0 };
	struct wl_display *display = wl_display_connect(NULL);
	struct wl_registry *registry;
	struct wl_shm_pool *pool, *extra[3];
	struct wl_buffer *buffer;
	uint8_t *data;
	/* Files of the runtime directory (WL_PAIR_FILE) cannot grow in the server's mapping (mremap
	 * is for the mappings of a memfd), so their pool has both buffers from the start. */
	int file_mode = getenv("WL_PAIR_FILE") != NULL;
	size_t first = file_mode ? 2 * BUFFER_BYTES : BUFFER_BYTES;
	int fd, i;

	if (!display) {
		fprintf(stderr, "wl-pair-client: cannot connect\n");
		return 1;
	}
	registry = wl_display_get_registry(display);
	wl_registry_add_listener(registry, &registry_listener, &state);
	wl_display_roundtrip(display);
	if (!state.shm || !state.pair) {
		fprintf(stderr, "wl-pair-client: globals missing\n");
		return 1;
	}
	wl_pair_add_listener(state.pair, &pair_listener, &state);

	/* One pool, one buffer. */
	fd = make_file(first);
	data = mmap(NULL, first, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (data == MAP_FAILED)
		return 1;
	fill(data, BUFFER_BYTES, 0);
	pool = wl_shm_create_pool(state.shm, fd, first);
	buffer = wl_shm_pool_create_buffer(pool, 0, WIDTH, HEIGHT, WIDTH * 4,
					   WL_SHM_FORMAT_XRGB8888);
	wl_pair_submit(state.pair, buffer, crc32(data, BUFFER_BYTES));
	wl_display_roundtrip(display);

	/* The pool grows; a second buffer lies in the new part. */
	if (!file_mode) {
		if (ftruncate(fd, 2 * BUFFER_BYTES) < 0)
			return 1;
		wl_shm_pool_resize(pool, 2 * BUFFER_BYTES);
		munmap(data, BUFFER_BYTES);
		data = mmap(NULL, 2 * BUFFER_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		if (data == MAP_FAILED)
			return 1;
	}
	fill(data + BUFFER_BYTES, BUFFER_BYTES, 1);
	buffer = wl_shm_pool_create_buffer(pool, BUFFER_BYTES, WIDTH, HEIGHT, WIDTH * 4,
					   WL_SHM_FORMAT_XRGB8888);
	wl_pair_submit(state.pair, buffer, crc32(data + BUFFER_BYTES, BUFFER_BYTES));
	wl_display_roundtrip(display);

	/* Three pools in one flush: three descriptors in one message. */
	for (i = 0; i < 3; i++) {
		int extra_fd = make_file(BUFFER_BYTES);
		uint8_t *extra_data = mmap(NULL, BUFFER_BYTES, PROT_READ | PROT_WRITE,
					   MAP_SHARED, extra_fd, 0);

		if (extra_data == MAP_FAILED)
			return 1;
		fill(extra_data, BUFFER_BYTES, 2 + i);
		extra[i] = wl_shm_create_pool(state.shm, extra_fd, BUFFER_BYTES);
		buffer = wl_shm_pool_create_buffer(extra[i], 0, WIDTH, HEIGHT, WIDTH * 4,
						   WL_SHM_FORMAT_XRGB8888);
		wl_pair_submit(state.pair, buffer, crc32(extra_data, BUFFER_BYTES));
		close(extra_fd);
	}
	wl_display_roundtrip(display);

	printf("wl-pair-client: results %d matches %d\n", state.results, state.matches);
	/* The round trip after finish: the server has the request before the connection closes
	 * (a closed connection is a hang-up the server may take before it reads what is left). */
	wl_pair_finish(state.pair);
	wl_display_roundtrip(display);
	wl_display_disconnect(display);
	return state.results == 5 && state.matches == 5 ? 0 : 1;
}
