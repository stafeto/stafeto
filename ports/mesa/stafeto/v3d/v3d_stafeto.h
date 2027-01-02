/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * The lower layer of Mesa's v3d driver on stafeto: the calls the driver makes
 * to the Linux kernel become messages to the graphics processor service
 * (proto/v3d). The layer reaches the system through a transport alone: the
 * program's channel to the service and the memory objects it pays for. */
#ifndef V3D_STAFETO_H
#define V3D_STAFETO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct pipe_screen;

struct v3d_stafeto_object {
   void *map;       /* the program's mapping of the whole object */
   uint64_t handle; /* the transport's name for it */
   size_t size;
};

struct v3d_stafeto_transport {
   void *ctx;
   /* One request and its reply; `object` is the memory object whose copy
    * goes with the request (POOL_ADD), or NULL. The result is the length of
    * the reply, or -1 when the service is gone. A call may wait (WAIT);
    * calls come from several threads. */
   int (*call)(void *ctx, const uint8_t *request, size_t len,
               const struct v3d_stafeto_object *object, uint8_t *reply, size_t cap);
   /* A memory object of the program, mapped; false when the program's quota
    * or mappings are used up. */
   bool (*object_create)(void *ctx, size_t size, struct v3d_stafeto_object *out);
   void (*object_destroy)(void *ctx, struct v3d_stafeto_object *object);
   /* The maintenance of the caches over a range of an object's map: what the
    * processor wrote goes to memory, and for the second the lines are also
    * forgotten. Both have happened after `cache_barrier`. NULL takes those of
    * v3d_stafeto_cache.h. */
   void (*cache_clean)(void *ctx, void *start, size_t len);
   void (*cache_clean_invalidate)(void *ctx, void *start, size_t len);
   void (*cache_barrier)(void *ctx);
   /* Called by v3d_stafeto_copying(); NULL outside tests. */
   void (*copying)(void *ctx);
};

/* Opens a session of the service and makes the driver's screen over it; NULL
 * when the service refuses or the GPU is not a 7.1 (the caller then draws
 * with softpipe). The transport is copied; its `ctx` must live as long as the
 * screen. */
struct pipe_screen *v3d_stafeto_screen_create(const struct v3d_stafeto_transport *transport);

/* For the host tests: what the layer holds of a screen. */
struct v3d_stafeto_counts {
   unsigned pools, overflow_pools, buffers, waiting_ranges;
   bool dead;
   /* As the service last said: the resets charged to the session, and how
    * many of them were for want of overflow memory. */
   uint32_t resets, lost;
};
void v3d_stafeto_counts_of(struct pipe_screen *screen, struct v3d_stafeto_counts *out);

#endif
