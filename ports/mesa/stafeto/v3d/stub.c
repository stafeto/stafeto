/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * The answers of PARAM follow src/broadcom/drm-shim/v3d_noop.c of Mesa,
 * which is under this notice:
 *
 * Copyright (c) 2018 Broadcom
 *
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice (including the next
 * paragraph) shall be included in all copies or substantial portions of the
 * Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
 * DEALINGS IN THE SOFTWARE.
 */
#include <stdlib.h>
#include <string.h>

#include "drm-uapi/v3d_drm.h"

#include "stub.h"

#define CONNECTIONS 8
#define DEPTH_MAX 32

#define LINE 64

/* A memory object: `map` is what the program reads and writes (its cache),
 * `memory` what the GPU does, and `seen` what the two last agreed on, so that
 * a line the program wrote since is `map` other than `seen`. */
struct stub_object {
   uint8_t *map, *memory, *seen;
   size_t size;
};

struct stub_pool {
   bool used;
   uint32_t address, purpose;
   uint64_t length;
   struct stub_object *object;
};

struct connection {
   struct stub *stub;
   unsigned n;
   bool open;
   struct stub_pool pools[V3DW_POOLS];
   /* Jobs `completed + 1` to `last` wait. */
   uint64_t last, completed;
   uint64_t hung;      /* the number of the hung job, or 0 */
   bool hang_next;
   bool resetting;
   uint32_t resets, lost;
   uint64_t overflow_peak;
   struct v3dw_submit job;
};

struct stub {
   struct connection connections[CONNECTIONS];
   unsigned connected;
   unsigned depth;
   bool automatic, dead, refuse_pools, out_of_use;
   unsigned spoiled; /* the method whose replies are spoiled */
   void (*during_copy)(void *); /* once, in the next tiled copy */
   void *during_arg;
   size_t quota;
   uint32_t next_address;
   struct stub_object objects[CONNECTIONS * V3DW_POOLS];
   struct stub_counts counts;
   size_t cleaned; /* since the last submit */
};

static const uint64_t ident[] = {
   [DRM_V3D_PARAM_V3D_UIFCFG] = 0x00000045,
   [DRM_V3D_PARAM_V3D_HUB_IDENT1] = 0x00081117,
   [DRM_V3D_PARAM_V3D_HUB_IDENT2] = 0x00001900,
   [DRM_V3D_PARAM_V3D_HUB_IDENT3] = 0x00000700,
   [DRM_V3D_PARAM_V3D_CORE0_IDENT0] = 0x07443356,
   [DRM_V3D_PARAM_V3D_CORE0_IDENT1] = 0x81001441,
   [DRM_V3D_PARAM_V3D_CORE0_IDENT2] = 0xc0078101,
};

struct stub *
stub_new(void)
{
   struct stub *stub = calloc(1, sizeof(*stub));
   stub->depth = 4;
   stub->automatic = true;
   stub->quota = SIZE_MAX;
   stub->next_address = 0x01000000;
   return stub;
}

void
stub_delete(struct stub *stub)
{
   free(stub);
}

static void
finish_reset(struct connection *c)
{
   c->completed = c->last;
   c->hung = 0;
   c->resetting = false;
   c->resets++;
}

/* Runs the queue up to `target`; false when a job stands. */
static bool
run(struct connection *c, uint64_t target)
{
   while (c->completed < target && c->completed < c->last) {
      if (c->resetting)
         return false;
      if (c->hung == c->completed + 1) {
         if (!c->stub->automatic)
            return false;
         finish_reset(c);
         continue;
      }
      c->completed++;
   }
   return true;
}

static bool
within(const struct connection *c, uint32_t start, uint64_t length)
{
   for (int i = 0; i < V3DW_POOLS; i++) {
      const struct stub_pool *p = &c->pools[i];
      if (p->used && p->purpose == V3DW_PURPOSE_BUFFERS && start >= p->address &&
          start + length <= p->address + p->length)
         return true;
   }
   return false;
}

static int
status_reply(uint8_t *reply, uint32_t status)
{
   memset(reply, 0, 8);
   v3dw_put32(reply, status);
   return 8;
}

static int
stub_call(void *ctx, const uint8_t *m, size_t len,
          const struct v3d_stafeto_object *object, uint8_t *r, size_t cap)
{
   struct connection *c = ctx;
   struct stub *stub = c->stub;
   if (stub->dead)
      return -1;
   if (cap < V3DW_MESSAGE || len < 8 || m[2] != V3DW_VERSION) {
      stub->counts.bad_requests++;
      return status_reply(r, V3DW_INVALID);
   }
   static const size_t sizes[] = { 0, 16, 16, 24, 16, 56, 32, 8 };
   unsigned method = m[0];
   if (method < V3DW_OPEN || method > V3DW_STATE || len != sizes[method] ||
       (object != NULL) != (method == V3DW_POOL_ADD)) {
      stub->counts.bad_requests++;
      return status_reply(r, V3DW_INVALID);
   }
   memset(r, 0, V3DW_MESSAGE);
   size_t reply = v3dw_reply_len(method);
   if (stub->out_of_use)
      return status_reply(r, V3DW_DEVICE);
   switch (method) {
   case V3DW_OPEN:
      if (c->open)
         return status_reply(r, V3DW_LIMIT);
      c->open = true;
      v3dw_put32(r + 4, c->n + 1);
      v3dw_put64(r + 8, 1ull << 30);
      break;
   case V3DW_PARAM: {
      uint32_t param = v3dw_get32(m + 8);
      uint64_t value;
      if (param < sizeof(ident) / sizeof(ident[0]))
         value = ident[param];
      else if (param == DRM_V3D_PARAM_SUPPORTS_CACHE_FLUSH)
         value = 1;
      else if (param == DRM_V3D_PARAM_SUPPORTS_TFU || param == DRM_V3D_PARAM_SUPPORTS_CSD ||
               param == DRM_V3D_PARAM_SUPPORTS_PERFMON ||
               param == DRM_V3D_PARAM_SUPPORTS_MULTISYNC_EXT ||
               param == DRM_V3D_PARAM_SUPPORTS_CPU_QUEUE ||
               param == DRM_V3D_PARAM_MAX_PERF_COUNTERS || param == 64)
         value = 0;
      else
         return status_reply(r, V3DW_INVALID);
      v3dw_put64(r + 8, value);
      break;
   }
   case V3DW_POOL_ADD: {
      uint32_t purpose = v3dw_get32(m + 8);
      uint64_t length = v3dw_get64(m + 16);
      struct stub_pool *p = NULL;
      for (int i = 0; i < V3DW_POOLS && !p; i++)
         if (!c->pools[i].used)
            p = &c->pools[i];
      if (stub->refuse_pools || !p) {
         stub->counts.pool_refusals++;
         return status_reply(r, V3DW_LIMIT);
      }
      if (purpose > V3DW_PURPOSE_OVERFLOW || length == 0 || length % 4096 ||
          length > V3DW_POOL_MAX || object->size < length)
         return status_reply(r, V3DW_INVALID);
      *p = (struct stub_pool){ true, stub->next_address, purpose, length,
                               &stub->objects[object->handle] };
      stub->next_address += length;
      stub->counts.pool_adds++;
      stub->counts.overflow_adds += purpose == V3DW_PURPOSE_OVERFLOW;
      v3dw_put32(r + 4, p - c->pools + 1);
      v3dw_put64(r + 8, p->address);
      break;
   }
   case V3DW_POOL_DROP: {
      uint32_t pool = v3dw_get32(m + 8);
      if (pool == 0 || pool > V3DW_POOLS || !c->pools[pool - 1].used)
         return status_reply(r, V3DW_INVALID);
      /* The answer comes when no job can reach the pool. */
      run(c, c->last);
      c->pools[pool - 1].used = false;
      stub->counts.pool_drops++;
      break;
   }
   case V3DW_SUBMIT: {
      struct v3dw_submit s = {
         .bcl_start = v3dw_get32(m + 8), .bcl_end = v3dw_get32(m + 12),
         .rcl_start = v3dw_get32(m + 16), .rcl_end = v3dw_get32(m + 20),
         .qma = v3dw_get32(m + 24), .qms = v3dw_get32(m + 28),
         .qts = v3dw_get32(m + 32), .flags = v3dw_get32(m + 36),
         .wait_session = v3dw_get32(m + 40), .wait_seq = v3dw_get64(m + 48),
      };
      if (s.wait_session)
         return status_reply(r, V3DW_UNSUPPORTED);
      if (s.bcl_start > s.bcl_end || s.rcl_start >= s.rcl_end ||
          (s.bcl_end > s.bcl_start && !within(c, s.bcl_start, s.bcl_end - s.bcl_start)) ||
          !within(c, s.rcl_start, s.rcl_end - s.rcl_start) ||
          !within(c, s.qma, s.qms) || !within(c, s.qts, 1)) {
         stub->counts.bad_requests++;
         return status_reply(r, V3DW_INVALID);
      }
      if (c->last - c->completed >= stub->depth) {
         stub->counts.fulls++;
         return status_reply(r, V3DW_FULL);
      }
      for (int i = 0; i < V3DW_POOLS; i++) {
         const struct stub_object *o = c->pools[i].used ? c->pools[i].object : NULL;
         for (size_t at = 0; o && at < o->size; at += LINE)
            stub->counts.dirty_at_submit += memcmp(o->map + at, o->seen + at, LINE) != 0;
      }
      stub->counts.job_cleaned = stub->cleaned;
      if (stub->cleaned > stub->counts.most_cleaned)
         stub->counts.most_cleaned = stub->cleaned;
      stub->cleaned = 0;
      c->job = s;
      c->last++;
      if (c->hang_next) {
         c->hang_next = false;
         c->hung = c->last;
      }
      stub->counts.submits++;
      v3dw_put64(r + 8, c->last);
      v3dw_put64(r + 16, c->completed);
      v3dw_put64(r + 24, c->overflow_peak);
      v3dw_put32(r + 4, c->lost);
      break;
   }
   case V3DW_WAIT: {
      uint32_t kind = v3dw_get32(m + 8);
      uint64_t seq = v3dw_get64(m + 16), timeout = v3dw_get64(m + 24);
      if (kind == V3DW_WAIT_NUMBER && seq > c->last)
         return status_reply(r, V3DW_INVALID);
      uint64_t target = kind == V3DW_WAIT_ROOM ? c->completed + 1 : seq;
      if (kind == V3DW_WAIT_ROOM && c->last - c->completed < stub->depth)
         target = c->completed;
      /* No job is done within a time of 0. */
      if (target > c->completed && (timeout == 0 || !run(c, target)))
         return status_reply(r, V3DW_TIMED_OUT);
      v3dw_put64(r + 8, c->completed);
      break;
   }
   case V3DW_STATE:
      v3dw_put32(r + 4, c->resets);
      v3dw_put64(r + 8, c->completed);
      v3dw_put64(r + 16, c->overflow_peak);
      v3dw_put32(r + 24, c->lost);
      break;
   }
   if (method == stub->spoiled) {
      if (method == V3DW_OPEN)
         v3dw_put32(r + 4, 0);
      else if (method == V3DW_POOL_ADD)
         v3dw_put64(r + 8, 0x1001);
      else if (method == V3DW_SUBMIT)
         v3dw_put64(r + 16, v3dw_get64(r + 8) + 1);
      else if (method == V3DW_STATE)
         v3dw_put32(r + 24, v3dw_get32(r + 4) + 1);
   }
   return (int)reply;
}

static bool
stub_object_create(void *ctx, size_t size, struct v3d_stafeto_object *out)
{
   struct connection *c = ctx;
   struct stub *stub = c->stub;
   if (size > stub->quota)
      return false;
   unsigned n = 0;
   while (n < CONNECTIONS * V3DW_POOLS && stub->objects[n].map)
      n++;
   if (n == CONNECTIONS * V3DW_POOLS)
      return false;
   struct stub_object *o = &stub->objects[n];
   void *map = NULL;
   /* Page-aligned, so that a test can ask the system whether it is mapped. */
   if (posix_memalign(&map, 65536, size))
      return false;
   /* The program sees zeroes; memory holds what was there before until the
    * zeroes are cleaned out of the cache. */
   memset(map, 0, size);
   *o = (struct stub_object){ map, malloc(size), malloc(size), size };
   memset(o->memory, 0xaa, size);
   memset(o->seen, 0xaa, size);
   stub->quota -= size;
   *out = (struct v3d_stafeto_object){ .map = map, .handle = n, .size = size };
   return true;
}

static void
stub_object_destroy(void *ctx, struct v3d_stafeto_object *object)
{
   struct connection *c = ctx;
   struct stub_object *o = &c->stub->objects[object->handle];
   c->stub->quota += o->size;
   free(o->map);
   free(o->memory);
   free(o->seen);
   memset(o, 0, sizeof(*o));
   object->map = NULL;
}

static void
maintain(struct connection *c, void *start, size_t len, bool invalidate)
{
   for (unsigned n = 0; n < CONNECTIONS * V3DW_POOLS; n++) {
      struct stub_object *o = &c->stub->objects[n];
      if (!o->map || (uint8_t *)start < o->map || (uint8_t *)start >= o->map + o->size)
         continue;
      size_t first = ((uint8_t *)start - o->map) / LINE * LINE;
      size_t end = (uint8_t *)start - o->map + len;
      for (size_t at = first; at < end && at < o->size; at += LINE) {
         if (memcmp(o->map + at, o->seen + at, LINE) != 0) {
            c->stub->counts.clobbered += memcmp(o->memory + at, o->seen + at, LINE) != 0;
            memcpy(o->memory + at, o->map + at, LINE);
            memcpy(o->seen + at, o->map + at, LINE);
         }
         if (invalidate) {
            memcpy(o->map + at, o->memory + at, LINE);
            memcpy(o->seen + at, o->memory + at, LINE);
         }
      }
      return;
   }
   c->stub->counts.bad_requests++;
}

static void
stub_clean(void *ctx, void *start, size_t len)
{
   ((struct connection *)ctx)->stub->cleaned += len;
   maintain(ctx, start, len, false);
}

static void
stub_clean_invalidate(void *ctx, void *start, size_t len)
{
   struct stub *stub = ((struct connection *)ctx)->stub;
   stub->counts.invalidations++;
   stub->counts.invalidated += len;
   maintain(ctx, start, len, true);
}

static struct stub_pool *
pool_at(struct stub *stub, unsigned n, uint32_t address)
{
   for (int i = 0; i < V3DW_POOLS; i++) {
      struct stub_pool *p = &stub->connections[n].pools[i];
      if (p->used && address >= p->address && address < p->address + p->length)
         return p;
   }
   abort();
}

void
stub_gpu_write(struct stub *stub, unsigned n, uint32_t address,
               const void *bytes, size_t len)
{
   struct stub_pool *p = pool_at(stub, n, address);
   memcpy(p->object->memory + (address - p->address), bytes, len);
}

const uint8_t *
stub_memory(struct stub *stub, unsigned n, uint32_t address)
{
   struct stub_pool *p = pool_at(stub, n, address);
   return p->object->memory + (address - p->address);
}

/* The stub's maintenance happens at once. */
static void
stub_barrier(void *ctx)
{
}

static void
stub_copying(void *ctx)
{
   struct stub *stub = ((struct connection *)ctx)->stub;
   void (*during)(void *) = stub->during_copy;
   stub->during_copy = NULL;
   if (during)
      during(stub->during_arg);
}

void
stub_during_copy(struct stub *stub, void (*during)(void *), void *arg)
{
   stub->during_copy = during;
   stub->during_arg = arg;
}

struct v3d_stafeto_transport
stub_connect(struct stub *stub)
{
   struct connection *c = &stub->connections[stub->connected % CONNECTIONS];
   c->stub = stub;
   c->n = stub->connected++;
   return (struct v3d_stafeto_transport){
      .ctx = c,
      .call = stub_call,
      .object_create = stub_object_create,
      .object_destroy = stub_object_destroy,
      .cache_clean = stub_clean,
      .cache_clean_invalidate = stub_clean_invalidate,
      .cache_barrier = stub_barrier,
      .copying = stub_copying,
   };
}

void stub_set_depth(struct stub *stub, unsigned depth) { stub->depth = depth; }
void stub_auto_reset(struct stub *stub, bool automatic) { stub->automatic = automatic; }
void stub_kill(struct stub *stub) { stub->dead = true; }
void stub_refuse_pools(struct stub *stub, bool refuse) { stub->refuse_pools = refuse; }
void stub_out_of_use(struct stub *stub) { stub->out_of_use = true; }
void stub_spoil_replies(struct stub *stub, unsigned method) { stub->spoiled = method; }

void
stub_lose_frame(struct stub *stub, unsigned n)
{
   stub->connections[n].resets++;
   stub->connections[n].lost++;
}
void stub_set_quota(struct stub *stub, size_t bytes) { stub->quota = bytes; }

void
stub_hang(struct stub *stub, unsigned n)
{
   stub->connections[n].hang_next = true;
}

void
stub_reset_begin(struct stub *stub, unsigned n)
{
   stub->connections[n].resetting = true;
}

void
stub_reset_end(struct stub *stub, unsigned n)
{
   finish_reset(&stub->connections[n]);
}

void
stub_set_overflow_peak(struct stub *stub, unsigned n, uint64_t peak)
{
   stub->connections[n].overflow_peak = peak;
}

struct stub_counts
stub_counts_of(const struct stub *stub)
{
   return stub->counts;
}

struct v3dw_submit
stub_last_job(const struct stub *stub, unsigned n)
{
   return stub->connections[n].job;
}

/* Mesa builds renderonly for display drivers that scan out another GPU's
 * buffers, which this build has none of, on Linux and macOS alike; the screen
 * has none, so the driver never calls these two. */
#include "renderonly/renderonly.h"

void
renderonly_scanout_destroy(struct renderonly_scanout *scanout, struct renderonly *ro)
{
   abort();
}

struct renderonly_scanout *
renderonly_create_gpu_import_for_resource(struct pipe_resource *rsc, struct renderonly *ro,
                                          struct winsys_handle *out_handle)
{
   abort();
}
