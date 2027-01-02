/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * The lower layer of v3d on stafeto (v3d_stafeto.h). A screen is a session of
 * the service. The driver's buffers are ranges of a few large pools, each one
 * memory object of the program that the service maps for the processor; the
 * service knows the pools alone. A freed range gets a new use only when the
 * service says the processor is done with the last job that named it, which
 * the Linux kernel does by holding the buffer. Jobs of a session run in the
 * order of their SUBMITs, so a job carries no dependency, and the driver's
 * sync objects are sequence numbers of the session.
 *
 * The pools are ordinary cacheable memory, and the processor of the board
 * and its GPU do not see each other's caches. The driver tells the layer each
 * range it writes (v3d_stafeto_wrote: command lists, uploads, transfers, tiled
 * stores, query slots), and a submit cleans the written lines of every buffer
 * the job names, read or written: a dirty line left in a render target would
 * come down over the job's result. The marks are by lines of the pools, so
 * they outlive the buffer. Before the processor reads what the GPU may have
 * written, and before it writes beside it, the driver has the range cleaned
 * and invalidated (v3d_stafeto_touch), after its own wait. The processor
 * writes no line a running job writes (patch 0009), and no map is persistent.
 *
 * When the service is gone every wait succeeds, submits are dropped, one
 * reset is reported and new buffers still come from the program's own memory,
 * so the program lives to see the reset and to open a display again. */
#include <errno.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <xf86drm.h>

#include "drm-uapi/v3d_drm.h"
#include "pipe/p_screen.h"
#include "util/driconf.h"
#include "util/log.h"
#include "util/os_time.h"
#include "util/u_thread.h"
#include "util/xmlconfig.h"
#include "v3d/v3d_screen.h"

#include "v3d_stafeto.h"
#include "v3d_stafeto_cache.h"
#include "broadcom/common/v3d_stafeto_drm.h"
#include "v3d_stafeto_wire.h"

/* The driver's `fd` is a number no file has; it names the session. */
#define FD_BASE 0x40000000
#define SESSIONS 4
#define PAGE 4096u
/* The size of the first pools; every fourth pool doubles it, so that the
 * sixteen pools of a session reach far enough. */
#define POOL_FIRST (4u << 20)
#define OVERFLOW_STEP (4u << 20)
#define SYNCOBJS 256

/* A page of a pool: never used, in use, or used before. */
enum { PAGE_FRESH, PAGE_USED, PAGE_OLD };

struct pool {
   bool used;
   uint32_t id; /* the service's number */
   uint32_t purpose;
   uint32_t address;
   uint32_t pages, used_pages;
   uint8_t *state;
   /* One bit for each line of the cache the processor wrote and no clean has
    * reached. A bit outlives the buffer that was there. */
   uint64_t *dirty;
   struct v3d_stafeto_object object;
};

struct buffer {
   bool used;
   bool freed; /* waits for `seq` before its pages have a new use */
   uint8_t pool;
   uint32_t page, pages;
   uint64_t seq; /* the last job that named it */
};

struct syncobj {
   bool used;
   uint64_t seq;
};

struct session {
   /* Made once and never destroyed: any thread may ask a session whose
    * pool holds an address. */
   mtx_t lock;
   bool used;
   struct v3d_stafeto_transport transport;
   bool dead;
   uint32_t id;
   uint64_t last_seq, completed, overflow_peak;
   /* `guilty` is `resets` without the frames lost for want of memory, both
    * from one STATE; `lost` may be newer, from a SUBMIT. */
   uint32_t resets, lost, guilty;
   uint64_t overflow_size;
   /* A pool the service or the program refused: what it was asked for, so
    * that the same peak does not ask again at every job. */
   bool overflow_refused;
   uint64_t refused_peak;
   uint32_t refused_lost;
   /* Addresses of pools made after the service was gone. */
   uint32_t dead_address;
   struct pool pools[V3DW_POOLS];
   struct buffer *buffers;
   uint32_t buffer_count;
   struct syncobj syncobjs[SYNCOBJS];
   driOptionCache options, options_info;
};

static struct session sessions[SESSIONS];
static mtx_t sessions_lock;
static once_flag sessions_once = ONCE_FLAG_INIT;

static void
sessions_init(void)
{
   mtx_init(&sessions_lock, mtx_plain);
   for (unsigned i = 0; i < SESSIONS; i++)
      mtx_init(&sessions[i].lock, mtx_plain);
}

/* A lock that cannot be taken is a lock that is gone: nothing goes on. */
static void
lock_session(struct session *s)
{
   if (mtx_lock(&s->lock) != thrd_success)
      abort();
}

static struct session *
session_of(int fd)
{
   if (fd < FD_BASE || fd >= FD_BASE + SESSIONS || !sessions[fd - FD_BASE].used)
      return NULL;
   return &sessions[fd - FD_BASE];
}

static int
fail(int error)
{
   errno = error;
   return -1;
}

/* Called with the lock held. */
static void
service_gone(struct session *s)
{
   if (s->dead)
      return;
   s->dead = true;
   mesa_loge("v3d: the graphics service is gone, drawing is dropped");
}

/* The checks of proto/v3d on a reply of success. */
static bool
reply_is_sound(const uint8_t *request, const uint8_t *reply)
{
#ifndef V3D_STAFETO_BREAK_REPLIES_UNCHECKED
   switch (request[0]) {
   case V3DW_OPEN: {
      uint64_t limit = v3dw_get64(reply + 8);
      return v3dw_get32(reply + 4) != 0 && limit != 0 && limit <= V3DW_ADDRESS_END;
   }
   case V3DW_POOL_ADD: {
      uint64_t address = v3dw_get64(reply + 8), length = v3dw_get64(request + 16);
      return address != 0 && address % V3DW_PAGE == 0 &&
             address < V3DW_ADDRESS_END && length <= V3DW_ADDRESS_END - address;
   }
   case V3DW_SUBMIT:
      return v3dw_get64(reply + 8) != 0 &&
             v3dw_get64(reply + 16) <= v3dw_get64(reply + 8);
#ifndef V3D_STAFETO_BREAK_STATE_UNCHECKED
   case V3DW_STATE:
      /* The lost frames are among the resets. */
      return v3dw_get32(reply + 24) <= v3dw_get32(reply + 4);
#endif
   }
#endif
   return true;
}

/* One request; the lock is held by the caller when `locked`. The result is
 * the status of the reply, or -1 when the service is gone: its channel has
 * closed, it says the processor is out of use, or its reply is not one. */
static int
call(struct session *s, const uint8_t *request, size_t len,
     const struct v3d_stafeto_object *object, uint8_t *reply)
{
   uint16_t method = request[0];
   int n = s->dead ? -1 : s->transport.call(s->transport.ctx, request, len, object,
                                            reply, V3DW_MESSAGE);
   if (n < 8 || (v3dw_get32(reply) == V3DW_OK &&
                 ((size_t)n < v3dw_reply_len(method) || !reply_is_sound(request, reply))))
      return -1;
#ifndef V3D_STAFETO_BREAK_DEVICE_NOT_DEAD
   if (v3dw_get32(reply) == V3DW_DEVICE)
      return -1;
#endif
   return (int)v3dw_get32(reply);
}

static void
note_completed(struct session *s, uint64_t completed)
{
   if (completed > s->completed)
      s->completed = completed;
}

static bool
done(const struct session *s, uint64_t seq)
{
   return s->dead || seq <= s->completed;
}

static void
refresh_state(struct session *s)
{
   uint8_t m[V3DW_MESSAGE], r[V3DW_MESSAGE];
   size_t len = v3dw_state(m);
   int status = call(s, m, len, NULL, r);
   if (status < 0) {
      service_gone(s);
   } else if (status == V3DW_OK) {
      s->resets = v3dw_get32(r + 4);
      note_completed(s, v3dw_get64(r + 8));
      s->overflow_peak = v3dw_get64(r + 16);
      s->lost = v3dw_get32(r + 24);
      s->guilty = s->resets - s->lost;
   }
}

/* Waits for a number. The lock is held on entry and on return, and let go
 * for the call. 0, or ETIME. */
static void *
pages_of(const struct session *s, const struct buffer *b, uint32_t page)
{
   return (char *)s->pools[b->pool].object.map + (size_t)(b->page + page) * PAGE;
}

static void
mark_lines(struct pool *p, size_t offset, size_t len)
{
   for (size_t at = offset / V3D_STAFETO_LINE;
        len && at <= (offset + len - 1) / V3D_STAFETO_LINE; at++)
      p->dirty[at / 64] |= UINT64_C(1) << at % 64;
}

/* The pool whose map holds `ptr`, with its session's lock taken. A session
 * with no screen has no pool. */
static struct pool *
pool_of(const void *ptr, struct session **session)
{
   call_once(&sessions_once, sessions_init);
   for (unsigned i = 0; i < SESSIONS; i++) {
      struct session *s = &sessions[i];
      lock_session(s);
      for (unsigned j = 0; j < V3DW_POOLS; j++) {
         struct pool *p = &s->pools[j];
         const char *map = p->object.map;
         if (map && (const char *)ptr >= map &&
             (const char *)ptr < map + (size_t)p->pages * PAGE) {
            *session = s;
            return p;
         }
      }
      mtx_unlock(&s->lock);
   }
   return NULL;
}

void
v3d_stafeto_wrote(const void *ptr, size_t len)
{
   struct session *s;
   struct pool *p = pool_of(ptr, &s);
   if (!p)
      return;
   mark_lines(p, (const char *)ptr - (const char *)p->object.map, len);
   mtx_unlock(&s->lock);
}

void
v3d_stafeto_touch(void *ptr, size_t len)
{
#ifndef V3D_STAFETO_BREAK_NO_INVALIDATE
   struct session *s;
   if (!pool_of(ptr, &s))
      return;
   s->transport.cache_clean_invalidate(s->transport.ctx, ptr, len);
   s->transport.cache_barrier(s->transport.ctx);
   mtx_unlock(&s->lock);
#endif
}

bool
v3d_stafeto_begin(struct v3d_stafeto_batch *batch, const void *ptr)
{
   struct session *s;
   struct pool *p = pool_of(ptr, &s);
   batch->session = p ? s : NULL;
   batch->pool = p;
   return p != NULL;
}

void
v3d_stafeto_line(struct v3d_stafeto_batch *batch, void *line, bool invalidate,
                 bool written)
{
   struct session *s = batch->session;
   struct pool *p = batch->pool;
   if (written)
      mark_lines(p, (char *)line - (char *)p->object.map, V3D_STAFETO_LINE);
#ifndef V3D_STAFETO_BREAK_NO_INVALIDATE
   if (invalidate)
      s->transport.cache_clean_invalidate(s->transport.ctx, line, V3D_STAFETO_LINE);
#endif
}

void
v3d_stafeto_end(struct v3d_stafeto_batch *batch)
{
   struct session *s = batch->session;
   s->transport.cache_barrier(s->transport.ctx);
   mtx_unlock(&s->lock);
}

void
v3d_stafeto_copying(const struct v3d_stafeto_batch *batch)
{
   struct session *s = batch->session;
   if (s->transport.copying)
      s->transport.copying(s->transport.ctx);
}

static int
wait_locked(struct session *s, uint64_t seq, uint64_t timeout_ns)
{
   if (done(s, seq))
      return 0;
   uint8_t m[V3DW_MESSAGE], r[V3DW_MESSAGE];
   size_t len = v3dw_wait(m, V3DW_WAIT_NUMBER, seq, timeout_ns);
   mtx_unlock(&s->lock);
   int status = call(s, m, len, NULL, r);
   lock_session(s);
   if (status == V3DW_OK) {
      note_completed(s, v3dw_get64(r + 8));
      return 0;
   }
   if (status == V3DW_TIMED_OUT) {
#ifdef V3D_STAFETO_BREAK_WAIT_ERROR
      return EIO;
#else
      return ETIME;
#endif
   }
   /* Gone, or a refusal that cannot happen to a well-formed wait: the driver
    * ends the program on any other error, so the wait is over. */
   service_gone(s);
#ifdef V3D_STAFETO_BREAK_WAIT_ERROR
   return EIO;
#else
   return 0;
#endif
}

int
v3d_stafeto_wait_seq(int fd, uint64_t seq, uint64_t timeout_ns)
{
   struct session *s = session_of(fd);
   if (!s)
      return -EINVAL;
   lock_session(s);
   int error = wait_locked(s, seq, timeout_ns);
   mtx_unlock(&s->lock);
   return -error;
}

/* The pages of a freed buffer may have a new use. */
static void
release(struct session *s, struct buffer *b)
{
   struct pool *p = &s->pools[b->pool];
   memset(p->state + b->page, PAGE_OLD, b->pages);
   p->used_pages -= b->pages;
#ifdef V3D_STAFETO_BREAK_DIRTY_DIES
   for (size_t at = (size_t)b->page * PAGE / V3D_STAFETO_LINE;
        at < (size_t)(b->page + b->pages) * PAGE / V3D_STAFETO_LINE; at++)
      p->dirty[at / 64] &= ~(UINT64_C(1) << at % 64);
#endif
   b->used = false;
}

/* Gives back the pages of the freed buffers whose last job is completed, as
 * the service knows it now. */
static bool
reclaim(struct session *s)
{
   bool any = false, waiting = false;
   for (uint32_t i = 0; i < s->buffer_count; i++)
      waiting |= s->buffers[i].used && s->buffers[i].freed;
   if (!waiting)
      return false;
   refresh_state(s);
   for (uint32_t i = 0; i < s->buffer_count; i++) {
      struct buffer *b = &s->buffers[i];
      if (!b->used || !b->freed || !done(s, b->seq))
         continue;
      release(s, b);
      any = true;
   }
   return any;
}

static void
pool_forget(struct session *s, struct pool *p)
{
   s->transport.object_destroy(s->transport.ctx, &p->object);
   free(p->state);
   free(p->dirty);
   memset(p, 0, sizeof(*p));
}

/* A new pool of `bytes`, or NULL. */
static struct pool *
pool_add(struct session *s, uint32_t purpose, size_t bytes)
{
   struct pool *p = NULL;
   for (int i = 0; i < V3DW_POOLS && !p; i++)
      if (!s->pools[i].used)
         p = &s->pools[i];
   if (!p || bytes > V3DW_POOL_MAX)
      return NULL;
   p->pages = bytes / PAGE;
   p->state = calloc(p->pages, 1);
   p->dirty = calloc((size_t)p->pages * (PAGE / V3D_STAFETO_LINE) / 64 + 1, 8);
   if (!p->state || !p->dirty ||
       !s->transport.object_create(s->transport.ctx, bytes, &p->object)) {
      free(p->state);
      free(p->dirty);
      memset(p, 0, sizeof(*p));
      return NULL;
   }
   /* The kernel zeroed the object through the caches: to memory with it
    * before the GPU sees the pool. */
   s->transport.cache_clean_invalidate(s->transport.ctx, p->object.map, bytes);
   s->transport.cache_barrier(s->transport.ctx);
   uint8_t m[V3DW_MESSAGE], r[V3DW_MESSAGE];
   size_t len = v3dw_pool_add(m, purpose, bytes);
   int status = call(s, m, len, &p->object, r);
   if (status == V3DW_OK) {
      p->id = v3dw_get32(r + 4);
      p->address = (uint32_t)v3dw_get64(r + 8);
   } else if (status < 0) {
      /* No job runs any more: an address of the program's own will do. */
      service_gone(s);
      p->address = s->dead_address;
      s->dead_address += bytes;
   } else {
      mesa_loge("v3d: the service refused a pool of %zu bytes (status %d)", bytes, status);
      pool_forget(s, p);
      return NULL;
   }
   p->used = true;
   p->purpose = purpose;
   return p;
}

/* Returns an empty pool of buffers to the program, to make room. */
static bool
pool_drop_one(struct session *s)
{
   for (int i = 0; i < V3DW_POOLS; i++) {
      struct pool *p = &s->pools[i];
      if (!p->used || p->purpose != V3DW_PURPOSE_BUFFERS || p->used_pages != 0)
         continue;
      uint8_t m[V3DW_MESSAGE], r[V3DW_MESSAGE];
      size_t len = v3dw_pool_drop(m, p->id);
      if (!s->dead && call(s, m, len, NULL, r) != V3DW_OK) {
         /* The pin may stand: the memory stays. */
         continue;
      }
      pool_forget(s, p);
      return true;
   }
   return false;
}

static bool
pool_take(struct pool *p, uint32_t pages, uint32_t *first)
{
   uint32_t run = 0;
   for (uint32_t i = 0; i < p->pages; i++) {
      run = p->state[i] == PAGE_USED ? 0 : run + 1;
      if (run == pages) {
         *first = i + 1 - pages;
         for (uint32_t k = *first; k <= i; k++) {
            /* The kernel gives a new buffer zeroed. */
            if (p->state[k] == PAGE_OLD) {
               memset((char *)p->object.map + (size_t)k * PAGE, 0, PAGE);
#ifndef V3D_STAFETO_BREAK_DIRTY_DIES
               mark_lines(p, (size_t)k * PAGE, PAGE);
#endif
            }
            p->state[k] = PAGE_USED;
         }
         p->used_pages += pages;
         return true;
      }
   }
   return false;
}

static struct pool *
take_from_pools(struct session *s, uint32_t pages, uint32_t *first)
{
   for (int i = 0; i < V3DW_POOLS; i++) {
      struct pool *p = &s->pools[i];
      if (p->used && p->purpose == V3DW_PURPOSE_BUFFERS && pool_take(p, pages, first))
         return p;
   }
   return NULL;
}

static struct pool *
take_new_pool(struct session *s, uint32_t pages, uint32_t *first)
{
   unsigned count = 0;
   for (int i = 0; i < V3DW_POOLS; i++)
      count += s->pools[i].used;
   size_t bytes = (size_t)pages * PAGE;
   size_t usual = (size_t)POOL_FIRST << (count / 4);
   struct pool *p = NULL;
   if (bytes < usual)
      p = pool_add(s, V3DW_PURPOSE_BUFFERS, usual);
   if (!p)
      p = pool_add(s, V3DW_PURPOSE_BUFFERS, bytes);
   return p && pool_take(p, pages, first) ? p : NULL;
}

/* Finds room: in the pools, in pages that have become free, in a new pool,
 * in the room of empty pools, and at last after the jobs that hold freed
 * ranges. */
static struct pool *
take(struct session *s, uint32_t pages, uint32_t *first)
{
   struct pool *p = take_from_pools(s, pages, first);
   if (!p && reclaim(s))
      p = take_from_pools(s, pages, first);
   if (!p)
      p = take_new_pool(s, pages, first);
   while (!p && pool_drop_one(s))
      p = take_new_pool(s, pages, first);
   if (!p) {
      uint64_t last = 0;
      for (uint32_t i = 0; i < s->buffer_count; i++)
         if (s->buffers[i].used && s->buffers[i].freed && s->buffers[i].seq > last)
            last = s->buffers[i].seq;
      if (last && wait_locked(s, last, V3DW_NO_LIMIT) == 0 && reclaim(s)) {
         p = take_from_pools(s, pages, first);
         while (!p && pool_drop_one(s))
            p = take_new_pool(s, pages, first);
      }
   }
   return p;
}

static struct buffer *
buffer_of(struct session *s, uint32_t handle)
{
   if (handle == 0 || handle > s->buffer_count || !s->buffers[handle - 1].used ||
       s->buffers[handle - 1].freed)
      return NULL;
   return &s->buffers[handle - 1];
}

static uint32_t
buffer_address(const struct session *s, const struct buffer *b)
{
   return s->pools[b->pool].address + b->page * PAGE;
}

/* Before a job that names the buffer goes to the service: every line of it the
 * processor wrote goes to memory, whether the job reads or writes there. */
static void
ready_for_gpu(struct session *s, const struct buffer *b)
{
#ifndef V3D_STAFETO_BREAK_NO_CLEAN
   struct pool *p = &s->pools[b->pool];
   size_t at = (size_t)b->page * PAGE / V3D_STAFETO_LINE;
   const size_t end = (size_t)(b->page + b->pages) * PAGE / V3D_STAFETO_LINE;
   char *map = p->object.map;
#ifdef V3D_STAFETO_BREAK_CLEAN_WHOLE_BO
   s->transport.cache_clean(s->transport.ctx, map + at * V3D_STAFETO_LINE,
                            (end - at) * V3D_STAFETO_LINE);
#endif
   while (at < end) {
      if (!p->dirty[at / 64]) {
         at = (at / 64 + 1) * 64;
         continue;
      }
      if (!(p->dirty[at / 64] >> at % 64 & 1)) {
         at++;
         continue;
      }
      size_t from = at;
      for (; at < end && (p->dirty[at / 64] >> at % 64 & 1); at++)
         p->dirty[at / 64] &= ~(UINT64_C(1) << at % 64);
      s->transport.cache_clean(s->transport.ctx, map + from * V3D_STAFETO_LINE,
                               (at - from) * V3D_STAFETO_LINE);
   }
#endif
}

static int
create_bo(struct session *s, struct drm_v3d_create_bo *create)
{
   if (create->size == 0 || create->flags || create->size > V3DW_POOL_MAX)
      return fail(EINVAL);
   uint32_t pages = (create->size + PAGE - 1) / PAGE;
   uint32_t first;
   struct pool *p = take(s, pages, &first);
   if (!p)
      return fail(ENOMEM);
   /* The slot is chosen after `take`, which may let go of the lock. */
   uint32_t slot = 0;
   while (slot < s->buffer_count && s->buffers[slot].used)
      slot++;
   if (slot == s->buffer_count) {
      uint32_t count = s->buffer_count ? 2 * s->buffer_count : 64;
      struct buffer *buffers = realloc(s->buffers, count * sizeof(*buffers));
      if (!buffers) {
         memset(p->state + first, PAGE_OLD, pages);
         p->used_pages -= pages;
         return fail(ENOMEM);
      }
      memset(buffers + s->buffer_count, 0, (count - s->buffer_count) * sizeof(*buffers));
      s->buffers = buffers;
      s->buffer_count = count;
   }
   struct buffer *b = &s->buffers[slot];
   *b = (struct buffer){ .used = true, .pool = p - s->pools, .page = first, .pages = pages };
   create->handle = slot + 1;
   create->offset = buffer_address(s, b);
   return 0;
}

static int
close_bo(struct session *s, uint32_t handle)
{
   struct buffer *b = buffer_of(s, handle);
   if (!b)
      return fail(EINVAL);
   b->freed = true;
#ifdef V3D_STAFETO_BREAK_EARLY_REUSE
   b->seq = 0;
#endif
   if (done(s, b->seq))
      release(s, b);
   return 0;
}

static int
get_param(struct session *s, struct drm_v3d_get_param *gp)
{
   if (gp->param == DRM_V3D_PARAM_GLOBAL_RESET_COUNTER ||
       gp->param == DRM_V3D_PARAM_CONTEXT_RESET_COUNTER) {
      /* Both are the resets this session is guilty of, so the others see
       * none. A frame lost for want of overflow memory is none of them: the
       * pool added before the next job mends it, and a context need not be
       * built anew. A service that is gone is one more reset nobody is guilty
       * of. */
      refresh_state(s);
#ifdef V3D_STAFETO_BREAK_LOST_IS_GUILTY
      gp->value = s->resets;
#else
      gp->value = s->guilty;
#endif
      if (gp->param == DRM_V3D_PARAM_GLOBAL_RESET_COUNTER && s->dead)
         gp->value++;
      return 0;
   }
   uint8_t m[V3DW_MESSAGE], r[V3DW_MESSAGE];
   size_t len = v3dw_param(m, gp->param);
   int status = call(s, m, len, NULL, r);
   if (status != V3DW_OK)
      return fail(status < 0 ? ENODEV : EINVAL);
   gp->value = v3dw_get64(r + 8);
   return 0;
}

/* The binner takes memory from the overflow pools while it runs: when a
 * frame used half of it, there is another pool before the next job. */
static void
grow_overflow(struct session *s)
{
   if (s->dead || s->overflow_peak < s->overflow_size / 2)
      return;
#ifndef V3D_STAFETO_BREAK_REFUSAL_REPEATED
   if (s->overflow_refused && s->overflow_peak <= s->refused_peak &&
       s->lost == s->refused_lost)
      return;
#endif
   if (pool_add(s, V3DW_PURPOSE_OVERFLOW, OVERFLOW_STEP)) {
      s->overflow_size += OVERFLOW_STEP;
      s->overflow_refused = false;
   } else {
      s->overflow_refused = true;
      s->refused_peak = s->overflow_peak;
      s->refused_lost = s->lost;
   }
}

static int
submit_cl(struct session *s, struct drm_v3d_submit_cl *submit)
{
   if (submit->perfmon_id || (submit->flags & ~DRM_V3D_SUBMIT_CL_FLUSH_CACHE))
      return fail(EINVAL);
   grow_overflow(s);
   const uint32_t *handles = (const uint32_t *)(uintptr_t)submit->bo_handles;
   for (uint32_t i = 0; i < submit->bo_handle_count; i++) {
      struct buffer *b = buffer_of(s, handles[i]);
      if (b)
         ready_for_gpu(s, b);
   }
   /* Every clean has happened before the job goes. */
   s->transport.cache_barrier(s->transport.ctx);
   const struct v3dw_submit job = {
      .bcl_start = submit->bcl_start,
      .bcl_end = submit->bcl_end,
      .rcl_start = submit->rcl_start,
      .rcl_end = submit->rcl_end,
      .qma = submit->qma,
      .qms = submit->qms,
      .qts = submit->qts,
      .flags = submit->flags & DRM_V3D_SUBMIT_CL_FLUSH_CACHE ? V3DW_FLUSH_CACHE : 0,
   };
   uint8_t m[V3DW_MESSAGE], r[V3DW_MESSAGE];
   size_t len = v3dw_submit(m, &job);
   uint64_t seq;
   for (;;) {
      int status = call(s, m, len, NULL, r);
      if (status == V3DW_OK) {
         seq = v3dw_get64(r + 8);
         note_completed(s, v3dw_get64(r + 16));
         s->overflow_peak = v3dw_get64(r + 24);
#ifndef V3D_STAFETO_BREAK_LOST_UNREAD
         s->lost = v3dw_get32(r + 4);
#endif
         break;
      }
      if (status < 0) {
         service_gone(s);
         seq = s->last_seq + 1;
         break;
      }
#ifndef V3D_STAFETO_BREAK_FULL_REFUSED
      if (status == V3DW_FULL) {
         uint8_t w[V3DW_MESSAGE], wr[V3DW_MESSAGE];
         size_t wlen = v3dw_wait(w, V3DW_WAIT_ROOM, 0, V3DW_NO_LIMIT);
         mtx_unlock(&s->lock);
         int waited = call(s, w, wlen, NULL, wr);
         lock_session(s);
         if (waited == V3DW_OK)
            note_completed(s, v3dw_get64(wr + 8));
         else if (waited < 0)
            service_gone(s);
         continue;
      }
#endif
      return fail(EINVAL);
   }
   s->last_seq = seq;
   for (uint32_t i = 0; i < submit->bo_handle_count; i++) {
      struct buffer *b = buffer_of(s, handles[i]);
      if (b)
         b->seq = seq;
   }
   if (submit->out_sync && submit->out_sync <= SYNCOBJS)
      s->syncobjs[submit->out_sync - 1].seq = seq;
   return 0;
}

int
v3d_stafeto_ioctl(int fd, unsigned long request, void *arg)
{
   struct session *s = session_of(fd);
   if (!s)
      return fail(EBADF);
   lock_session(s);
   int result;
   switch (request) {
   case DRM_IOCTL_V3D_GET_PARAM:
      result = get_param(s, arg);
      break;
   case DRM_IOCTL_V3D_CREATE_BO:
      result = create_bo(s, arg);
      break;
   case DRM_IOCTL_GEM_CLOSE:
      result = close_bo(s, ((struct drm_gem_close *)arg)->handle);
      break;
   case DRM_IOCTL_V3D_GET_BO_OFFSET: {
      struct drm_v3d_get_bo_offset *get = arg;
      struct buffer *b = buffer_of(s, get->handle);
      result = b ? 0 : fail(EINVAL);
      if (b)
         get->offset = buffer_address(s, b);
      break;
   }
   case DRM_IOCTL_V3D_SUBMIT_CL:
      result = submit_cl(s, arg);
      break;
   case DRM_IOCTL_V3D_WAIT_BO: {
      struct drm_v3d_wait_bo *wait = arg;
      struct buffer *b = buffer_of(s, wait->handle);
      int error = b ? wait_locked(s, b->seq, wait->timeout_ns) : 0;
      result = error ? fail(error) : 0;
      break;
   }
   default:
      /* TFU, CSD, the CPU queue, performance counters, flink: the service
       * says so in PARAM or has nothing of the kind. */
      result = fail(EINVAL);
   }
   mtx_unlock(&s->lock);
   return result;
}

void *
v3d_stafeto_bo_map(int fd, uint32_t handle)
{
   struct session *s = session_of(fd);
   if (!s)
      return NULL;
   lock_session(s);
   struct buffer *b = buffer_of(s, handle);
   void *map = b ? pages_of(s, b, 0) : NULL;
   mtx_unlock(&s->lock);
   return map;
}

void
v3d_stafeto_buffer_refused(const char *name)
{
   static const char *const needed[] = { "CL", "tile_alloc", "TSDA", "spill" };
   for (unsigned i = 0; i < sizeof(needed) / sizeof(needed[0]); i++) {
      if (strcmp(name, needed[i]) == 0) {
         mesa_loge("v3d: out of memory for the graphics processor (a \"%s\" buffer); "
                   "the program cannot go on", name);
         abort();
      }
   }
}

static struct syncobj *
syncobj_of(struct session *s, uint32_t handle)
{
   if (!s || handle == 0 || handle > SYNCOBJS || !s->syncobjs[handle - 1].used)
      return NULL;
   return &s->syncobjs[handle - 1];
}

int
v3d_stafeto_syncobj_create(int fd, uint32_t flags, uint32_t *handle)
{
   struct session *s = session_of(fd);
   if (!s)
      return fail(EBADF);
   lock_session(s);
   int result = fail(ENOMEM);
   for (uint32_t i = 0; i < SYNCOBJS; i++) {
      if (!s->syncobjs[i].used) {
         /* Number 0 is completed: a new object is signalled. */
         s->syncobjs[i] = (struct syncobj){ .used = true };
         *handle = i + 1;
         result = 0;
         break;
      }
   }
   mtx_unlock(&s->lock);
   return result;
}

int
v3d_stafeto_syncobj_destroy(int fd, uint32_t handle)
{
   struct session *s = session_of(fd);
   if (!s)
      return fail(EBADF);
   lock_session(s);
   struct syncobj *o = syncobj_of(s, handle);
   if (o)
      o->used = false;
   mtx_unlock(&s->lock);
   return o ? 0 : fail(EINVAL);
}

uint64_t
v3d_stafeto_syncobj_seq(int fd, uint32_t handle)
{
   struct session *s = session_of(fd);
   if (!s)
      return 0;
   lock_session(s);
   struct syncobj *o = syncobj_of(s, handle);
   uint64_t seq = o ? o->seq : 0;
   mtx_unlock(&s->lock);
   return seq;
}

/* `deadline_ns` is a time of the monotonic clock, as libdrm takes it. The
 * result is 0 or a negated errno, as libdrm gives it. */
int
v3d_stafeto_syncobj_wait(int fd, uint32_t *handles, unsigned count,
                         int64_t deadline_ns, unsigned flags, uint32_t *first)
{
   struct session *s = session_of(fd);
   if (!s)
      return -EBADF;
   uint64_t seq = 0;
   for (unsigned i = 0; i < count; i++) {
      uint64_t one = v3d_stafeto_syncobj_seq(fd, handles[i]);
      seq = one > seq ? one : seq;
   }
   uint64_t timeout_ns = V3DW_NO_LIMIT;
   if (deadline_ns != INT64_MAX) {
      int64_t now = os_time_get_nano();
      timeout_ns = deadline_ns > now ? (uint64_t)(deadline_ns - now) : 0;
   }
   return v3d_stafeto_wait_seq(fd, seq, timeout_ns);
}

int
v3d_stafeto_syncobj_export(int fd, uint32_t handle, int *out_fd)
{
   return fail(ENOTSUP);
}

int
v3d_stafeto_syncobj_import(int fd, uint32_t handle, int in_fd)
{
   return fail(ENOTSUP);
}

int
v3d_stafeto_prime_to_handle(int fd, int prime_fd, uint32_t *handle)
{
   return fail(ENOTSUP);
}

int
v3d_stafeto_handle_to_prime(int fd, uint32_t handle, uint32_t flags, int *prime_fd)
{
   return fail(ENOTSUP);
}

int
v3d_stafeto_close(int fd)
{
   struct session *s = session_of(fd);
   if (!s)
      return fail(EBADF);
   /* The service drops the session and its pins when the program's channel
    * closes; the objects go after the POOL_DROPs. */
   lock_session(s);
   for (int i = 0; i < V3DW_POOLS; i++) {
      struct pool *p = &s->pools[i];
      if (!p->used)
         continue;
      uint8_t m[V3DW_MESSAGE], r[V3DW_MESSAGE];
      size_t len = v3dw_pool_drop(m, p->id);
      if (!s->dead && call(s, m, len, NULL, r) < 0)
         service_gone(s);
      pool_forget(s, p);
   }
   free(s->buffers);
   mtx_unlock(&s->lock);
   driDestroyOptionCache(&s->options);
   driDestroyOptionInfo(&s->options_info);
   mtx_lock(&sessions_lock);
   lock_session(s);
   memset((char *)s + offsetof(struct session, used), 0,
          sizeof(*s) - offsetof(struct session, used));
   mtx_unlock(&s->lock);
   mtx_unlock(&sessions_lock);
   return 0;
}

void
v3d_stafeto_counts_of(struct pipe_screen *screen, struct v3d_stafeto_counts *out)
{
   struct session *s = session_of(v3d_screen(screen)->fd);
   memset(out, 0, sizeof(*out));
   if (!s)
      return;
   lock_session(s);
   for (int i = 0; i < V3DW_POOLS; i++) {
      out->pools += s->pools[i].used;
      out->overflow_pools += s->pools[i].used && s->pools[i].purpose == V3DW_PURPOSE_OVERFLOW;
   }
   for (uint32_t i = 0; i < s->buffer_count; i++) {
      out->buffers += s->buffers[i].used && !s->buffers[i].freed;
      out->waiting_ranges += s->buffers[i].used && s->buffers[i].freed;
   }
   out->dead = s->dead;
   out->resets = s->resets;
   out->lost = s->lost;
   mtx_unlock(&s->lock);
}

static const driOptionDescription v3d_options[] = {
#include "v3d/driinfo_v3d.h"
};

static void
clean(void *ctx, void *start, size_t len)
{
   v3d_stafeto_cache_clean(start, len);
}

static void
clean_invalidate(void *ctx, void *start, size_t len)
{
   v3d_stafeto_cache_clean_invalidate(start, len);
}

static void
barrier(void *ctx)
{
   v3d_stafeto_cache_barrier();
}

struct pipe_screen *
v3d_stafeto_screen_create(const struct v3d_stafeto_transport *transport)
{
   call_once(&sessions_once, sessions_init);
   mtx_lock(&sessions_lock);
   struct session *s = NULL;
   for (int i = 0; i < SESSIONS && !s; i++)
      if (!sessions[i].used)
         s = &sessions[i];
   if (s) {
      lock_session(s);
      s->used = true;
      s->transport = *transport;
      if (!s->transport.cache_clean)
         s->transport.cache_clean = clean;
      if (!s->transport.cache_clean_invalidate)
         s->transport.cache_clean_invalidate = clean_invalidate;
      if (!s->transport.cache_barrier)
         s->transport.cache_barrier = barrier;
      s->dead_address = POOL_FIRST;
      mtx_unlock(&s->lock);
   }
   mtx_unlock(&sessions_lock);
   if (!s)
      return NULL;
   int fd = FD_BASE + (int)(s - sessions);
   driParseOptionInfo(&s->options_info, v3d_options,
                      sizeof(v3d_options) / sizeof(v3d_options[0]));

   uint8_t m[V3DW_MESSAGE], r[V3DW_MESSAGE];
   size_t len = v3dw_open(m, OVERFLOW_STEP);
   lock_session(s);
   bool ok = call(s, m, len, NULL, r) == V3DW_OK;
   if (ok) {
      s->id = v3dw_get32(r + 4);
      ok = pool_add(s, V3DW_PURPOSE_OVERFLOW, OVERFLOW_STEP) && !s->dead;
      s->overflow_size = OVERFLOW_STEP;
   }
   mtx_unlock(&s->lock);
   /* The driver is built for 4.2 and 7.1 and asks the service who the GPU
    * is; 7.1 alone is served. */
   struct pipe_screen *screen = NULL;
   if (ok) {
      const struct pipe_screen_config config = {
         .options = &s->options,
         .options_info = &s->options_info,
      };
      /* The screen's destroy, and its own failure, close the fd. */
      screen = v3d_screen_create(fd, &config, NULL);
      if (screen && v3d_screen(screen)->devinfo.ver != 71) {
         screen->destroy(screen);
         screen = NULL;
      }
      return screen;
   }
   v3d_stafeto_close(fd);
   return NULL;
}
