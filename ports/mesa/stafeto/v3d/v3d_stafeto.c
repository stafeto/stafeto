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
 * and its GPU do not see each other's caches. A submit cleans every range the
 * processor may have written in a buffer the job names, read or written: a
 * dirty line left in a render target would come down over the job's result. A
 * wait cleans and invalidates the buffer before the processor reads it. The
 * processor writes no line a running job writes (patch 0009), and no map is
 * persistent.
 *
 * When the service is gone every wait succeeds, submits are dropped, one
 * reset is reported and new buffers still come from the program's own memory,
 * so the program lives to see the reset and to open a display again. */
#include <errno.h>
#include <stdio.h>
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
   /* The pages the processor wrote and no clean has reached. A page keeps its
    * mark past the buffer that was there. */
   uint8_t *written;
   struct v3d_stafeto_object object;
};

struct buffer {
   bool used;
   bool freed; /* waits for `seq` before its pages have a new use */
   uint8_t pool;
   uint32_t page, pages;
   bool mapped;   /* the driver has its address and may write at any time */
   uint64_t seq;  /* the last job that named it */
   uint64_t seen; /* the job whose results the processor's caches know */
};

struct syncobj {
   bool used;
   uint64_t seq;
};

struct session {
   bool used;
   mtx_t lock;
   struct v3d_stafeto_transport transport;
   bool dead;
   uint32_t id;
   uint64_t last_seq, completed, overflow_peak;
   uint32_t resets;
   uint64_t overflow_size;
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

/* One request; the lock is held by the caller when `locked`. The result is
 * the status of the reply, or -1 when the service is gone. */
static int
call(struct session *s, const uint8_t *request, size_t len,
     const struct v3d_stafeto_object *object, uint8_t *reply)
{
   uint16_t method = request[0];
   int n = s->dead ? -1 : s->transport.call(s->transport.ctx, request, len, object,
                                            reply, V3DW_MESSAGE);
   if (n < 8 || (v3dw_get32(reply) == V3DW_OK && (size_t)n < v3dw_reply_len(method)))
      return -1;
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
ready_for_cpu(struct session *s, struct buffer *b)
{
#ifndef V3D_STAFETO_BREAK_NO_INVALIDATE
   if (b->seq > b->seen) {
      b->seen = b->seq;
      s->transport.cache_clean_invalidate(s->transport.ctx, pages_of(s, b, 0),
                                          (size_t)b->pages * PAGE);
   }
#endif
}

/* A fence tells of a job without naming its buffers, and a map the driver
 * already holds is read without another call (an unsynchronized map, as of a
 * pixel buffer after a fence): every buffer with an address whose jobs are
 * done is made ready. */
static void
results_ready(struct session *s)
{
#ifndef V3D_STAFETO_BREAK_FENCE_NO_INVALIDATE
   for (uint32_t i = 0; i < s->buffer_count; i++) {
      struct buffer *b = &s->buffers[i];
      if (b->used && b->mapped && done(s, b->seq))
         ready_for_cpu(s, b);
   }
#endif
}

static int
wait_locked(struct session *s, uint64_t seq, uint64_t timeout_ns)
{
   if (done(s, seq)) {
      results_ready(s);
      return 0;
   }
   uint8_t m[V3DW_MESSAGE], r[V3DW_MESSAGE];
   size_t len = v3dw_wait(m, V3DW_WAIT_NUMBER, seq, timeout_ns);
   mtx_unlock(&s->lock);
   int status = call(s, m, len, NULL, r);
   mtx_lock(&s->lock);
   if (status == V3DW_OK) {
      note_completed(s, v3dw_get64(r + 8));
      results_ready(s);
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
   mtx_lock(&s->lock);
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
   free(p->written);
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
   p->written = calloc(p->pages, 1);
   if (!p->state || !p->written ||
       !s->transport.object_create(s->transport.ctx, bytes, &p->object)) {
      free(p->state);
      free(p->written);
      memset(p, 0, sizeof(*p));
      return NULL;
   }
   /* The kernel zeroed the object through the caches: to memory with it
    * before the GPU sees the pool. */
   s->transport.cache_clean_invalidate(s->transport.ctx, p->object.map, bytes);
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
               p->written[k] = 1;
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

/* The two places where the caches of a buffer are seen to: before a job that
 * names it goes to the service, and after a wait (the driver's v3d_bo_map and
 * v3d_bo_wait, and any fence), before the processor touches it.
 *
 * The accesses of the driver to a mapped buffer that pass neither:
 * - maps with PIPE_MAP_UNSYNCHRONIZED (v3d_resource.c, both transfer paths)
 *   with no wait of any kind before them: the program asked for that, and may
 *   read old bytes (after a fence, results_ready covers them);
 * - writes after the submit of a job that names the buffer, while it runs:
 *   the uploaders (u_upload) append behind what the job reads, and the zero of
 *   an occlusion query's slot (v3d_query_pipe.c) lands in a line of its own;
 *   they pass with the next job that names the buffer;
 * - the dump of V3D_DEBUG=cl and clif (v3d_job.c), which reads before the
 *   submit;
 * - the overflow pools, which the processor never touches. */
static void
ready_for_gpu(struct session *s, const struct buffer *b)
{
#ifndef V3D_STAFETO_BREAK_NO_CLEAN
   struct pool *p = &s->pools[b->pool];
   uint8_t *written = p->written + b->page;
   if (b->mapped) {
      /* The marks stay: the driver writes through the same map again. */
      s->transport.cache_clean(s->transport.ctx, pages_of(s, b, 0),
                               (size_t)b->pages * PAGE);
      return;
   }
#ifndef V3D_STAFETO_BREAK_CLEAN_MAPPED_ONLY
   for (uint32_t i = 0; i < b->pages; i++) {
      if (!written[i])
         continue;
      uint32_t end = i;
      while (end < b->pages && written[end])
         written[end++] = 0;
      s->transport.cache_clean(s->transport.ctx, pages_of(s, b, i),
                               (size_t)(end - i) * PAGE);
      i = end - 1;
   }
#endif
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
       * none. A service that is gone is one more reset nobody is guilty of. */
      refresh_state(s);
      gp->value = s->resets;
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
   if (pool_add(s, V3DW_PURPOSE_OVERFLOW, OVERFLOW_STEP))
      s->overflow_size += OVERFLOW_STEP;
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
         mtx_lock(&s->lock);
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
   mtx_lock(&s->lock);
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
      /* The wait let go of the lock: look the buffer up again. */
      b = buffer_of(s, wait->handle);
      if (b && !error)
         ready_for_cpu(s, b);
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
   mtx_lock(&s->lock);
   struct buffer *b = buffer_of(s, handle);
   void *map = NULL;
   if (b) {
      /* The driver keeps the address for the buffer's life. */
      b->mapped = true;
      if (done(s, b->seq))
         ready_for_cpu(s, b);
      memset(s->pools[b->pool].written + b->page, 1, b->pages);
      map = pages_of(s, b, 0);
   }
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
   mtx_lock(&s->lock);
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
   mtx_lock(&s->lock);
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
   mtx_lock(&s->lock);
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
   mtx_lock(&s->lock);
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
   mtx_destroy(&s->lock);
   driDestroyOptionCache(&s->options);
   driDestroyOptionInfo(&s->options_info);
   mtx_lock(&sessions_lock);
   memset(s, 0, sizeof(*s));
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
   mtx_lock(&s->lock);
   for (int i = 0; i < V3DW_POOLS; i++) {
      out->pools += s->pools[i].used;
      out->overflow_pools += s->pools[i].used && s->pools[i].purpose == V3DW_PURPOSE_OVERFLOW;
   }
   for (uint32_t i = 0; i < s->buffer_count; i++) {
      out->buffers += s->buffers[i].used && !s->buffers[i].freed;
      out->waiting_ranges += s->buffers[i].used && s->buffers[i].freed;
   }
   out->dead = s->dead;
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
      s->used = true;
      s->transport = *transport;
      if (!s->transport.cache_clean)
         s->transport.cache_clean = clean;
      if (!s->transport.cache_clean_invalidate)
         s->transport.cache_clean_invalidate = clean_invalidate;
      s->dead_address = POOL_FIRST;
      mtx_init(&s->lock, mtx_plain);
   }
   mtx_unlock(&sessions_lock);
   if (!s)
      return NULL;
   int fd = FD_BASE + (int)(s - sessions);
   driParseOptionInfo(&s->options_info, v3d_options,
                      sizeof(v3d_options) / sizeof(v3d_options[0]));

   uint8_t m[V3DW_MESSAGE], r[V3DW_MESSAGE];
   size_t len = v3dw_open(m, OVERFLOW_STEP);
   mtx_lock(&s->lock);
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
