/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * The v3d driver over the lower layer and the stub service, on the host.
 * Each test runs in a process of its own. Run by
 * `python3 tools/build-mesa.py --v3d-test`.
 *
 *   v3d_stafeto_test SAMPLE [--update-sample] [NAME...] */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "cso_cache/cso_context.h"
#include "pipe/p_context.h"
#include "pipe/p_defines.h"
#include "pipe/p_screen.h"
#include "pipe/p_state.h"
#include "util/box.h"
#include "util/u_draw_quad.h"
#include "util/u_inlines.h"
#include "util/u_simple_shaders.h"
#include "util/u_upload_mgr.h"

#include "v3d/v3d_context.h"
#include "v3d/v3d_screen.h"

#include <stdatomic.h>

#include "c11/threads.h"
#include "stub.h"
#include "v3d_stafeto_cache.h"

static const char *sample_path;
static bool update_sample;

#define CHECK(condition)                                                     \
   do {                                                                      \
      if (!(condition)) {                                                    \
         fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);     \
         exit(1);                                                            \
      }                                                                      \
   } while (0)

/* A screen, a context and what a triangle needs. */
struct program {
   struct stub *stub;
   struct pipe_screen *screen;
   struct pipe_context *pipe;
   struct cso_context *cso;
   struct pipe_resource *target, *vertices;
   void *vs, *fs;
};

static struct pipe_resource *
texture(struct pipe_screen *screen, unsigned width, unsigned height)
{
   const struct pipe_resource template = {
      .target = PIPE_TEXTURE_2D,
      .format = PIPE_FORMAT_R8G8B8A8_UNORM,
      .width0 = width,
      .height0 = height,
      .depth0 = 1,
      .array_size = 1,
      .bind = PIPE_BIND_RENDER_TARGET,
   };
   return screen->resource_create(screen, &template);
}

static const float triangle[3][2][4] = {
   { { -0.5f, -0.5f, 0, 1 }, { 1, 0, 0, 1 } },
   { { 0.5f, -0.5f, 0, 1 }, { 0, 1, 0, 1 } },
   { { 0, 0.5f, 0, 1 }, { 0, 0, 1, 1 } },
};

static void
program_open(struct program *p, struct stub *stub)
{
   memset(p, 0, sizeof(*p));
   p->stub = stub;
   const struct v3d_stafeto_transport transport = stub_connect(stub);
   p->screen = v3d_stafeto_screen_create(&transport);
   CHECK(p->screen);
   p->pipe = p->screen->context_create(p->screen, NULL, 0);
   CHECK(p->pipe);
   p->cso = cso_create_context(p->pipe, 0);
   p->target = texture(p->screen, 64, 64);
   CHECK(p->target);

   p->vertices = pipe_buffer_create(p->screen, PIPE_BIND_VERTEX_BUFFER,
                                    PIPE_USAGE_DEFAULT, sizeof(triangle));
   CHECK(p->vertices);
   pipe_buffer_write(p->pipe, p->vertices, 0, sizeof(triangle), triangle);

   const enum tgsi_semantic names[] = { TGSI_SEMANTIC_POSITION, TGSI_SEMANTIC_COLOR };
   const unsigned indexes[] = { 0, 0 };
   p->vs = util_make_vertex_passthrough_shader(p->pipe, 2, names, indexes, false);
   p->fs = util_make_fragment_passthrough_shader(p->pipe, TGSI_SEMANTIC_COLOR,
                                                 TGSI_INTERPOLATE_PERSPECTIVE, true);

   struct pipe_framebuffer_state fb = { .width = 64, .height = 64, .nr_cbufs = 1 };
   fb.cbufs[0].format = PIPE_FORMAT_R8G8B8A8_UNORM;
   fb.cbufs[0].texture = p->target;
   const struct pipe_blend_state blend = { .rt[0].colormask = PIPE_MASK_RGBA };
   const struct pipe_depth_stencil_alpha_state dsa = { 0 };
   const struct pipe_rasterizer_state rasterizer = {
      .half_pixel_center = 1, .bottom_edge_rule = 1,
      .depth_clip_near = 1, .depth_clip_far = 1,
   };
   const struct pipe_viewport_state viewport = {
      .scale = { 32, 32, 0.5f }, .translate = { 32, 32, 0.5f },
      .swizzle_x = PIPE_VIEWPORT_SWIZZLE_POSITIVE_X,
      .swizzle_y = PIPE_VIEWPORT_SWIZZLE_POSITIVE_Y,
      .swizzle_z = PIPE_VIEWPORT_SWIZZLE_POSITIVE_Z,
      .swizzle_w = PIPE_VIEWPORT_SWIZZLE_POSITIVE_W,
   };
   struct cso_velems_state elements = { .count = 2 };
   for (unsigned i = 0; i < 2; i++) {
      elements.velems[i].src_offset = i * 16;
      elements.velems[i].src_stride = 32;
      elements.velems[i].src_format = PIPE_FORMAT_R32G32B32A32_FLOAT;
   }
   cso_set_framebuffer(p->cso, &fb);
   cso_set_blend(p->cso, &blend);
   cso_set_depth_stencil_alpha(p->cso, &dsa);
   cso_set_rasterizer(p->cso, &rasterizer);
   cso_set_viewport(p->cso, &viewport);
   cso_set_sample_mask(p->cso, ~0);
   cso_set_vertex_elements(p->cso, &elements);
   cso_set_vertex_shader_handle(p->cso, p->vs);
   cso_set_fragment_shader_handle(p->cso, p->fs);
}

/* A cleared frame with one triangle, sent; the fence of it. */
static struct pipe_fence_handle *
draw_at(struct program *p, unsigned offset)
{
   const union pipe_color_union black = { { 0, 0, 0, 1 } };
   p->pipe->clear(p->pipe, PIPE_CLEAR_COLOR0, ~0, 0, NULL, &black, 0, 0);
   util_draw_vertex_buffer(p->pipe, p->cso, p->vertices, offset,
                           MESA_PRIM_TRIANGLES, 3, 2);
   struct pipe_fence_handle *fence = NULL;
   p->pipe->flush(p->pipe, &fence, 0);
   CHECK(fence);
   return fence;
}

static struct pipe_fence_handle *
draw(struct program *p)
{
   return draw_at(p, 0);
}

static bool
finish(struct program *p, struct pipe_fence_handle **fence, uint64_t timeout_ns)
{
   bool ok = p->screen->fence_finish(p->screen, NULL, *fence, timeout_ns);
   if (ok)
      p->screen->fence_reference(p->screen, fence, NULL);
   return ok;
}

static void
program_close(struct program *p)
{
   const struct stub_counts counts = stub_counts_of(p->stub);
   printf("  bytes cleaned for a job: last %zu, most %zu\n", counts.job_cleaned,
          counts.most_cleaned);
   cso_destroy_context(p->cso);
   p->pipe->delete_vs_state(p->pipe, p->vs);
   p->pipe->delete_fs_state(p->pipe, p->fs);
   pipe_resource_reference(&p->vertices, NULL);
   pipe_resource_reference(&p->target, NULL);
   p->pipe->destroy(p->pipe);
   p->screen->destroy(p->screen);
}

static char *
read_file(const char *path)
{
   FILE *f = fopen(path, "rb");
   if (!f)
      return NULL;
   fseek(f, 0, SEEK_END);
   long size = ftell(f);
   rewind(f);
   char *text = calloc(1, size + 1);
   CHECK(fread(text, 1, size, f) == (size_t)size);
   fclose(f);
   return text;
}

/* The command lists of one triangle, as Mesa's clif decodes the buffers of
 * the job, and the bounds in the message against those of the dump. The
 * driver writes the dump to the log, which MESA_LOG_FILE names. */
static void
test_triangle_clif(void)
{
   char path[] = "/tmp/v3d-stafeto-clif-XXXXXX";
   int fd = mkstemp(path);
   CHECK(fd >= 0);
   close(fd);
   setenv("V3D_DEBUG", "clif", 1);
   setenv("MESA_LOG", "file", 1);
   setenv("MESA_LOG_FILE", path, 1);

   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   struct pipe_fence_handle *fence = draw(&p);
   CHECK(finish(&p, &fence, OS_TIMEOUT_INFINITE));
   CHECK(stub_counts_of(stub).submits == 1);
   CHECK(stub_counts_of(stub).bad_requests == 0);
   const struct v3dw_submit job = stub_last_job(stub, 0);
   CHECK(job.bcl_end > job.bcl_start && job.qms > 0);
   program_close(&p);

   char *dump = read_file(path);
   CHECK(dump && *dump);
   unlink(path);
   /* Without the log's prefix of every line. */
   const char prefix[] = "MESA: info: ";
   for (char *at = dump; (at = strstr(at, prefix));)
      memmove(at, at + strlen(prefix), strlen(at + strlen(prefix)) + 1);
   const char *bin = strstr(dump, "@add_bin 0");
   const char *render = strstr(dump, "@add_render 0");
   CHECK(bin && render);
   if (update_sample) {
      FILE *f = fopen(sample_path, "wb");
      CHECK(f && fputs(dump, f) >= 0 && fclose(f) == 0);
      return;
   }
   char *sample = read_file(sample_path);
   CHECK(sample);
   if (strcmp(sample, dump) != 0) {
      char other[1024];
      snprintf(other, sizeof(other), "%s.got", sample_path);
      FILE *f = fopen(other, "wb");
      if (f) {
         fputs(dump, f);
         fclose(f);
      }
      fprintf(stderr, "the command lists differ from the sample; got: %s\n", other);
      exit(1);
   }
   free(sample);
   free(dump);
}

static void
test_full_queue_waits(void)
{
   struct stub *stub = stub_new();
   stub_set_depth(stub, 2);
   struct program p;
   program_open(&p, stub);
   struct pipe_fence_handle *fence = NULL;
   for (int i = 0; i < 10; i++) {
      p.screen->fence_reference(p.screen, &fence, NULL);
      fence = draw(&p);
   }
   CHECK(stub_counts_of(stub).submits == 10);
   CHECK(stub_counts_of(stub).fulls > 0);
   CHECK(finish(&p, &fence, OS_TIMEOUT_INFINITE));
   program_close(&p);
}

static void
test_wait_with_a_time_limit(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   struct pipe_fence_handle *fence = draw(&p);
   CHECK(!finish(&p, &fence, 0));
   /* The buffer of the target is busy for the driver, which asks with no
    * time: an answer, and the program goes on. */
   CHECK(!v3d_bo_wait(v3d_resource(p.target)->bo, 0, NULL));
   CHECK(finish(&p, &fence, OS_TIMEOUT_INFINITE));
   CHECK(v3d_bo_wait(v3d_resource(p.target)->bo, 0, NULL));
   program_close(&p);
}

static void
test_reset_waits_complete(void)
{
   struct stub *stub = stub_new();
   struct program guilty, other;
   program_open(&guilty, stub);
   program_open(&other, stub);
   CHECK(guilty.pipe->get_device_reset_status(guilty.pipe) == PIPE_NO_RESET);
   stub_hang(stub, 0);
   struct pipe_fence_handle *a = draw(&guilty);
   struct pipe_fence_handle *b = draw(&other);
   CHECK(finish(&guilty, &a, OS_TIMEOUT_INFINITE));
   CHECK(finish(&other, &b, OS_TIMEOUT_INFINITE));
   CHECK(guilty.pipe->get_device_reset_status(guilty.pipe) == PIPE_GUILTY_CONTEXT_RESET);
   CHECK(guilty.pipe->get_device_reset_status(guilty.pipe) == PIPE_NO_RESET);
   CHECK(other.pipe->get_device_reset_status(other.pipe) == PIPE_NO_RESET);
   /* The session goes on. */
   a = draw(&guilty);
   CHECK(finish(&guilty, &a, OS_TIMEOUT_INFINITE));
   program_close(&guilty);
   program_close(&other);
}

static unsigned
waiting_ranges(const struct program *p)
{
   struct v3d_stafeto_counts counts;
   v3d_stafeto_counts_of(p->screen, &counts);
   return counts.waiting_ranges;
}

/* A range a dropped job named has no new use until the service says the
 * processor let go of it. */
static void
test_reset_keeps_ranges(void)
{
   struct stub *stub = stub_new();
   stub_auto_reset(stub, false);
   struct program p;
   program_open(&p, stub);
   struct v3d_screen *screen = v3d_screen(p.screen);
   stub_hang(stub, 0);
   struct pipe_fence_handle *fence = draw(&p);
   struct v3d_bo *bo = v3d_resource(p.target)->bo;
   const uint32_t address = bo->offset, size = bo->size;
   /* Give the target up, past the driver's cache of freed buffers. */
   bo->private = false;
   const struct pipe_framebuffer_state none = { 0 };
   cso_set_framebuffer(p.cso, &none);
   pipe_resource_reference(&p.target, NULL);
   CHECK(waiting_ranges(&p) == 1);

   stub_reset_begin(stub, 0);
   struct v3d_bo *during = v3d_bo_alloc(screen, size, "during");
   CHECK(during && during->offset != address);
   CHECK(!finish(&p, &fence, 1000));

   stub_reset_end(stub, 0);
   CHECK(finish(&p, &fence, OS_TIMEOUT_INFINITE));
   /* Fill the pool until the room of the old range is asked for. */
   struct v3d_bo *after = v3d_bo_alloc(screen, size, "after");
   CHECK(after);
   struct v3d_bo *filler = v3d_bo_alloc(screen, 4u << 20, "filler");
   CHECK(filler);
   bool again = after->offset == address;
   for (int i = 0; i < 2000 && !again; i++) {
      struct v3d_bo *more = v3d_bo_alloc(screen, size, "more");
      CHECK(more);
      again = more->offset == address;
   }
   CHECK(again);
   CHECK(waiting_ranges(&p) == 0);
}

/* True when every page of the range is mapped. */
static bool
mapped(void *start, size_t size)
{
   return msync(start, size, MS_ASYNC) == 0;
}

static void
test_pool_stays_mapped(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   struct v3d_screen *screen = v3d_screen(p.screen);
   /* munmap takes whole pages of the host (16 KiB on macOS): bring the next
    * buffer to a boundary of 64 KiB. */
   struct v3d_bo *fill = v3d_bo_alloc(screen, 4096, "fill");
   while ((fill->offset + fill->size) % 65536)
      fill = v3d_bo_alloc(screen, 4096, "fill");
   struct v3d_bo *a = v3d_bo_alloc(screen, 65536, "a");
   struct v3d_bo *b = v3d_bo_alloc(screen, 65536, "b");
   struct v3d_bo *c = v3d_bo_alloc(screen, 65536, "c");
   char *pa = v3d_bo_map(a), *pb = v3d_bo_map(b), *pc = v3d_bo_map(c);
   CHECK(pb == pa + 65536 && pc == pb + 65536);
   CHECK((uintptr_t)pa % 65536 == 0);
   b->private = false; /* past the driver's cache */
   v3d_bo_unreference(&b);
   CHECK(mapped(pa, 3 * 65536));
   pb[0] = 1;
   pc[0] = 1;
   /* The freed range comes back zeroed, as the kernel's buffers do. */
   b = v3d_bo_alloc(screen, 65536, "b_again");
   CHECK(v3d_bo_map(b) == pb && pb[0] == 0 && pc[0] == 1);
   v3d_bo_unreference(&a);
   v3d_bo_unreference(&b);
   v3d_bo_unreference(&c);
   program_close(&p);
}

static unsigned
overflow_pools(const struct program *p)
{
   struct v3d_stafeto_counts counts;
   v3d_stafeto_counts_of(p->screen, &counts);
   return counts.overflow_pools;
}

static void
test_overflow_grows(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   CHECK(overflow_pools(&p) == 1);
   stub_set_overflow_peak(stub, 0, 3u << 20);
   struct pipe_fence_handle *fence = draw(&p);
   CHECK(finish(&p, &fence, OS_TIMEOUT_INFINITE));
   /* The peak is known from the reply; the pool comes before the next job. */
   CHECK(overflow_pools(&p) == 1);
   fence = draw(&p);
   CHECK(finish(&p, &fence, OS_TIMEOUT_INFINITE));
   CHECK(overflow_pools(&p) == 2);
   fence = draw(&p);
   CHECK(finish(&p, &fence, OS_TIMEOUT_INFINITE));
   CHECK(overflow_pools(&p) == 2);
   program_close(&p);
}

static void
test_dead_service(void)
{
   struct stub *stub = stub_new();
   stub_set_depth(stub, 1);
   struct program p;
   program_open(&p, stub);
   stub_hang(stub, 0);
   struct pipe_fence_handle *fence = draw(&p);
   stub_kill(stub);
   CHECK(finish(&p, &fence, OS_TIMEOUT_INFINITE));
   CHECK(v3d_bo_wait(v3d_resource(p.target)->bo, OS_TIMEOUT_INFINITE, NULL));
   CHECK(p.pipe->get_device_reset_status(p.pipe) == PIPE_INNOCENT_CONTEXT_RESET);
   CHECK(p.pipe->get_device_reset_status(p.pipe) == PIPE_NO_RESET);
   for (int i = 0; i < 3; i++) {
      fence = draw(&p);
      CHECK(finish(&p, &fence, OS_TIMEOUT_INFINITE));
   }
   /* New memory is still the program's own. */
   struct pipe_resource *more = texture(p.screen, 2048, 2048);
   CHECK(more);
   CHECK(v3d_bo_map(v3d_resource(more)->bo));
   pipe_resource_reference(&more, NULL);
   program_close(&p);
}

static void
refused(bool by_service)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   struct pipe_fence_handle *fence = draw(&p);
   CHECK(finish(&p, &fence, OS_TIMEOUT_INFINITE));
   if (by_service)
      stub_refuse_pools(stub, true);
   else
      stub_set_quota(stub, 0);
   /* The texture is refused, and the program goes on drawing. */
   CHECK(texture(p.screen, 4096, 4096) == NULL);
   fence = draw(&p);
   CHECK(finish(&p, &fence, OS_TIMEOUT_INFINITE));
   CHECK(stub_counts_of(stub).bad_requests == 0);
   program_close(&p);
}

static void test_quota_used_up(void) { refused(false); }
static void test_pool_refused(void) { refused(true); }

/* The driver cannot go on without a command list: the program ends by
 * abort, with the line of v3d_stafeto_buffer_refused on the log. */
static void
test_command_list_refused(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   stub_set_quota(stub, 0);
   pid_t child = fork();
   CHECK(child >= 0);
   if (child == 0) {
      for (;;)
         CHECK(v3d_bo_alloc(v3d_screen(p.screen), 1u << 20, "CL"));
   }
   int status = 0;
   CHECK(waitpid(child, &status, 0) == child);
   CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
}

/* A buffer past the driver's cache of freed ones: its range goes back. */
static void
forget(struct pipe_resource **resource)
{
   v3d_resource(*resource)->bo->private = false;
   pipe_resource_reference(resource, NULL);
}

static void
draw_and_finish(struct program *p)
{
   struct pipe_fence_handle *fence = draw(p);
   CHECK(finish(p, &fence, OS_TIMEOUT_INFINITE));
}

static void
set_target(struct program *p, struct pipe_resource *target)
{
   struct pipe_framebuffer_state fb = { .width = 64, .height = 64, .nr_cbufs = 1 };
   fb.cbufs[0].format = PIPE_FORMAT_R8G8B8A8_UNORM;
   fb.cbufs[0].texture = target;
   cso_set_framebuffer(p->cso, &fb);
}

/* Everything the processor wrote is in memory when a job goes: the pools as
 * the kernel zeroed them, the lists, the shaders and the vertices. */
static void
test_caches_before_the_job(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   CHECK(!p.screen->caps.buffer_map_persistent_coherent);
   draw_and_finish(&p);
   draw_and_finish(&p);
   CHECK(stub_counts_of(stub).dirty_at_submit == 0);
   CHECK(stub_counts_of(stub).clobbered == 0);
   const struct v3dw_submit job = stub_last_job(stub, 0);
   const uint8_t *list = stub_memory(stub, 0, job.rcl_start);
   bool any = false;
   for (uint32_t i = 0; i < job.rcl_end - job.rcl_start; i++)
      any |= list[i] != 0 && list[i] != 0xaa;
   CHECK(any);
   program_close(&p);
   /* The real maintenance runs where the test does. */
   static char bytes[200];
   v3d_stafeto_cache_clean(bytes + 1, sizeof(bytes) - 1);
   v3d_stafeto_cache_clean_invalidate(bytes, sizeof(bytes));
}

/* A buffer the processor wrote is freed, and its range comes back as a render
 * target the processor never writes: the dirty lines go before the job. */
static void
test_reused_range_is_cleaned(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   draw_and_finish(&p);
   struct pipe_resource *probe = texture(p.screen, 64, 64);
   const uint32_t size = v3d_resource(probe)->bo->size;
   forget(&probe);
   static uint8_t bytes[1 << 20];
   CHECK(size <= sizeof(bytes));
   memset(bytes, 0x55, sizeof(bytes));
   struct pipe_resource *first = pipe_buffer_create(p.screen, PIPE_BIND_VERTEX_BUFFER,
                                                    PIPE_USAGE_DEFAULT, size);
   pipe_buffer_write(p.pipe, first, 0, size, bytes);
   const uint32_t address = v3d_resource(first)->bo->offset;
   /* A job reads it, so memory holds it; then written again, and not sent. */
   struct pipe_resource *vertices = p.vertices;
   p.vertices = first;
   draw_and_finish(&p);
   p.vertices = vertices;
   /* Another buffer bound: the context lets go of this one. */
   draw_and_finish(&p);
   CHECK(stub_memory(stub, 0, address)[0] == 0x55);
   memset(bytes, 0x66, sizeof(bytes));
   /* Not the whole of it, which would take a new buffer. */
   pipe_buffer_write(p.pipe, first, 64, size - 64, bytes);
   CHECK(v3d_resource(first)->bo->offset == address);
   forget(&first);
   struct pipe_resource *second = texture(p.screen, 64, 64);
   CHECK(v3d_resource(second)->bo->offset == address);
   set_target(&p, second);
   draw_and_finish(&p);
   CHECK(stub_counts_of(stub).dirty_at_submit == 0);
   for (uint32_t i = 0; i < 4096; i++)
      CHECK(stub_memory(stub, 0, address)[i] == 0);
   set_target(&p, p.target);
   pipe_resource_reference(&second, NULL);
   program_close(&p);
}

/* The first four bytes of the target, as the program reads them back. */
static uint32_t
read_pixel(struct program *p, unsigned side)
{
   struct pipe_transfer *transfer;
   const uint8_t *map = pipe_texture_map(p->pipe, p->target, 0, 0, PIPE_MAP_READ,
                                         0, 0, side, side, &transfer);
   CHECK(map);
   uint32_t pixel;
   memcpy(&pixel, map, sizeof(pixel));
   pipe_texture_unmap(p->pipe, transfer);
   return pixel;
}

/* What a job wrote is what the processor reads after the wait, though it had
 * the buffer in its cache before: whole tiles, one pixel, and a buffer read
 * through an unsynchronized map after a fence. */
static void
test_results_are_read_back(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   const uint32_t target = v3d_resource(p.target)->bo->offset;
   draw_and_finish(&p);
   for (unsigned side = 1; side <= 64; side *= 64) {
      const uint32_t before = read_pixel(&p, side), pattern = before + 0x01010101;
      stub_gpu_write(stub, 0, target, &pattern, sizeof(pattern));
      CHECK(read_pixel(&p, side) == pattern);
   }

   struct pipe_resource *buffer = pipe_buffer_create(p.screen, PIPE_BIND_STREAM_OUTPUT,
                                                     PIPE_USAGE_DEFAULT, 256);
   struct pipe_transfer *transfer;
   const uint32_t *map = pipe_buffer_map(p.pipe, buffer, PIPE_MAP_READ, &transfer);
   CHECK(map);
   pipe_buffer_unmap(p.pipe, transfer);
   const uint32_t later = 0x08070605;
   stub_gpu_write(stub, 0, v3d_resource(buffer)->bo->offset, &later, sizeof(later));
   draw_and_finish(&p);
   map = pipe_buffer_map(p.pipe, buffer, PIPE_MAP_READ | PIPE_MAP_UNSYNCHRONIZED, &transfer);
   CHECK(map[0] == later);
   pipe_buffer_unmap(p.pipe, transfer);
   CHECK(stub_counts_of(stub).clobbered == 0);
   pipe_resource_reference(&buffer, NULL);
   program_close(&p);
}

/* What the processor wrote through the driver's own uploader, which stays
 * mapped, is in memory when the job that reads it goes. */
static void
test_uploads_are_seen(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   draw_and_finish(&p);
   struct v3d_context *v3d = v3d_context(p.pipe);
   for (unsigned round = 0; round < 2; round++) {
      struct pipe_resource *buffer = NULL;
      unsigned offset;
      u_upload_data_ref(v3d->uploader, 0, sizeof(triangle), 64, triangle, &offset, &buffer);
      struct pipe_resource *vertices = p.vertices;
      p.vertices = NULL;
      pipe_resource_reference(&p.vertices, buffer);
      struct pipe_fence_handle *fence = draw_at(&p, offset);
      CHECK(finish(&p, &fence, OS_TIMEOUT_INFINITE));
      CHECK(memcmp(stub_memory(stub, 0, v3d_resource(buffer)->bo->offset + offset),
                   triangle, sizeof(triangle)) == 0);
      CHECK(stub_counts_of(stub).dirty_at_submit == 0);
      pipe_resource_reference(&p.vertices, NULL);
      p.vertices = vertices;
      pipe_resource_reference(&buffer, NULL);
   }
   program_close(&p);
}

/* A texture upload into tiles, whole and in part, reaches memory. */
static void
test_tiled_stores_are_seen(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   draw_and_finish(&p);
   static uint32_t pixels[64 * 64];
   const unsigned sides[] = { 64, 3 };
   for (unsigned i = 0; i < 2; i++) {
      for (unsigned k = 0; k < 64 * 64; k++)
         pixels[k] = 0x10203040 + i;
      struct pipe_box box;
      u_box_2d(0, 0, sides[i], sides[i], &box);
      p.pipe->texture_subdata(p.pipe, p.target, 0, PIPE_MAP_WRITE, &box, pixels,
                              64 * 4, 0);
      draw_and_finish(&p);
      CHECK(stub_counts_of(stub).dirty_at_submit == 0);
      CHECK(memcmp(stub_memory(stub, 0, v3d_resource(p.target)->bo->offset),
                   pixels, 4) == 0);
   }
   CHECK(stub_counts_of(stub).clobbered == 0);
   program_close(&p);
}

/* A submit cleans what was written since the last one: a large buffer costs
 * once. */
static void
test_a_job_cleans_ranges(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   const unsigned size = 1 << 20;
   uint8_t *bytes = calloc(1, size);
   memcpy(bytes, triangle, sizeof(triangle));
   struct pipe_resource *large = pipe_buffer_create(p.screen, PIPE_BIND_VERTEX_BUFFER,
                                                    PIPE_USAGE_DEFAULT, size);
   pipe_buffer_write(p.pipe, large, 0, size, bytes);
   struct pipe_resource *vertices = p.vertices;
   p.vertices = large;
   draw_and_finish(&p);
   CHECK(stub_counts_of(stub).job_cleaned >= size);
   draw_and_finish(&p);
   const size_t again = stub_counts_of(stub).job_cleaned;
   CHECK(again > 0 && again < 16 * 1024);
   pipe_buffer_write(p.pipe, large, 4096, 100, bytes);
   draw_and_finish(&p);
   CHECK(stub_counts_of(stub).job_cleaned <= again + 4 * V3D_STAFETO_LINE);
   p.vertices = vertices;
   pipe_resource_reference(&large, NULL);
   free(bytes);
   program_close(&p);
}

/* A query begun again takes the next slot of its buffer, and the processor
 * zeroes it while the job of the first round may still count into the slot
 * before: the two have lines of their own. The primitive counters have theirs
 * in the uploader's buffer. */
static void
test_query_counts_survive(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   struct v3d_context *v3d = v3d_context(p.pipe);
   struct pipe_query *q = p.pipe->create_query(p.pipe, PIPE_QUERY_OCCLUSION_COUNTER, 0);
   CHECK(p.pipe->begin_query(p.pipe, q));
   const uint32_t first = v3d->current_oq->offset + v3d->current_oq_offset;
   struct pipe_fence_handle *fence = draw(&p);
   CHECK(p.pipe->end_query(p.pipe, q));
   CHECK(p.pipe->begin_query(p.pipe, q));
   const uint32_t second = v3d->current_oq->offset + v3d->current_oq_offset;
   CHECK(first / V3D_STAFETO_LINE != second / V3D_STAFETO_LINE);
   const uint32_t before = 99, count = 1234;
   stub_gpu_write(stub, 0, first, &before, sizeof(before));
   p.screen->fence_reference(p.screen, &fence, NULL);
   fence = draw(&p);
   stub_gpu_write(stub, 0, second, &count, sizeof(count));
   CHECK(finish(&p, &fence, OS_TIMEOUT_INFINITE));
   CHECK(p.pipe->end_query(p.pipe, q));
   union pipe_query_result result = { 0 };
   CHECK(p.pipe->get_query_result(p.pipe, q, true, &result));
   CHECK(result.u64 == count);
   CHECK(stub_counts_of(stub).clobbered == 0);
   p.pipe->destroy_query(p.pipe, q);

   v3d_ensure_prim_counts_allocated(v3d);
   struct pipe_resource *next = NULL;
   unsigned offset;
   const uint32_t word = 0;
   u_upload_data_ref(v3d->uploader, 0, sizeof(word), 4, &word, &offset, &next);
   CHECK(v3d->prim_counts_offset % V3D_STAFETO_LINE == 0);
   CHECK(next != v3d->prim_counts || offset >= v3d->prim_counts_offset + V3D_STAFETO_LINE);
   pipe_resource_reference(&next, NULL);
   program_close(&p);
}

static atomic_bool stop_writing;

static int
writes_while_screens_come_and_go(void *unused)
{
   static char bytes[64];
   while (!atomic_load(&stop_writing))
      v3d_stafeto_wrote(bytes, sizeof(bytes));
   return 0;
}

/* A thread tells of its writes (the caches of no pool) while another's
 * screens are made and destroyed. */
static void
test_screens_come_and_go(void)
{
   thrd_t thread;
   CHECK(thrd_create(&thread, writes_while_screens_come_and_go, NULL) == thrd_success);
   for (unsigned i = 0; i < 100; i++) {
      struct stub *stub = stub_new();
      struct program p;
      program_open(&p, stub);
      program_close(&p);
      stub_delete(stub);
   }
   atomic_store(&stop_writing, true);
   CHECK(thrd_join(thread, NULL) == thrd_success);
}

static unsigned
invalidations_since(struct stub *stub, unsigned before)
{
   return stub_counts_of(stub).invalidations - before;
}

/* A write map of a buffer no job has written needs nothing read anew; one a
 * job wrote does, until the buffer is replaced. A copy of part of a tile
 * reads each line anew once. */
static void
test_only_what_the_gpu_wrote_is_read_anew(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   draw_and_finish(&p);
   static uint8_t bytes[1 << 20];
   struct pipe_resource *buffer = pipe_buffer_create(p.screen, PIPE_BIND_VERTEX_BUFFER,
                                                     PIPE_USAGE_DEFAULT, sizeof(bytes));
   unsigned before = stub_counts_of(stub).invalidations;
   pipe_buffer_write(p.pipe, buffer, 0, 64, bytes);
   CHECK(invalidations_since(stub, before) == 0);
   v3d_resource(buffer)->gpu_written = true;
   pipe_buffer_write(p.pipe, buffer, 0, 64, bytes);
   CHECK(invalidations_since(stub, before) == 1);
   /* The whole of it: a new buffer, which no job has written. */
   before = stub_counts_of(stub).invalidations;
   pipe_buffer_write(p.pipe, buffer, 0, sizeof(bytes), bytes);
   CHECK(!v3d_resource(buffer)->gpu_written);
   CHECK(invalidations_since(stub, before) == 0);

   static uint32_t pixels[3 * 3];
   struct pipe_box box;
   u_box_2d(0, 0, 3, 3, &box);
   before = stub_counts_of(stub).invalidations;
   p.pipe->texture_subdata(p.pipe, p.target, 0, PIPE_MAP_WRITE, &box, pixels, 12, 0);
   CHECK(invalidations_since(stub, before) == 1);
   before = stub_counts_of(stub).invalidations;
   read_pixel(&p, 1);
   CHECK(invalidations_since(stub, before) == 1);
   pipe_resource_reference(&buffer, NULL);
   program_close(&p);
}

/* A service that says the processor is out of use is a service that is gone:
 * the waits end, the program goes on, one reset nobody is guilty of. */
static void
test_device_error_is_a_dead_service(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   draw_and_finish(&p);
   stub_out_of_use(stub);
   draw_and_finish(&p);
   struct v3d_stafeto_counts counts;
   v3d_stafeto_counts_of(p.screen, &counts);
   CHECK(counts.dead);
   CHECK(p.pipe->get_device_reset_status(p.pipe) != PIPE_NO_RESET);
   /* A buffer the driver cannot go without is still to be had. */
   struct pipe_resource *large = texture(p.screen, 1024, 1024);
   CHECK(large);
   pipe_resource_reference(&large, NULL);
   program_close(&p);
}

/* A reply whose values the protocol refuses ends the service too. */
static void
test_spoiled_replies_end_the_service(void)
{
   for (unsigned method = V3DW_OPEN; method <= V3DW_SUBMIT; method++) {
      if (method != V3DW_OPEN && method != V3DW_POOL_ADD && method != V3DW_SUBMIT)
         continue;
      struct stub *stub = stub_new();
      stub_spoil_replies(stub, method);
      if (method == V3DW_OPEN) {
         const struct v3d_stafeto_transport transport = stub_connect(stub);
         CHECK(!v3d_stafeto_screen_create(&transport));
         stub_delete(stub);
         continue;
      }
      if (method == V3DW_POOL_ADD) {
         /* The first pool is the overflow pool of the screen. */
         const struct v3d_stafeto_transport transport = stub_connect(stub);
         CHECK(!v3d_stafeto_screen_create(&transport));
         stub_delete(stub);
         continue;
      }
      struct program p;
      program_open(&p, stub);
      draw_and_finish(&p);
      struct v3d_stafeto_counts counts;
      v3d_stafeto_counts_of(p.screen, &counts);
      CHECK(counts.dead);
      program_close(&p);
      stub_delete(stub);
   }
}

/* A STATE with more frames lost than resets is refused: the count Mesa asks
 * for would wrap. */
static void
test_more_lost_than_reset_is_refused(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   draw_and_finish(&p);
   stub_spoil_replies(stub, V3DW_STATE);
   p.pipe->get_device_reset_status(p.pipe);
   struct v3d_stafeto_counts counts;
   v3d_stafeto_counts_of(p.screen, &counts);
   CHECK(counts.dead);
   CHECK(counts.lost == 0 && counts.resets == 0);
   program_close(&p);
   stub_delete(stub);
}

/* Lost frames are counted beside the resets, and a refused overflow pool is
 * not asked for again at every job. */
static void
test_lost_frames_and_a_refused_pool(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   draw_and_finish(&p);
   stub_lose_frame(stub, 0);
   /* The next job's reply tells of the lost frame, with no question asked. */
   draw_and_finish(&p);
   struct v3d_stafeto_counts counts;
   v3d_stafeto_counts_of(p.screen, &counts);
   CHECK(counts.lost == 1);
   /* A lost frame is no reset to the program. */
   CHECK(p.pipe->get_device_reset_status(p.pipe) == PIPE_NO_RESET);
   v3d_stafeto_counts_of(p.screen, &counts);
   CHECK(counts.resets == 1 && counts.lost == 1);

   stub_set_overflow_peak(stub, 0, 4u << 20);
   stub_refuse_pools(stub, true);
   draw_and_finish(&p);
   const unsigned refused = stub_counts_of(stub).pool_refusals;
   for (unsigned i = 0; i < 3; i++)
      draw_and_finish(&p);
   CHECK(stub_counts_of(stub).pool_refusals <= refused + 1);
   program_close(&p);
}

static void
job_of_another_context(void *program)
{
   draw_and_finish(program);
}

/* A job that names the texture goes while a tiled upload is copying: what is
 * written after it still reaches memory before the next job. */
static void
test_a_copy_marks_after_it_wrote(void)
{
   struct stub *stub = stub_new();
   struct program p;
   program_open(&p, stub);
   draw_and_finish(&p);
   static uint32_t pixels[32 * 32];
   memset(pixels, 0x5a, sizeof(pixels));
   struct pipe_box box;
   u_box_2d(0, 0, 32, 32, &box);
   stub_during_copy(stub, job_of_another_context, &p);
   const unsigned submits = stub_counts_of(stub).submits;
   p.pipe->texture_subdata(p.pipe, p.target, 0, PIPE_MAP_WRITE, &box, pixels, 32 * 4, 0);
   CHECK(stub_counts_of(stub).submits == submits + 1);
   draw_and_finish(&p);
   CHECK(stub_counts_of(stub).dirty_at_submit == 0);
   program_close(&p);
}

static const struct {
   const char *name;
   void (*run)(void);
} tests[] = {
   { "triangle_clif", test_triangle_clif },
   { "full_queue_waits", test_full_queue_waits },
   { "wait_with_a_time_limit", test_wait_with_a_time_limit },
   { "reset_waits_complete", test_reset_waits_complete },
   { "reset_keeps_ranges", test_reset_keeps_ranges },
   { "pool_stays_mapped", test_pool_stays_mapped },
   { "overflow_grows", test_overflow_grows },
   { "dead_service", test_dead_service },
   { "quota_used_up", test_quota_used_up },
   { "pool_refused", test_pool_refused },
   { "command_list_refused", test_command_list_refused },
   { "caches_before_the_job", test_caches_before_the_job },
   { "reused_range_is_cleaned", test_reused_range_is_cleaned },
   { "results_are_read_back", test_results_are_read_back },
   { "uploads_are_seen", test_uploads_are_seen },
   { "tiled_stores_are_seen", test_tiled_stores_are_seen },
   { "a_job_cleans_ranges", test_a_job_cleans_ranges },
   { "query_counts_survive", test_query_counts_survive },
   { "screens_come_and_go", test_screens_come_and_go },
   { "only_what_the_gpu_wrote_is_read_anew", test_only_what_the_gpu_wrote_is_read_anew },
   { "device_error_is_a_dead_service", test_device_error_is_a_dead_service },
   { "spoiled_replies_end_the_service", test_spoiled_replies_end_the_service },
   { "lost_frames_and_a_refused_pool", test_lost_frames_and_a_refused_pool },
   { "more_lost_than_reset_is_refused", test_more_lost_than_reset_is_refused },
   { "a_copy_marks_after_it_wrote", test_a_copy_marks_after_it_wrote },
};

int
main(int argc, char **argv)
{
   if (argc < 2) {
      fprintf(stderr, "usage: %s SAMPLE [--update-sample] [NAME...]\n", argv[0]);
      return 2;
   }
   sample_path = argv[1];
   int first = 2;
   if (first < argc && strcmp(argv[first], "--update-sample") == 0) {
      update_sample = true;
      first++;
   }
   unsigned failed = 0, ran = 0;
   for (unsigned i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
      bool named = first == argc;
      for (int a = first; a < argc; a++)
         named |= strcmp(argv[a], tests[i].name) == 0;
      if (!named)
         continue;
      ran++;
      fflush(NULL);
      pid_t child = fork();
      if (child == 0) {
         /* A test that stands is a failed one. */
         alarm(60);
         tests[i].run();
         exit(0);
      }
      int status = 0;
      if (child < 0 || waitpid(child, &status, 0) != child || status != 0) {
         failed++;
         printf("FAILED %s (%s %d)\n", tests[i].name,
                WIFSIGNALED(status) ? "signal" : "status",
                WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status));
      } else {
         printf("ok %s\n", tests[i].name);
      }
   }
   printf("%u tests, %u failed\n", ran, failed);
   return failed || !ran;
}
