/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * The driver's calls of the kernel, sent to the lower layer. Included by
 * broadcom/common/v3d_util.h in builds with V3D_STAFETO, after xf86drm.h. */
#ifndef V3D_STAFETO_DRM_H
#define V3D_STAFETO_DRM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Written by the build: empty, or one deliberate break of the layer. */
#include "v3d_stafeto_break.h"

struct v3d_context;
struct v3d_fence;

int v3d_stafeto_ioctl(int fd, unsigned long request, void *arg);
int v3d_stafeto_close(int fd);
void *v3d_stafeto_bo_map(int fd, uint32_t handle);
/* The caches of the pools. The processor wrote these bytes of a buffer: the
 * next submit that names it sends them to memory. */
void v3d_stafeto_wrote(const void *ptr, size_t len);
/* The processor is about to read these bytes, or to write beside what the GPU
 * wrote, and has waited for the GPU: they are read from memory again. */
void v3d_stafeto_touch(void *ptr, size_t len);
/* The same for many lines of one buffer, with one lock and one barrier:
 * `begin` finds the pool of `ptr` (false for memory of no pool, and then no
 * `end`), `line` takes lines of 64 bytes, and what they ask of the caches has
 * happened when `end` returns. */
struct v3d_stafeto_batch {
   void *session, *pool;
};
bool v3d_stafeto_begin(struct v3d_stafeto_batch *batch, const void *ptr);
void v3d_stafeto_line(struct v3d_stafeto_batch *batch, void *line, bool invalidate,
                      bool written);
void v3d_stafeto_end(struct v3d_stafeto_batch *batch);
/* Between the caches of a copy and the copy itself, with no lock held: the
 * place where a test puts another context's job. */
void v3d_stafeto_copying(const struct v3d_stafeto_batch *batch);
/* A buffer the driver cannot go on without was refused: ends the program
 * with a line on the log. */
void v3d_stafeto_buffer_refused(const char *name);

int v3d_stafeto_syncobj_create(int fd, uint32_t flags, uint32_t *handle);
int v3d_stafeto_syncobj_destroy(int fd, uint32_t handle);
int v3d_stafeto_syncobj_wait(int fd, uint32_t *handles, unsigned count,
                             int64_t deadline_ns, unsigned flags, uint32_t *first);
/* Sync files do not exist here: both fail. */
int v3d_stafeto_syncobj_export(int fd, uint32_t handle, int *out_fd);
int v3d_stafeto_syncobj_import(int fd, uint32_t handle, int in_fd);
int v3d_stafeto_prime_to_handle(int fd, int prime_fd, uint32_t *handle);
int v3d_stafeto_handle_to_prime(int fd, uint32_t handle, uint32_t flags, int *prime_fd);
/* The fence of the context's work so far: its sequence number. */
struct v3d_fence *v3d_stafeto_fence_create(struct v3d_context *v3d);
uint64_t v3d_stafeto_syncobj_seq(int fd, uint32_t handle);
int v3d_stafeto_wait_seq(int fd, uint64_t seq, uint64_t timeout_ns);

#define drmSyncobjCreate v3d_stafeto_syncobj_create
#define drmSyncobjDestroy v3d_stafeto_syncobj_destroy
#define drmSyncobjWait v3d_stafeto_syncobj_wait
#define drmSyncobjExportSyncFile v3d_stafeto_syncobj_export
#define drmSyncobjImportSyncFile v3d_stafeto_syncobj_import
#define drmPrimeFDToHandle v3d_stafeto_prime_to_handle
#define drmPrimeHandleToFD v3d_stafeto_handle_to_prime

#endif
