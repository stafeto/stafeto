/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * A graphics processor service inside the test program: it takes the
 * messages of proto/v3d, keeps pools and a short queue of each session and
 * executes nothing. */
#ifndef V3D_STAFETO_STUB_H
#define V3D_STAFETO_STUB_H

#include "v3d_stafeto.h"
#include "v3d_stafeto_wire.h"

struct stub_counts {
   unsigned submits;   /* accepted */
   unsigned fulls;     /* answered FULL */
   unsigned pool_adds, overflow_adds, pool_drops;
   unsigned bad_requests; /* a message of a wrong size, an address in no pool */
   /* Lines the processor wrote that were still in its cache at a SUBMIT. */
   unsigned dirty_at_submit;
   /* Writes of the processor's cache over bytes the GPU wrote. */
   unsigned clobbered;
   unsigned pool_refusals; /* POOL_ADDs answered with LIMIT */
   /* Calls that cleaned and invalidated a range, and their bytes. */
   unsigned invalidations;
   size_t invalidated;
   /* Bytes the program cleaned for the last job, and the most for any. */
   size_t job_cleaned, most_cleaned;
};

struct stub;

struct stub *stub_new(void);
void stub_delete(struct stub *stub);
/* A channel of a new program: one session opens over it. */
struct v3d_stafeto_transport stub_connect(struct stub *stub);

/* The controls of the test. `n` is the connection in the order of
 * stub_connect, from 0. */
void stub_set_depth(struct stub *stub, unsigned depth);
/* The next job of the connection never ends by itself. */
void stub_hang(struct stub *stub, unsigned n);
/* With `automatic` (the default) a WAIT for a hung job resets the processor
 * before it answers; without it the WAIT times out. */
void stub_auto_reset(struct stub *stub, bool automatic);
/* A reset in two steps: the jobs of the guilty session are dropped, then the
 * processor is seen to have stopped and the dropped jobs count as done. */
void stub_reset_begin(struct stub *stub, unsigned n);
void stub_reset_end(struct stub *stub, unsigned n);
/* The service ends: every later call fails. */
void stub_kill(struct stub *stub);
void stub_refuse_pools(struct stub *stub, bool refuse);
/* Every reply from now on says that the processor is out of use. */
void stub_out_of_use(struct stub *stub);
/* The replies of success to `method` from now on carry a value that the
 * checks of proto/v3d refuse. 0 ends it. */
void stub_spoil_replies(struct stub *stub, unsigned method);
/* A job of the connection was reset for want of overflow memory. */
void stub_lose_frame(struct stub *stub, unsigned n);
/* The bytes of memory objects the program may still make. */
void stub_set_quota(struct stub *stub, size_t bytes);
void stub_set_overflow_peak(struct stub *stub, unsigned n, uint64_t peak);
/* The stub models the caches: each memory object has, beside the bytes the
 * program sees (its map, the cache), the bytes of memory the GPU sees. They
 * meet by the maintenance of the transport alone. These two are the GPU's
 * accesses, at an address of the connection `n`. */
void stub_gpu_write(struct stub *stub, unsigned n, uint32_t address,
                    const void *bytes, size_t len);
const uint8_t *stub_memory(struct stub *stub, unsigned n, uint32_t address);
struct stub_counts stub_counts_of(const struct stub *stub);
/* The last accepted job. */
/* Runs `during` once, in the middle of the next tiled copy. */
void stub_during_copy(struct stub *stub, void (*during)(void *), void *arg);
struct v3dw_submit stub_last_job(const struct stub *stub, unsigned n);

#endif
