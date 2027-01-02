/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * The maintenance of the caches for the pools, which are cacheable memory the
 * graphics processor reads and writes past the caches. stafeto lets a program
 * do it (SCTLR_EL1.UCI). The layer calls these through its transport, so that
 * a test can count the ranges. */
#ifndef V3D_STAFETO_CACHE_H
#define V3D_STAFETO_CACHE_H

#include <stddef.h>
#include <stdint.h>

/* The smallest line of a cache on the processors of stafeto; a step below
 * the real line is harmless. */
#define V3D_STAFETO_LINE 64

#if defined(__aarch64__)
#define V3D_STAFETO_BY_LINE(operation, start, len)                            \
   do {                                                                       \
      uintptr_t at = (uintptr_t)(start) & ~(uintptr_t)(V3D_STAFETO_LINE - 1); \
      for (; at < (uintptr_t)(start) + (len); at += V3D_STAFETO_LINE)         \
         __asm__ volatile("dc " operation ", %0" : : "r"(at) : "memory");     \
   } while (0)
#else
/* Hosts of the tests alone: no device reads their memory. */
#define V3D_STAFETO_BY_LINE(operation, start, len) ((void)(start), (void)(len))
#endif

/* The two operations are asked of the processor; they have happened after a
 * barrier, and one barrier serves any number of ranges. */

/* What the processor wrote reaches memory. */
static inline void
v3d_stafeto_cache_clean(void *start, size_t len)
{
   V3D_STAFETO_BY_LINE("cvac", start, len);
}

/* The same, and the lines are gone: the next read is from memory. */
static inline void
v3d_stafeto_cache_clean_invalidate(void *start, size_t len)
{
   V3D_STAFETO_BY_LINE("civac", start, len);
}

static inline void
v3d_stafeto_cache_barrier(void)
{
#if defined(__aarch64__)
   __asm__ volatile("dsb sy" : : : "memory");
#endif
}

#endif
