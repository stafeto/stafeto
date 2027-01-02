/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * The messages of the graphics processor service as C puts and takes them.
 * The layouts are those of proto/v3d (its table); proto/v3d/golden.txt holds
 * the bytes both sides are tested with. Every number goes low byte first. */
#ifndef V3D_STAFETO_WIRE_H
#define V3D_STAFETO_WIRE_H

#include <stddef.h>
#include <stdint.h>

#define V3DW_VERSION 1

enum {
   V3DW_OPEN = 1,
   V3DW_PARAM = 2,
   V3DW_POOL_ADD = 3,
   V3DW_POOL_DROP = 4,
   V3DW_SUBMIT = 5,
   V3DW_WAIT = 6,
   V3DW_STATE = 7,
};

enum {
   V3DW_OK = 0,
   V3DW_FULL = 1601,
   V3DW_TIMED_OUT = 1602,
   V3DW_INVALID = 1603,
   V3DW_LIMIT = 1604,
   V3DW_UNSUPPORTED = 1605,
   V3DW_DEVICE = 1606,
};

#define V3DW_PAGE 4096u
#define V3DW_ADDRESS_END (UINT64_C(1) << 32)
#define V3DW_POOLS 16
#define V3DW_POOL_MAX (256u << 20)
#define V3DW_FLUSH_CACHE 1u
#define V3DW_PURPOSE_BUFFERS 0u
#define V3DW_PURPOSE_OVERFLOW 1u
#define V3DW_WAIT_NUMBER 0u
#define V3DW_WAIT_ROOM 1u
#define V3DW_NO_LIMIT UINT64_MAX
#define V3DW_MESSAGE 64

struct v3dw_submit {
   uint32_t bcl_start, bcl_end, rcl_start, rcl_end;
   uint32_t qma, qms, qts, flags;
   uint32_t wait_session;
   uint64_t wait_seq;
};

static inline void
v3dw_put32(uint8_t *at, uint32_t v)
{
   for (int i = 0; i < 4; i++)
      at[i] = (uint8_t)(v >> (8 * i));
}

static inline void
v3dw_put64(uint8_t *at, uint64_t v)
{
   v3dw_put32(at, (uint32_t)v);
   v3dw_put32(at + 4, (uint32_t)(v >> 32));
}

static inline uint32_t
v3dw_get32(const uint8_t *at)
{
   uint32_t v = 0;
   for (int i = 0; i < 4; i++)
      v |= (uint32_t)at[i] << (8 * i);
   return v;
}

static inline uint64_t
v3dw_get64(const uint8_t *at)
{
   return v3dw_get32(at) | (uint64_t)v3dw_get32(at + 4) << 32;
}

/* Each request function fills `m` (V3DW_MESSAGE bytes) and returns the
 * length of the request. */
static inline size_t
v3dw_header(uint8_t *m, uint16_t method)
{
   for (int i = 0; i < V3DW_MESSAGE; i++)
      m[i] = 0;
   m[0] = (uint8_t)method;
   m[2] = V3DW_VERSION;
   return 8;
}

/* A request of two 32-bit words, the second zero or a value. */
static inline size_t
v3dw_words(uint8_t *m, uint16_t method, uint32_t word)
{
   v3dw_header(m, method);
   v3dw_put32(m + 8, word);
   return 16;
}

static inline size_t
v3dw_open(uint8_t *m, uint32_t overflow)
{
   return v3dw_words(m, V3DW_OPEN, overflow);
}

static inline size_t
v3dw_param(uint8_t *m, uint32_t param)
{
   return v3dw_words(m, V3DW_PARAM, param);
}

static inline size_t
v3dw_pool_add(uint8_t *m, uint32_t purpose, uint64_t length)
{
   v3dw_words(m, V3DW_POOL_ADD, purpose);
   v3dw_put64(m + 16, length);
   return 24;
}

static inline size_t
v3dw_pool_drop(uint8_t *m, uint32_t pool)
{
   return v3dw_words(m, V3DW_POOL_DROP, pool);
}

static inline size_t
v3dw_submit(uint8_t *m, const struct v3dw_submit *s)
{
   const uint32_t words[10] = {
      s->bcl_start, s->bcl_end, s->rcl_start, s->rcl_end,
      s->qma, s->qms, s->qts, s->flags, s->wait_session, 0,
   };
   v3dw_header(m, V3DW_SUBMIT);
   for (int i = 0; i < 10; i++)
      v3dw_put32(m + 8 + 4 * i, words[i]);
   v3dw_put64(m + 48, s->wait_seq);
   return 56;
}

static inline size_t
v3dw_wait(uint8_t *m, uint32_t kind, uint64_t seq, uint64_t timeout_ns)
{
   v3dw_words(m, V3DW_WAIT, kind);
   v3dw_put64(m + 16, seq);
   v3dw_put64(m + 24, timeout_ns);
   return 32;
}

static inline size_t
v3dw_state(uint8_t *m)
{
   return v3dw_header(m, V3DW_STATE);
}

/* The length of the reply of success to `method`; a refusal is 8 bytes. */
static inline size_t
v3dw_reply_len(uint16_t method)
{
   switch (method) {
   case V3DW_OPEN:
   case V3DW_PARAM:
   case V3DW_POOL_ADD:
   case V3DW_WAIT:
      return 16;
   case V3DW_SUBMIT:
      return 40;
   case V3DW_STATE:
      return 32;
   default:
      return 8;
   }
}

#endif
