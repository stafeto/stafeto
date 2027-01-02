/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * The C encoding of the requests against proto/v3d/golden.txt (its path is
 * the argument). Replies are read by field offsets; the offsets are checked
 * with the golden replies. Run by tools/test_build_mesa.py. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "v3d_stafeto_wire.h"

static char golden[32][2][256];
static int lines;

static size_t
bytes_of(const char *name, uint8_t *out)
{
   for (int i = 0; i < lines; i++) {
      if (strcmp(golden[i][0], name) != 0)
         continue;
      size_t n = strlen(golden[i][1]) / 2;
      for (size_t b = 0; b < n; b++) {
         unsigned v;
         sscanf(golden[i][1] + 2 * b, "%2x", &v);
         out[b] = (uint8_t)v;
      }
      return n;
   }
   fprintf(stderr, "no line %s\n", name);
   exit(1);
}

static void
same(const char *name, const uint8_t *message, size_t len)
{
   uint8_t want[128];
   size_t n = bytes_of(name, want);
   if (n != len || memcmp(want, message, len) != 0) {
      fprintf(stderr, "%s differs from golden.txt\n", name);
      exit(1);
   }
}

static void
expect(const char *what, uint64_t got, uint64_t want)
{
   if (got != want) {
      fprintf(stderr, "%s: 0x%llx, golden 0x%llx\n", what,
              (unsigned long long)got, (unsigned long long)want);
      exit(1);
   }
}

static void
reply(const char *name, uint16_t method, uint8_t *r)
{
   expect(name, bytes_of(name, r), v3dw_reply_len(method));
   expect(name, v3dw_get32(r), V3DW_OK);
}

int
main(int argc, char **argv)
{
   FILE *f = argc == 2 ? fopen(argv[1], "r") : NULL;
   if (!f) {
      fprintf(stderr, "usage: wire_test golden.txt\n");
      return 1;
   }
   while (lines < 32 && fscanf(f, "%255s %255s", golden[lines][0], golden[lines][1]) == 2)
      lines++;
   fclose(f);

   uint8_t m[V3DW_MESSAGE];
   same("open", m, v3dw_open(m, 4u << 20));
   same("param", m, v3dw_param(m, 64));
   same("pool_add", m, v3dw_pool_add(m, V3DW_PURPOSE_OVERFLOW, 4u << 20));
   same("pool_drop", m, v3dw_pool_drop(m, 3));
   const struct v3dw_submit s = {
      0x01000000, 0x01000100, 0x01001000, 0x01001200, 0x01010000, 0x80000,
      0x01090000, V3DW_FLUSH_CACHE, 2, 0x0102030405060708ull,
   };
   same("submit", m, v3dw_submit(m, &s));
   same("wait_number", m, v3dw_wait(m, V3DW_WAIT_NUMBER, 9, V3DW_NO_LIMIT));
   same("wait_room", m, v3dw_wait(m, V3DW_WAIT_ROOM, 0, 1000000));
   same("state", m, v3dw_state(m));

   uint8_t r[128];
   reply("open_reply", V3DW_OPEN, r);
   expect("session", v3dw_get32(r + 4), 7);
   expect("limit", v3dw_get64(r + 8), 1u << 30);
   reply("param_reply", V3DW_PARAM, r);
   expect("value", v3dw_get64(r + 8), 0x07443356);
   reply("pool_add_reply", V3DW_POOL_ADD, r);
   expect("pool", v3dw_get32(r + 4), 3);
   expect("address", v3dw_get64(r + 8), 0x01000000);
   reply("pool_drop_reply", V3DW_POOL_DROP, r);
   reply("submit_reply", V3DW_SUBMIT, r);
   expect("seq", v3dw_get64(r + 8), 9);
   expect("completed", v3dw_get64(r + 16), 7);
   expect("peak", v3dw_get64(r + 24), 0x20000);
   expect("lost", v3dw_get32(r + 32), 1);
   reply("wait_reply", V3DW_WAIT, r);
   expect("completed", v3dw_get64(r + 8), 9);
   reply("state_reply", V3DW_STATE, r);
   expect("resets", v3dw_get32(r + 4), 1);
   expect("completed", v3dw_get64(r + 8), 9);
   expect("peak", v3dw_get64(r + 16), 0x20000);
   expect("lost", v3dw_get32(r + 24), 1);
   puts("wire: the C messages are those of golden.txt");
   return 0;
}
