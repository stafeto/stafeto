/*
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/* The fences of v3d on stafeto (it replaces Mesa's v3d_fence.c): a fence
 * is the sequence number of the context's last job in its session. There are
 * no file descriptors and no sync files (caps native_fence_fd is off). The
 * jobs of a session run in order, so a server wait for a fence of the same
 * screen is met by the order alone. */
#include <stdlib.h>

#include "util/u_inlines.h"

#include "v3d_context.h"

struct v3d_fence {
        struct pipe_reference reference;
        uint64_t seq;
};

static void
v3d_fence_reference(struct pipe_screen *pscreen,
                    struct pipe_fence_handle **pp,
                    struct pipe_fence_handle *pf)
{
        struct v3d_fence **p = (struct v3d_fence **)pp;
        struct v3d_fence *f = (struct v3d_fence *)pf;
        struct v3d_fence *old = *p;

        if (pipe_reference(old ? &old->reference : NULL,
                           f ? &f->reference : NULL)) {
                free(old);
        }
        *p = f;
}

void
v3d_fence_unreference(struct v3d_fence **fence)
{
        if (*fence)
                v3d_fence_reference(NULL, (struct pipe_fence_handle **)fence, NULL);
}

bool
v3d_fence_wait(struct v3d_screen *screen,
               struct v3d_fence *fence,
               uint64_t timeout_ns)
{
        return v3d_stafeto_wait_seq(screen->fd, fence->seq, timeout_ns) == 0;
}

static bool
v3d_fence_finish(struct pipe_screen *pscreen,
                 struct pipe_context *ctx,
                 struct pipe_fence_handle *pf,
                 uint64_t timeout_ns)
{
        return v3d_fence_wait(v3d_screen(pscreen), (struct v3d_fence *)pf,
                              timeout_ns);
}

struct v3d_fence *
v3d_stafeto_fence_create(struct v3d_context *v3d)
{
        struct v3d_fence *f = calloc(1, sizeof(*f));
        if (!f)
                return NULL;

        f->seq = v3d_stafeto_syncobj_seq(v3d->fd, v3d->out_sync);
        pipe_reference_init(&f->reference, 1);

        return f;
}

/* query_perfcnt asks for a fence of a sync file; the service has no
 * performance counters, so it is never used. */
struct v3d_fence *
v3d_fence_create(struct v3d_context *v3d, int fd)
{
        return v3d_stafeto_fence_create(v3d);
}

static void
v3d_fence_server_sync(struct pipe_context *pctx,
                      struct pipe_fence_handle *pfence,
                      uint64_t value)
{
        assert(!value);
}

int
v3d_fence_context_init(struct v3d_context *v3d)
{
        v3d->base.fence_server_sync = v3d_fence_server_sync;
        v3d->in_fence_fd = -1;
        return 0;
}

void
v3d_fence_context_finish(struct v3d_context *v3d)
{
}

void
v3d_fence_screen_init(struct v3d_screen *screen)
{
        screen->base.fence_reference = v3d_fence_reference;
        screen->base.fence_finish = v3d_fence_finish;
}
