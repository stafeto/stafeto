// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

// TEMPORARY, test only (#1073): relibc takes musl's layouts and constants
// from series 0.10 and this shim goes away in #1079.
//
// Rust's standard library for aarch64-unknown-linux-musl is compiled against
// the layouts of musl: pthread_attr_t of 56 bytes and a struct sigaction with
// the 128-byte mask before the flags. relibc's are different (pthread_attr_t
// of 96 bytes, which holds the whole sched_param; sigaction with the flags
// after the handler). std keeps its attribute on the stack, so
// pthread_attr_init wrote 40 bytes past it, and std::thread::spawn ended the
// process with SIGSEGV (#1063); std's SIGSEGV handler was registered with the
// mask as flags. The program is linked with --wrap of the functions below:
// each takes the musl layout of the caller, keeps what std uses in it, and
// calls relibc's own function with relibc's layout.

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>

// musl's values of PTHREAD_CREATE_JOINABLE and PTHREAD_CREATE_DETACHED; the
// attribute keeps them, and relibc's own values are used only in calls to it.
#define MUSL_JOINABLE 0
#define MUSL_DETACHED 1

static int to_musl(int state) {
    return state == PTHREAD_CREATE_DETACHED ? MUSL_DETACHED : MUSL_JOINABLE;
}

// What std keeps in its 56 bytes (musl's pthread_attr_t).
struct compat_attr {
    int detached;
    size_t guard;
    size_t stack_size;
    void *stack;
};
_Static_assert(sizeof(struct compat_attr) <= 56, "musl pthread_attr_t");

// musl's struct sigaction on aarch64.
struct compat_sigaction {
    void *handler;
    unsigned long mask[16];
    int flags;
    void (*restorer)(void);
};
_Static_assert(sizeof(struct compat_sigaction) == 152, "musl struct sigaction");

int __real_pthread_attr_getdetachstate(const pthread_attr_t *, int *);
int __real_pthread_attr_getguardsize(const pthread_attr_t *, size_t *);
int __real_pthread_attr_getstack(const pthread_attr_t *, void **, size_t *);
int __real_pthread_attr_setdetachstate(pthread_attr_t *, int);
int __real_pthread_attr_setguardsize(pthread_attr_t *, size_t);
int __real_pthread_attr_setstacksize(pthread_attr_t *, size_t);
int __real_pthread_attr_init(pthread_attr_t *);
int __real_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
int __real_pthread_getattr_np(pthread_t, pthread_attr_t *);
int __real_sigaction(int, const struct sigaction *, struct sigaction *);

int __wrap_pthread_attr_init(void *attr) {
    struct compat_attr *a = attr;
    memset(attr, 0, 56);
    pthread_attr_t real;
    int r = __real_pthread_attr_init(&real);
    if (r) return r;
    int state;
    __real_pthread_attr_getdetachstate(&real, &state);
    a->detached = to_musl(state);
    __real_pthread_attr_getguardsize(&real, &a->guard);
    pthread_attr_getstacksize(&real, &a->stack_size);
    return 0;
}

int __wrap_pthread_attr_destroy(void *attr) { return 0; }

int __wrap_pthread_attr_setstacksize(void *attr, size_t size) {
    ((struct compat_attr *)attr)->stack_size = size;
    return 0;
}

int __wrap_pthread_attr_setguardsize(void *attr, size_t size) {
    ((struct compat_attr *)attr)->guard = size;
    return 0;
}

int __wrap_pthread_attr_setdetachstate(void *attr, int state) {
    if (state != MUSL_JOINABLE && state != MUSL_DETACHED) return EINVAL;
    ((struct compat_attr *)attr)->detached = state;
    return 0;
}

int __wrap_pthread_attr_getdetachstate(const void *attr, int *state) {
    *state = ((const struct compat_attr *)attr)->detached;
    return 0;
}

int __wrap_pthread_attr_getstack(const void *attr, void **addr, size_t *size) {
    const struct compat_attr *a = attr;
    *addr = a->stack;
    *size = a->stack_size;
    return 0;
}

int __wrap_pthread_attr_getguardsize(const void *attr, size_t *size) {
    *size = ((const struct compat_attr *)attr)->guard;
    return 0;
}

int __wrap_pthread_getattr_np(pthread_t thread, void *attr) {
    struct compat_attr *a = attr;
    pthread_attr_t real;
    memset(attr, 0, 56);
    int r = __real_pthread_getattr_np(thread, &real);
    if (r) return r;
    int state;
    __real_pthread_attr_getdetachstate(&real, &state);
    a->detached = to_musl(state);
    __real_pthread_attr_getguardsize(&real, &a->guard);
    __real_pthread_attr_getstack(&real, &a->stack, &a->stack_size);
    return 0;
}

int __wrap_pthread_create(pthread_t *thread, const void *attr, void *(*start)(void *), void *arg) {
    if (!attr) return __real_pthread_create(thread, 0, start, arg);
    const struct compat_attr *a = attr;
    pthread_attr_t real;
    int r = __real_pthread_attr_init(&real);
    if (r) return r;
    __real_pthread_attr_setdetachstate(&real, a->detached == MUSL_DETACHED ? PTHREAD_CREATE_DETACHED : PTHREAD_CREATE_JOINABLE);
    __real_pthread_attr_setguardsize(&real, a->guard);
    if (a->stack) {
        r = pthread_attr_setstack(&real, a->stack, a->stack_size);
    } else {
        r = __real_pthread_attr_setstacksize(&real, a->stack_size);
    }
    if (r) return r;
    return __real_pthread_create(thread, &real, start, arg);
}

int __wrap_sigaction(int sig, const void *act, void *old) {
    struct sigaction in, out;
    if (act) {
        const struct compat_sigaction *a = act;
        memset(&in, 0, sizeof in);
        in.sa_handler = (void (*)(int))a->handler;
        in.sa_flags = a->flags;
        memcpy(&in.sa_mask, a->mask, sizeof in.sa_mask);
    }
    int r = __real_sigaction(sig, act ? &in : 0, old ? &out : 0);
    if (r == 0 && old) {
        struct compat_sigaction *o = old;
        memset(o, 0, sizeof *o);
        o->handler = (void *)out.sa_handler;
        o->flags = out.sa_flags;
        memcpy(o->mask, &out.sa_mask, sizeof out.sa_mask);
    }
    return r;
}
