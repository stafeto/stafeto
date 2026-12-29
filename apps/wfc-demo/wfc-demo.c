/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The scene demo of stafeto, a C program on OpenWF Composition 1.0
 * (<WF/wfc.h>, the library libWFC of the static feature `wfc`).
 *
 * Started by init with the scene's session of the composition service, the
 * program starts two producers (/bin/wfc-producer a and b), each a window with
 * a fixed pattern, makes a window of A8 for a mask and draws a disc in it, and
 * finds the numbers of the three windows with wfcNextStreamSTAFETO. It makes a
 * source of each pattern and the mask, and three elements it sets to the two
 * scenes in turn, A and B, which differ in places, quarter turns, a stretch (A) and a flip (B), the filter
 * (none and the faster one), the kind of transparency (a global alpha, a mask,
 * both) and the background. A third scene D has the bilinear filter: a stretch up,
 * a stretch down of a flipped window, and a quarter turn with a global alpha.
 * With --probe it checks the API, commits the scenes A and B 100 times in turn,
 * each composed on request (the context is inactive) and its number printed, then
 * activates the context and changes the scene 100 times without waiting (every
 * 130 ms, so the frames the service takes see the scene at different turns of the
 * alternation), then commits scene D once and prints the time of its frame, and
 * last shows a scene C of one element, the window of a third producer that is the
 * screen of the first revision, which the service shows straight from its buffer.
 * The host (tools/wfc-ref) draws the scenes point by point from the same calls and
 * `cargo xtask wfc-probe` compares QEMU's screenshots with its CRCs. --quick leaves
 * out the pauses the host takes its screenshots in. Without --probe the demo shows
 * the scenes A and B in turn for ever.
 *
 * The scenes' numbers are the ones of tools/wfc-ref/src/lib.rs. Built with
 * -fno-builtin; every result is compared.
 */

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <sched.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <WF/wfc.h>
#include <WF/wfcext_stafeto.h>
#include <stafeto/window.h>

extern char **environ;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            printf("wfc-demo: check failed at line %d: %s (errno %d, error %x)\n",     \
                   __LINE__, #cond, errno, (unsigned)last_error());                    \
            return 20;                                                                 \
        }                                                                              \
    } while (0)

#define COMMITS 100
#define CHANGES 100

static WFCDevice dev;
static WFCContext ctx;
static int quick;

static WFCErrorCode last_error(void) { return dev ? wfcGetError(dev) : WFC_ERROR_NONE; }

static void pause_ns(long ns) {
    struct timespec t = {ns / 1000000000L, ns % 1000000000L};
    nanosleep(&t, NULL);
}

/* The pause the host takes its screenshot in. */
static void snapshot_pause(void) {
    if (!quick) pause_ns(400000000L);
}

/* The mask's byte at (x, y): a disc with a half ring (mask of wfc-ref). */
static uint32_t mask_value(int x, int y) {
    int dx = x - 80, dy = y - 50, d2 = dx * dx + dy * dy;
    if (d2 <= 40 * 40) return 255;
    if (d2 <= 50 * 50) return 128;
    return 0;
}

/* One element as a scene sets it (SCENES of tools/wfc-ref). */
struct spec {
    int window;           /* 0 the first pattern, 1 the second */
    float src[4];
    WFCint rotation;
    int flip;
    WFCint filter;
    WFCint transparency;
    WFCint alpha;
    int mask;
    WFCint dst[4];
};

static const struct spec scene_a[3] = {
    {0, {0, 0, 100, 200}, WFC_ROTATION_90, 0, WFC_SCALE_FILTER_NONE, 0, 255, 0, {20, 20, 200, 100}},
    {1, {0, 0, 160, 100}, WFC_ROTATION_0, 0, WFC_SCALE_FILTER_FASTER,
     WFC_TRANSPARENCY_ELEMENT_GLOBAL_ALPHA | WFC_TRANSPARENCY_MASK, 200, 1, {300, 150, 160, 100}},
    {0, {10, 20, 40, 60}, WFC_ROTATION_0, 0, WFC_SCALE_FILTER_FASTER,
     WFC_TRANSPARENCY_ELEMENT_GLOBAL_ALPHA, 128, 0, {40, 230, 80, 120}},
};

static const struct spec scene_b[3] = {
    {0, {20, 30, 60, 120}, WFC_ROTATION_90, 0, WFC_SCALE_FILTER_NONE, 0, 255, 0, {200, 40, 120, 60}},
    {1, {0, 0, 160, 100}, WFC_ROTATION_0, 0, WFC_SCALE_FILTER_NONE, WFC_TRANSPARENCY_MASK, 255, 1,
     {20, 200, 160, 100}},
    {0, {10, 20, 50, 60}, WFC_ROTATION_0, 1, WFC_SCALE_FILTER_NONE,
     WFC_TRANSPARENCY_ELEMENT_GLOBAL_ALPHA, 255, 0, {460, 150, 50, 60}},
};

/* Scene D: the bilinear filter, shown once. */
static const struct spec scene_d[3] = {
    {1, {0, 0, 80, 50}, WFC_ROTATION_0, 0, WFC_SCALE_FILTER_BETTER, 0, 255, 0, {20, 20, 160, 100}},
    {0, {0, 0, 100, 200}, WFC_ROTATION_0, 1, WFC_SCALE_FILTER_BETTER, 0, 255, 0, {300, 40, 50, 100}},
    {0, {10, 20, 60, 120}, WFC_ROTATION_270, 0, WFC_SCALE_FILTER_BETTER,
     WFC_TRANSPARENCY_ELEMENT_GLOBAL_ALPHA, 128, 0, {400, 200, 120, 60}},
};

#define BG_A 0x203040FF
#define BG_B 0x402010FF
#define BG_D 0x182818FF

static WFCNativeStreamType id_a, id_b, id_m;
static WFCSource source[2];
static WFCMask mask;
static WFCElement element[3];
static pid_t pid_a, pid_b, pid_s;

/* Scene 0 is A, 1 is B and 2 is D. */
static void apply_scene(int which) {
    const struct spec *scene = which == 2 ? scene_d : which == 0 ? scene_a : scene_b;
    wfcSetContextAttribi(dev, ctx, WFC_CONTEXT_BG_COLOR,
                         (WFCint)(which == 2 ? BG_D : which == 0 ? BG_A : BG_B));
    for (int i = 0; i < 3; i++) {
        const struct spec *s = &scene[i];
        wfcSetElementAttribi(dev, element[i], WFC_ELEMENT_SOURCE, (WFCint)source[s->window]);
        wfcSetElementAttribfv(dev, element[i], WFC_ELEMENT_SOURCE_RECTANGLE, 4, s->src);
        wfcSetElementAttribiv(dev, element[i], WFC_ELEMENT_DESTINATION_RECTANGLE, 4, s->dst);
        wfcSetElementAttribi(dev, element[i], WFC_ELEMENT_SOURCE_ROTATION, s->rotation);
        wfcSetElementAttribi(dev, element[i], WFC_ELEMENT_SOURCE_FLIP, s->flip);
        wfcSetElementAttribi(dev, element[i], WFC_ELEMENT_SOURCE_SCALE_FILTER, s->filter);
        wfcSetElementAttribi(dev, element[i], WFC_ELEMENT_TRANSPARENCY_TYPES, s->transparency);
        wfcSetElementAttribi(dev, element[i], WFC_ELEMENT_GLOBAL_ALPHA, s->alpha);
        wfcSetElementAttribi(dev, element[i], WFC_ELEMENT_MASK, s->mask ? (WFCint)mask : 0);
    }
}

/* The scene of turn k: A and B in turn. */
static void apply(int k) { apply_scene(k % 2); }

/* The calls that a device that is not there, and arguments that are none,
 * refuse in the ways the specification says. */
static int before_the_device(void) {
    WFCint ids[2] = {0, 0};
    CHECK(wfcGetError(7) == WFC_ERROR_BAD_DEVICE);
    CHECK(wfcEnumerateDevices(NULL, 0, NULL) == 1);
    CHECK(wfcEnumerateDevices(ids, 2, NULL) == 1 && ids[0] != WFC_DEFAULT_DEVICE_ID);
    WFCint on_screen[] = {WFC_DEVICE_FILTER_SCREEN_NUMBER, 0, WFC_NONE};
    CHECK(wfcEnumerateDevices(NULL, 0, on_screen) == 1);
    on_screen[1] = 3;
    CHECK(wfcEnumerateDevices(NULL, 0, on_screen) == 0);
    CHECK(wfcCreateDevice(55, NULL) == WFC_INVALID_HANDLE);
    WFCint bad_attribs[] = {1, 1, WFC_NONE};
    CHECK(wfcCreateDevice(WFC_DEFAULT_DEVICE_ID, bad_attribs) == WFC_INVALID_HANDLE);
    CHECK(wfcCreateOnScreenContext(7, 0, NULL) == WFC_INVALID_HANDLE);
    CHECK(wfcGetDeviceAttribi(7, WFC_DEVICE_ID) == 0);
    printf("wfc-demo: the calls before a device are refused as the specification says\n");
    return 0;
}

static int describe_device(void) {
    const char *list[4];
    WFCDevice second;
    dev = wfcCreateDevice(WFC_DEFAULT_DEVICE_ID, NULL);
    CHECK(dev != WFC_INVALID_HANDLE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    CHECK(wfcGetDeviceAttribi(dev, WFC_DEVICE_ID) == 1);
    CHECK(wfcGetDeviceAttribi(dev, WFC_DEVICE_CLASS) == WFC_DEVICE_CLASS_FULLY_CAPABLE);
    CHECK(wfcGetDeviceAttribi(dev, 0x9999) == 0);
    CHECK(wfcGetError(dev) == WFC_ERROR_BAD_ATTRIBUTE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    CHECK(wfcGetStrings(dev, WFC_VENDOR, NULL, 0) == 1);
    CHECK(wfcGetStrings(dev, WFC_VENDOR, list, 4) == 1 && strcmp(list[0], "stafeto") == 0);
    CHECK(wfcGetStrings(dev, WFC_VERSION, list, 4) == 1 && strcmp(list[0], "1.0") == 0);
    CHECK(wfcGetStrings(dev, 0x1, list, 4) == 0);
    CHECK(wfcGetError(dev) == WFC_ERROR_ILLEGAL_ARGUMENT);
    CHECK(wfcIsExtensionSupported(dev, "WFC_STAFETO_stream") == WFC_TRUE);
    CHECK(wfcIsExtensionSupported(dev, "WFC_EXT_other") == WFC_FALSE);
    /* A second device has a state of its own (specification 4.3). */
    second = wfcCreateDevice(WFC_DEFAULT_DEVICE_ID, NULL);
    CHECK(second != WFC_INVALID_HANDLE && second != dev);
    CHECK(wfcGetError(second) == WFC_ERROR_NONE);
    CHECK(wfcDestroyDevice(second) == WFC_ERROR_NONE);
    CHECK(wfcGetError(second) == WFC_ERROR_BAD_DEVICE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    printf("wfc-demo: the device is made, described, and a second one has its own state\n");
    return 0;
}

static int context_checks(void) {
    WFCfloat bg[4] = {9, 9, 9, 9};
    WFCDevice second;
    ctx = wfcCreateOnScreenContext(dev, WFC_DEFAULT_SCREEN_NUMBER, NULL);
    CHECK(ctx != WFC_INVALID_HANDLE);
    CHECK(wfcCreateOnScreenContext(dev, WFC_DEFAULT_SCREEN_NUMBER, NULL) == WFC_INVALID_HANDLE);
    CHECK(wfcGetError(dev) == WFC_ERROR_IN_USE);
    second = wfcCreateDevice(WFC_DEFAULT_DEVICE_ID, NULL);
    CHECK(second != WFC_INVALID_HANDLE);
    CHECK(wfcCreateOnScreenContext(second, 0, NULL) == WFC_INVALID_HANDLE);
    CHECK(wfcGetError(second) == WFC_ERROR_IN_USE);
    CHECK(wfcCreateOffScreenContext(dev, 1, NULL) == WFC_INVALID_HANDLE);
    CHECK(wfcGetError(dev) == WFC_ERROR_UNSUPPORTED);
    CHECK(wfcDestroyDevice(second) == WFC_ERROR_NONE);
    CHECK(wfcGetContextAttribi(dev, ctx, WFC_CONTEXT_TYPE) == WFC_CONTEXT_TYPE_ON_SCREEN);
    CHECK(wfcGetContextAttribi(dev, ctx, WFC_CONTEXT_TARGET_WIDTH) == 640);
    CHECK(wfcGetContextAttribi(dev, ctx, WFC_CONTEXT_TARGET_HEIGHT) == 400);
    CHECK(wfcGetContextAttribi(dev, ctx, WFC_CONTEXT_ROTATION) == WFC_ROTATION_0);
    CHECK(wfcGetContextAttribi(dev, ctx, WFC_CONTEXT_LOWEST_ELEMENT) == 0);
    wfcGetContextAttribfv(dev, ctx, WFC_CONTEXT_BG_COLOR, 4, bg);
    CHECK(bg[0] == 0 && bg[1] == 0 && bg[2] == 0 && bg[3] == 1);
    wfcSetContextAttribi(dev, ctx, WFC_CONTEXT_TYPE, 1);
    CHECK(wfcGetError(dev) == WFC_ERROR_BAD_ATTRIBUTE);
    wfcSetContextAttribi(dev, ctx, WFC_CONTEXT_ROTATION, 90);
    CHECK(wfcGetError(dev) == WFC_ERROR_ILLEGAL_ARGUMENT);
    wfcSetContextAttribi(dev, ctx, WFC_CONTEXT_BG_COLOR, 0x10203040);
    CHECK(wfcGetError(dev) == WFC_ERROR_ILLEGAL_ARGUMENT);
    wfcGetContextAttribi(dev, 77, WFC_CONTEXT_TYPE);
    CHECK(wfcGetError(dev) == WFC_ERROR_BAD_HANDLE);
    printf("wfc-demo: the context is made, a second one is in use, its attributes are as the specification says\n");
    return 0;
}

static pid_t start_producer(const char *role) {
    char *argv[] = {"wfc-producer", (char *)role, NULL};
    pid_t pid = 0;
    if (posix_spawn(&pid, "/bin/wfc-producer", NULL, NULL, argv, environ) != 0) return -1;
    return pid;
}

static int next_stream(WFCNativeStreamType *out) {
    WFCint got = wfcNextStreamSTAFETO(dev, 30000, out);
    return got == 1 ? 0 : 1;
}

/* The producers' windows and the mask's window, found by their numbers. */
static int streams_and_sources(void) {
    struct stafeto_window w;
    WFCNativeStreamType nothing = 0;
    CHECK(wfcNextStreamSTAFETO(dev, 0, &nothing) == 0);
    CHECK(wfcNextStreamSTAFETO(dev, 0, NULL) == -1);
    CHECK(wfcGetError(dev) == WFC_ERROR_ILLEGAL_ARGUMENT);
    pid_a = start_producer("a");
    CHECK(pid_a > 0);
    CHECK(next_stream(&id_a) == 0);
    pid_b = start_producer("b");
    CHECK(pid_b > 0);
    CHECK(next_stream(&id_b) == 0);
    CHECK(stafeto_window_open(0, 0, 160, 100, STAFETO_WINDOW_A8, 1, 0, &w) == 0);
    CHECK(w.width == 160 && w.height == 100 && w.pixels[0] != NULL);
    for (int y = 0; y < 100; y++) {
        uint8_t *row = (uint8_t *)w.pixels[0] + (size_t)y * w.stride;
        for (int x = 0; x < 160; x++) row[x] = (uint8_t)mask_value(x, y);
    }
    {
        struct stafeto_rect whole = {0, 0, 160, 100};
        CHECK(stafeto_window_post(0, 0, &whole, 1) == 0);
    }
    CHECK(next_stream(&id_m) == 0);
    CHECK(id_a != id_b && id_a != id_m && id_b != id_m);
    /* The producers drew before the demo goes on. */
    pause_ns(700000000L);
    source[0] = wfcCreateSourceFromStream(dev, ctx, id_a, NULL);
    CHECK(source[0] != WFC_INVALID_HANDLE);
    source[1] = wfcCreateSourceFromStream(dev, ctx, id_b, NULL);
    CHECK(source[1] != WFC_INVALID_HANDLE && source[1] != source[0]);
    mask = wfcCreateMaskFromStream(dev, ctx, id_m, NULL);
    CHECK(mask != WFC_INVALID_HANDLE);
    CHECK(wfcCreateSourceFromStream(dev, ctx, id_a + 1000, NULL) == WFC_INVALID_HANDLE);
    CHECK(wfcGetError(dev) == WFC_ERROR_ILLEGAL_ARGUMENT);
    printf("wfc-demo: the windows of the producers and of the mask are found by wfcNextStreamSTAFETO, the sources and the mask are made\n");
    return 0;
}

static int elements_and_order(void) {
    WFCint rect[4] = {0, 0, 0, 0};
    WFCfloat src[4] = {1, 1, 1, 1};
    for (int i = 0; i < 3; i++) {
        element[i] = wfcCreateElement(dev, ctx, NULL);
        CHECK(element[i] != WFC_INVALID_HANDLE);
    }
    /* The defaults of an element (specification 7.1, table 4). */
    wfcGetElementAttribiv(dev, element[0], WFC_ELEMENT_DESTINATION_RECTANGLE, 4, rect);
    CHECK(rect[0] == 0 && rect[1] == 0 && rect[2] == 0 && rect[3] == 0);
    wfcGetElementAttribfv(dev, element[0], WFC_ELEMENT_SOURCE_RECTANGLE, 4, src);
    CHECK(src[0] == 0 && src[1] == 0 && src[2] == 0 && src[3] == 0);
    CHECK(wfcGetElementAttribi(dev, element[0], WFC_ELEMENT_SOURCE) == 0);
    CHECK(wfcGetElementAttribi(dev, element[0], WFC_ELEMENT_SOURCE_ROTATION) == WFC_ROTATION_0);
    CHECK(wfcGetElementAttribi(dev, element[0], WFC_ELEMENT_SOURCE_SCALE_FILTER) == WFC_SCALE_FILTER_NONE);
    CHECK(wfcGetElementAttribf(dev, element[0], WFC_ELEMENT_GLOBAL_ALPHA) == 1.0f);
    /* The refusals. */
    wfcSetElementAttribi(dev, element[0], WFC_ELEMENT_DESTINATION_RECTANGLE, 1);
    CHECK(wfcGetError(dev) == WFC_ERROR_BAD_ATTRIBUTE);
    wfcSetElementAttribi(dev, element[0], WFC_ELEMENT_TRANSPARENCY_TYPES, 6);
    CHECK(wfcGetError(dev) == WFC_ERROR_ILLEGAL_ARGUMENT);
    wfcSetElementAttribi(dev, element[0], WFC_ELEMENT_SOURCE, (WFCint)mask);
    CHECK(wfcGetError(dev) == WFC_ERROR_ILLEGAL_ARGUMENT);
    rect[2] = -1;
    wfcSetElementAttribiv(dev, element[0], WFC_ELEMENT_DESTINATION_RECTANGLE, 4, rect);
    CHECK(wfcGetError(dev) == WFC_ERROR_ILLEGAL_ARGUMENT);
    wfcSetElementAttribi(dev, 9999, WFC_ELEMENT_SOURCE_FLIP, 1);
    CHECK(wfcGetError(dev) == WFC_ERROR_BAD_HANDLE);
    /* The order: each element above the one before it. */
    wfcInsertElement(dev, element[0], WFC_INVALID_HANDLE);
    wfcInsertElement(dev, element[1], element[0]);
    wfcInsertElement(dev, element[2], element[1]);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    CHECK(wfcGetContextAttribi(dev, ctx, WFC_CONTEXT_LOWEST_ELEMENT) == (WFCint)element[0]);
    CHECK(wfcGetElementAbove(dev, element[0]) == element[1]);
    CHECK(wfcGetElementAbove(dev, element[2]) == WFC_INVALID_HANDLE);
    CHECK(wfcGetElementBelow(dev, element[2]) == element[1]);
    CHECK(wfcGetElementBelow(dev, element[0]) == WFC_INVALID_HANDLE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    wfcInsertElement(dev, element[0], 9999);
    CHECK(wfcGetError(dev) == WFC_ERROR_BAD_HANDLE);
    printf("wfc-demo: the elements are made, ordered and refused as the specification says\n");
    return 0;
}

/* A spawned child holds no scene: its session is a clone with no mark, so it
 * makes no device. */
static int child_has_no_device(void) {
    char *argv[] = {"wfc-demo", "child", NULL};
    pid_t pid = 0;
    int status = 0;
    int rc = posix_spawn(&pid, "/bin/wfc-demo", NULL, NULL, argv, environ);
    if (rc != 0) printf("wfc-demo: posix_spawn of the child gave %d\n", rc);
    CHECK(rc == 0);
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    printf("wfc-demo: a spawned child has no device\n");
    return 0;
}

/* The service's counters at a point of the run, for the host to judge. */
int wd_counters(uint32_t *out);

static void counters(int point) {
    uint32_t c[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    if (wd_counters(c) != 0) printf("wfc-demo: counters %d unavailable\n", point);
    else
        printf("wfc-demo: counters %d frames %u direct %u late %u skipped %u failed %u capped %u bypassed %u bands %u\n",
               point, c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]);
    fflush(stdout);
}

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

static int commits(int count) {
    if (count >= 0) counters(0);
    for (int k = 0; count < 0 || k < count; k++) {
        long t0 = now_ms();
        apply(k);
        CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
        long t1 = now_ms();
        wfcCommit(dev, ctx, WFC_TRUE);
        CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
        long t2 = now_ms();
        wfcCompose(dev, ctx, WFC_TRUE);
        CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
        long t3 = now_ms();
        if (k < 4)
            printf("wfc-demo: took, milliseconds: set %ld, commit %ld, compose %ld\n", t1 - t0,
                   t2 - t1, t3 - t2);
        if (count >= 0) {
            printf("wfc-demo: commit %d scene %c\n", k, (k % 2 == 0) ? 'A' : 'B');
            fflush(stdout);
            snapshot_pause();
        } else {
            pause_ns(1000000000L);
        }
    }
    if (count >= 0) counters(1);
    printf("wfc-demo: %d commits of scenes A and B, each composed on request\n", count);
    return 0;
}

/* The active context composes by itself: the scene changes with no wait, the
 * host takes screenshots of it meanwhile, each one of the two scenes. */
static int changes(int count) {
    wfcActivate(dev, ctx);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    wfcCompose(dev, ctx, WFC_TRUE);
    CHECK(wfcGetError(dev) == WFC_ERROR_UNSUPPORTED);
    printf("wfc-demo: auto begin\n");
    fflush(stdout);
    pause_ns(quick ? 0L : 100000000L);
    for (int k = 0; k < count; k++) {
        apply(k + 1);
        CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
        wfcCommit(dev, ctx, WFC_FALSE);
        CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
        pause_ns(quick ? 0L : 130000000L);
    }
    pause_ns(quick ? 0L : 100000000L);
    printf("wfc-demo: auto end\n");
    fflush(stdout);
    wfcDeactivate(dev, ctx);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    counters(2);
    printf("wfc-demo: %d scene changes of the active context\n", count);
    return 0;
}

/* Scene D: the bilinear filter, committed once on request; the host takes its
 * screenshot, and the time of the frame is printed. */
static int scene_d_frame(void) {
    long t0, t1, t2;
    apply_scene(2);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    t0 = now_ms();
    wfcCommit(dev, ctx, WFC_TRUE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    t1 = now_ms();
    wfcCompose(dev, ctx, WFC_TRUE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    t2 = now_ms();
    printf("wfc-demo: scene D frame time, milliseconds: commit %ld, compose %ld\n", t1 - t0,
           t2 - t1);
    printf("wfc-demo: scene D committed\n");
    fflush(stdout);
    snapshot_pause();
    return 0;
}

/* Scene C: one element, the whole window of the first revision on the whole
 * screen with no turn, mask or transparency (the service shows it straight from
 * the window's buffer, a frame of no band). */
static int scene_c(void) {
    WFCNativeStreamType id_s = 0;
    WFCSource src;
    WFCint rect[4] = {0, 0, 640, 400};
    WFCfloat from[4] = {0, 0, 640, 400};
    pid_s = start_producer("s");
    CHECK(pid_s > 0);
    CHECK(next_stream(&id_s) == 0);
    pause_ns(700000000L);
    src = wfcCreateSourceFromStream(dev, ctx, id_s, NULL);
    CHECK(src != WFC_INVALID_HANDLE);
    counters(3);
    wfcRemoveElement(dev, element[1]);
    wfcRemoveElement(dev, element[2]);
    wfcSetContextAttribi(dev, ctx, WFC_CONTEXT_BG_COLOR, 0x000000FF);
    wfcSetElementAttribi(dev, element[0], WFC_ELEMENT_SOURCE, (WFCint)src);
    wfcSetElementAttribfv(dev, element[0], WFC_ELEMENT_SOURCE_RECTANGLE, 4, from);
    wfcSetElementAttribiv(dev, element[0], WFC_ELEMENT_DESTINATION_RECTANGLE, 4, rect);
    wfcSetElementAttribi(dev, element[0], WFC_ELEMENT_SOURCE_ROTATION, WFC_ROTATION_0);
    wfcSetElementAttribi(dev, element[0], WFC_ELEMENT_SOURCE_FLIP, 0);
    wfcSetElementAttribi(dev, element[0], WFC_ELEMENT_SOURCE_SCALE_FILTER, WFC_SCALE_FILTER_NONE);
    wfcSetElementAttribi(dev, element[0], WFC_ELEMENT_TRANSPARENCY_TYPES, 0);
    wfcSetElementAttribi(dev, element[0], WFC_ELEMENT_MASK, 0);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    wfcCommit(dev, ctx, WFC_TRUE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    wfcCompose(dev, ctx, WFC_TRUE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    counters(4);
    printf("wfc-demo: scene C committed\n");
    fflush(stdout);
    snapshot_pause();
    return 0;
}

static int finish(void) {
    int status = 0;
    kill(pid_a, SIGKILL);
    kill(pid_b, SIGKILL);
    kill(pid_s, SIGKILL);
    waitpid(pid_a, &status, 0);
    waitpid(pid_b, &status, 0);
    waitpid(pid_s, &status, 0);
    wfcDestroyElement(dev, element[0]);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    wfcDestroyElement(dev, element[0]);
    CHECK(wfcGetError(dev) == WFC_ERROR_BAD_HANDLE);
    wfcDestroySource(dev, source[0]);
    wfcDestroyMask(dev, mask);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    wfcDestroyContext(dev, ctx);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    wfcCommit(dev, ctx, WFC_FALSE);
    CHECK(wfcGetError(dev) == WFC_ERROR_BAD_HANDLE);
    CHECK(wfcDestroyDevice(dev) == WFC_ERROR_NONE);
    CHECK(wfcGetError(dev) == WFC_ERROR_BAD_DEVICE);
    CHECK(wfcDestroyDevice(dev) == WFC_ERROR_BAD_DEVICE);
    CHECK(stafeto_window_close(0) == 0);
    printf("wfc-demo: the device is destroyed and its handles are gone\n");
    return 0;
}

static int run_scene(int probe) {
    CHECK(before_the_device() == 0);
    CHECK(describe_device() == 0);
    CHECK(context_checks() == 0);
    CHECK(streams_and_sources() == 0);
    CHECK(elements_and_order() == 0);
    if (probe) CHECK(child_has_no_device() == 0);
    if (!probe) return commits(-1);
    CHECK(commits(COMMITS) == 0);
    CHECK(changes(CHANGES) == 0);
    CHECK(scene_d_frame() == 0);
    CHECK(scene_c() == 0);
    CHECK(finish() == 0);
    return 0;
}

/* The scenes of --gles (GLES_* of tools/wfc-ref/src/lib.rs). */
#define GLES_SIZE 160
#define GLES_CUBE_X 240
#define GLES_CUBE_Y 120
#define GLES_FIELD_X 440
#define GLES_FIELD_Y 120
#define BG_G 0x203040FF

static pid_t pid_cube, pid_field;

/* Starts `program` with its arguments and the write end of a pipe as the
 * argument after `hold`; the read end is in *read_end. The demo keeps no write
 * end, so a program that dies makes the read end end. */
static pid_t start_holder(const char *program, const char *const *argv_head, int count, int *read_end) {
    int fds[2];
    char hold[16];
    char *argv[16];
    pid_t pid = 0;
    if (pipe(fds) != 0) return -1;
    snprintf(hold, sizeof hold, "%d", fds[1]);
    for (int i = 0; i < count; i++) argv[i] = (char *)argv_head[i];
    argv[count] = (char *)"--hold";
    argv[count + 1] = hold;
    argv[count + 2] = NULL;
    /* The holder is a best-effort client that draws on the CPU: an ordinary program
     * (SCHED_OTHER), below this one and every interactive level, its load and its teardown
     * too. */
    posix_spawnattr_t attr;
    struct sched_param param = {.sched_priority = 0};
    if (posix_spawnattr_init(&attr) != 0) return -1;
    if (posix_spawnattr_setschedpolicy(&attr, SCHED_OTHER) != 0 ||
        posix_spawnattr_setschedparam(&attr, &param) != 0 ||
        posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSCHEDULER | POSIX_SPAWN_SETSCHEDPARAM) != 0) {
        posix_spawnattr_destroy(&attr);
        return -1;
    }
    int spawned = posix_spawn(&pid, program, NULL, &attr, argv, environ);
    posix_spawnattr_destroy(&attr);
    if (spawned != 0) return -1;
    close(fds[1]);
    *read_end = fds[0];
    return pid;
}

/* Waits for the byte the holder writes once it holds its last frame. */
static int wait_held(int read_end) {
    char byte = 0;
    return read(read_end, &byte, 1) == 1 && byte == 'h' ? 0 : 1;
}

/* One element of the scene G: window `source`, `src` in its points, `dst` on the screen. */
static void gles_element(WFCElement e, WFCSource source, WFCint rotation, const WFCint *dst) {
    WFCfloat src[4] = {0, 0, GLES_SIZE, GLES_SIZE};
    wfcSetElementAttribi(dev, e, WFC_ELEMENT_SOURCE, (WFCint)source);
    wfcSetElementAttribfv(dev, e, WFC_ELEMENT_SOURCE_RECTANGLE, 4, src);
    wfcSetElementAttribiv(dev, e, WFC_ELEMENT_DESTINATION_RECTANGLE, 4, dst);
    wfcSetElementAttribi(dev, e, WFC_ELEMENT_SOURCE_ROTATION, rotation);
    wfcSetElementAttribi(dev, e, WFC_ELEMENT_SOURCE_FLIP, 0);
    wfcSetElementAttribi(dev, e, WFC_ELEMENT_SOURCE_SCALE_FILTER, WFC_SCALE_FILTER_NONE);
    wfcSetElementAttribi(dev, e, WFC_ELEMENT_TRANSPARENCY_TYPES, 0);
    wfcSetElementAttribi(dev, e, WFC_ELEMENT_MASK, 0);
}

/* Commits the scene and has the service compose it once, waiting until the frame
 * is on the screen (the context is not active), then prints `line`. */
static int gles_commit(const char *line) {
    wfcCommit(dev, ctx, WFC_TRUE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    wfcCompose(dev, ctx, WFC_TRUE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    printf("wfc-demo: %s\n", line);
    fflush(stdout);
    snapshot_pause();
    return 0;
}

/* The load of the cube beside a window with no GLES (--gles --quick, under -icount): a
 * paced client of 60 Hz in a window of its own posts a moving stripe each period, first
 * alone and then while the cube draws in its window. For each post it takes the time
 * from the post to the free bit of the buffer the window showed before (the wait an
 * eglSwapInterval(1) makes), and the lateness of its own wake-up. A frame is late when
 * that time is over one period. The two lines are compared by the probe. */
#define LOAD_PERIOD_NS 16666667ULL
#define LOAD_W 160
#define LOAD_H 100
#define LOAD_CUBE_FRAMES_MAX 3000

static uint64_t mono_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}

static void sleep_until_ns(uint64_t at) {
    struct timespec t = {(time_t)(at / 1000000000ULL), (long)(at % 1000000000ULL)};
    clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL);
}

/* One phase of the paced client: `frames` posts, or posts until `stop_fd` is readable (the
 * cube holds its last frame) at most LOAD_CUBE_FRAMES_MAX. Prints the phase's line. */
/* The posts so far over all phases: the buffer a post uses goes on across the phases, so
 * that a phase does not begin with the buffer the last one left on show. */
static unsigned posted_before;

static int paced_phase(const char *name, int frames, int stop_fd, int *posts_out) {
    struct stafeto_window w;
    uint64_t t0 = mono_ns() + 2 * LOAD_PERIOD_NS;
    uint64_t take_max = 0, take_sum = 0, wake_max = 0, lag_max = 0;
    unsigned over1 = 0, over2 = 0, posts = 0, replaced = 0, overruns = 0;
    int limit = stop_fd >= 0 ? LOAD_CUBE_FRAMES_MAX : frames;

    CHECK(stafeto_window_info(0, &w) == 0);
    for (int k = 0; k < limit; k++) {
        uint32_t free_bits = 0;
        unsigned n = posted_before + (unsigned)k;
        unsigned b = n % w.buffers, prev = (n + w.buffers - 1) % w.buffers;
        uint64_t due = t0 + (uint64_t)k * LOAD_PERIOD_NS, woke, posted, took;

        if (stop_fd >= 0) {
            struct pollfd p = {stop_fd, POLLIN, 0};
            if (poll(&p, 1, 0) > 0) break;
        }
        /* A wake-up is measured only after a real sleep: a post that is already due when
         * the loop gets to it (the client was busy or starved) counts as an overrun and has no wake-up to measure. */
        {
            uint64_t before = mono_ns();
            if (before >= due) {
                overruns++;
                woke = before;
            } else {
                sleep_until_ns(due);
                woke = mono_ns();
                if (woke > due && woke - due > wake_max) wake_max = woke - due;
            }
        }
        if (!(stafeto_window_free_buffers(0) & (1u << b)))
            CHECK(stafeto_window_wait_free(0, 1u << b, 1000000000ULL, &free_bits) == 0);
        for (int y = 0; y < 8; y++) {
            uint32_t *row = (uint32_t *)((char *)w.pixels[b] + (size_t)((k * 9 + y) % LOAD_H) * w.stride);
            for (int x = 0; x < LOAD_W; x++) row[x] = 0x00C04020u | (uint32_t)(k & 0x3F) << 8;
        }
        CHECK(stafeto_window_post(0, b, NULL, 0) == 0);
        posted = mono_ns();
        posts++;
        if (k == 0) continue;
        if (stafeto_window_wait_free(0, 1u << prev, 1000000000ULL, &free_bits) != 0) {
            replaced++;
            continue;
        }
        took = mono_ns() - posted;
        /* The release against the time the post was due: independent of the phase
         * of the compositor's frame. */
        if (posted + took > due && posted + took - due > lag_max) lag_max = posted + took - due;
        take_sum += took;
        if (took > take_max) take_max = took;
        if (took > LOAD_PERIOD_NS) over1++;
        if (took > 2 * LOAD_PERIOD_NS) over2++;
    }
    printf("wfc-demo: load %s posts %u late %u late2 %u take max %llu us mean %llu us wake max %llu us unfreed %u lag max %llu us overrun %u\n",
           name, posts, over1, over2, (unsigned long long)(take_max / 1000),
           (unsigned long long)(posts > 1 ? take_sum / (posts - 1) / 1000 : 0),
           (unsigned long long)(wake_max / 1000), replaced, (unsigned long long)(lag_max / 1000), overruns);
    posted_before += posts;
    if (posts_out) *posts_out = (int)posts;
    fflush(stdout);
    return 0;
}

/* The bytes the process service has left in its pool (Pool, kind 33). */
extern unsigned long long stafeto_probe_pool(void);

static int run_load(void) {
    static const char *const cube_argv[] = {"gles-cube", "--window-run", "--size", "160",
                                            "--frames", "6", "--stamps"};
    struct stafeto_window w;
    WFCNativeStreamType id_p = 0, id_c = 0;
    WFCSource source_p, source_c;
    WFCElement plain, cube;
    WFCint plain_at[4] = {20, 20, LOAD_W, LOAD_H};
    WFCint cube_at[4] = {GLES_CUBE_X, GLES_CUBE_Y, GLES_SIZE, GLES_SIZE};
    WFCfloat src[4] = {0, 0, LOAD_W, LOAD_H};
    int cube_pipe = -1, status = 0, cube_posts = 0;
    pid_t pid;
    /* The pool before the cube starts: when the cube is killed and waited for, the
     * quota of its process and the pages of its image are back: the service's reaper
     * closes the image's objects and waits for the pages before the end is told. */
    unsigned long long pool_before = stafeto_probe_pool();

    printf("wfc-demo: load starts\n");
    fflush(stdout);
    CHECK(stafeto_window_open(20, 20, LOAD_W, LOAD_H, STAFETO_WINDOW_XRGB8888, 3, 0, &w) == 0);
    CHECK(next_stream(&id_p) == 0);
    source_p = wfcCreateSourceFromStream(dev, ctx, id_p, NULL);
    CHECK(source_p != WFC_INVALID_HANDLE);
    plain = wfcCreateElement(dev, ctx, NULL);
    CHECK(plain != WFC_INVALID_HANDLE);
    wfcSetElementAttribi(dev, plain, WFC_ELEMENT_SOURCE, (WFCint)source_p);
    wfcSetElementAttribfv(dev, plain, WFC_ELEMENT_SOURCE_RECTANGLE, 4, src);
    wfcSetElementAttribiv(dev, plain, WFC_ELEMENT_DESTINATION_RECTANGLE, 4, plain_at);
    wfcInsertElement(dev, plain, WFC_INVALID_HANDLE);
    wfcCommit(dev, ctx, WFC_TRUE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    wfcActivate(dev, ctx);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    pid = start_holder("/bin/gles-cube", cube_argv, 7, &cube_pipe);
    CHECK(pid > 0);
    CHECK(next_stream(&id_c) == 0);
    source_c = wfcCreateSourceFromStream(dev, ctx, id_c, NULL);
    CHECK(source_c != WFC_INVALID_HANDLE);
    cube = wfcCreateElement(dev, ctx, NULL);
    CHECK(cube != WFC_INVALID_HANDLE);
    gles_element(cube, source_c, WFC_ROTATION_0, cube_at);
    wfcInsertElement(dev, cube, plain);
    wfcCommit(dev, ctx, WFC_TRUE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    CHECK(paced_phase("cube", 0, cube_pipe, &cube_posts) == 0);
    CHECK(wait_held(cube_pipe) == 0);
    printf("wfc-demo: load the cube held its last frame\n");
    fflush(stdout);

    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    close(cube_pipe);
    {
        /* The kernel passes each freed page of the image on to the payer at once. The
         * pages of the child's shell come back with the shell, which may go a little
         * after waitpid answers: the pool is whole within a bound or the demo fails. */
        unsigned long long pool_after = stafeto_probe_pool();
        long long first_short = (long long)(pool_before - pool_after);
        long settle_start = now_ms();
        while (pool_after != pool_before && now_ms() - settle_start < 500) {
            pause_ns(1000000L);
            pool_after = stafeto_probe_pool();
        }
        printf("wfc-demo: load pool before %llu after %llu settled in %ld ms, first read short by %lld\n",
               pool_before, pool_after, now_ms() - settle_start, first_short);
        fflush(stdout);
        int late = pool_after != pool_before;
        /* A pool that stayed short is watched further before the demo fails, so that the
         * trace of the teardown (gles-probe teardown-trace) shows who let go last. */
        while (pool_after != pool_before && now_ms() - settle_start < 10000) {
            pause_ns(10000000L);
            pool_after = stafeto_probe_pool();
        }
        if (late) {
            printf("wfc-demo: load pool late: after %llu at %ld ms\n", pool_after,
                   now_ms() - settle_start);
            fflush(stdout);
        }
        CHECK(pool_before != 0 && !late);
    }
    /* The quiet phase after the cube's, as many posts as the cube's phase had. */
    wfcRemoveElement(dev, cube);
    wfcCommit(dev, ctx, WFC_TRUE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    CHECK(paced_phase("quiet", cube_posts, -1, NULL) == 0);
    wfcDeactivate(dev, ctx);
    wfcRemoveElement(dev, plain);
    wfcDestroyElement(dev, cube);
    wfcDestroyElement(dev, plain);
    wfcDestroySource(dev, source_c);
    wfcDestroySource(dev, source_p);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    CHECK(stafeto_window_close(0) == 0);
    printf("wfc-demo: load ok\n");
    fflush(stdout);
    return 0;
}

/* The scenes of --gles: the cube's window alone at the middle, both windows as
 * they are, and the cube turned and scaled by one half beside the field. */
static int run_gles(void) {
    static const char *const cube_argv[] = {"gles-cube", "--window-run", "--size", "160", "--frames", "6", "--stamps"};
    static const char *const field_argv[] = {"gles3-demo", "--probe", "--size", "160"};
    WFCNativeStreamType id_cube = 0, id_field = 0;
    WFCSource source_cube, source_field;
    WFCElement cube, field;
    WFCint cube_at[4] = {GLES_CUBE_X, GLES_CUBE_Y, GLES_SIZE, GLES_SIZE};
    WFCint field_at[4] = {GLES_FIELD_X, GLES_FIELD_Y, GLES_SIZE, GLES_SIZE};
    WFCint turned_at[4] = {100, 160, GLES_SIZE / 2, GLES_SIZE / 2};
    int cube_pipe = -1, field_pipe = -1, status = 0;

    CHECK(describe_device() == 0);
    CHECK(context_checks() == 0);
    wfcSetContextAttribi(dev, ctx, WFC_CONTEXT_BG_COLOR, 0x000000FF);
    if (quick) CHECK(run_load() == 0);
    pid_cube = start_holder("/bin/gles-cube", cube_argv, quick ? 7 : 6, &cube_pipe);
    CHECK(pid_cube > 0);
    CHECK(next_stream(&id_cube) == 0);
    source_cube = wfcCreateSourceFromStream(dev, ctx, id_cube, NULL);
    CHECK(source_cube != WFC_INVALID_HANDLE);
    cube = wfcCreateElement(dev, ctx, NULL);
    CHECK(cube != WFC_INVALID_HANDLE);
    gles_element(cube, source_cube, WFC_ROTATION_0, cube_at);
    wfcInsertElement(dev, cube, WFC_INVALID_HANDLE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    wfcCommit(dev, ctx, WFC_TRUE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    wfcActivate(dev, ctx);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    printf("wfc-demo: gles the window of the cube is an element of the active context\n");
    fflush(stdout);
    /* The cube checks the platform of EGL, swaps six frames and holds. */
    CHECK(wait_held(cube_pipe) == 0);
    printf("wfc-demo: gles the cube holds its last frame\n");
    fflush(stdout);
    snapshot_pause();

    pid_field = start_holder("/bin/gles3-demo", field_argv, 4, &field_pipe);
    CHECK(pid_field > 0);
    CHECK(next_stream(&id_field) == 0);
    CHECK(id_field != id_cube);
    source_field = wfcCreateSourceFromStream(dev, ctx, id_field, NULL);
    CHECK(source_field != WFC_INVALID_HANDLE);
    field = wfcCreateElement(dev, ctx, NULL);
    CHECK(field != WFC_INVALID_HANDLE);
    gles_element(field, source_field, WFC_ROTATION_0, field_at);
    wfcInsertElement(dev, field, cube);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    wfcCommit(dev, ctx, WFC_TRUE);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    CHECK(wait_held(field_pipe) == 0);
    printf("wfc-demo: gles both windows are shown as they are\n");
    fflush(stdout);
    snapshot_pause();

    /* The scene G, composed on request: the windows hold their last frames. */
    wfcDeactivate(dev, ctx);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    wfcSetContextAttribi(dev, ctx, WFC_CONTEXT_BG_COLOR, (WFCint)BG_G);
    gles_element(cube, source_cube, WFC_ROTATION_90, turned_at);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    CHECK(gles_commit("gles scene G committed") == 0);

    kill(pid_cube, SIGKILL);
    kill(pid_field, SIGKILL);
    waitpid(pid_cube, &status, 0);
    waitpid(pid_field, &status, 0);
    wfcDestroyContext(dev, ctx);
    CHECK(wfcGetError(dev) == WFC_ERROR_NONE);
    CHECK(wfcDestroyDevice(dev) == WFC_ERROR_NONE);
    printf("wfc-demo: the programs are gone and the device is destroyed\n");
    return 0;
}

int main(int argc, char **argv) {
    int probe = 0, gles = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--probe") == 0) probe = 1;
        else if (strcmp(argv[i], "--gles") == 0) gles = 1;
        else if (strcmp(argv[i], "--quick") == 0) quick = 1;
        else if (strcmp(argv[i], "child") == 0) {
            /* The session of a spawned child is a clone with no scene mark. */
            return wfcCreateDevice(WFC_DEFAULT_DEVICE_ID, NULL) == WFC_INVALID_HANDLE ? 0 : 21;
        }
    }
    /* The compositor's client runs above the ordinary programs, the holders among them. */
    struct sched_param own = {.sched_priority = 32};
    if (sched_setscheduler(0, SCHED_RR, &own) != 0) {
        printf("wfc-demo: no real-time priority: errno %d\n", errno);
        return 1;
    }
    int status = gles ? run_gles() : run_scene(probe);
    if (status == 0 && (probe || gles)) printf("wfc-demo: ok\n");
    return status;
}
