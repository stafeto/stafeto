/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

#define _GNU_SOURCE 1
#include <errno.h>
#include <fenv.h>
#include <float.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

#pragma STDC FENV_ACCESS ON

_Static_assert(sizeof(long double) == 16, "AArch64 long double uses binary128");
_Static_assert(LDBL_MANT_DIG == 113, "long double header must describe binary128");
_Static_assert(LDBL_DIG == __LDBL_DIG__, "LDBL_DIG of binary128");
_Static_assert(DECIMAL_DIG == __DECIMAL_DIG__, "DECIMAL_DIG of binary128");
_Static_assert(LDBL_DECIMAL_DIG == __LDBL_DECIMAL_DIG__, "LDBL_DECIMAL_DIG of binary128");
_Static_assert(LDBL_MAX_10_EXP == __LDBL_MAX_10_EXP__, "LDBL_MAX_10_EXP of binary128");
_Static_assert(LDBL_MIN_10_EXP == __LDBL_MIN_10_EXP__, "LDBL_MIN_10_EXP of binary128");
_Static_assert(LDBL_MAX_EXP == __LDBL_MAX_EXP__, "LDBL_MAX_EXP of binary128");
_Static_assert(LDBL_MIN_EXP == __LDBL_MIN_EXP__, "LDBL_MIN_EXP of binary128");

#define CHECK(test) do { if (!(test)) { \
    printf("posix-math: FAIL line %d: %s errno %d\n", __LINE__, #test, errno); \
    fflush(stdout); _exit(1); \
} } while (0)

static void scalar(void) {
    volatile float f = 9.0f;
    volatile double d = 9.0;
    volatile long double l = 9.0L;
    CHECK(sqrtf(f) == 3.0f && sqrt(d) == 3.0 && sqrtl(l) == 3.0L);
    CHECK(fabsf(sinf(0.5f) - 0.47942554f) < 0x1p-22f);
    CHECK(fabs(sin(0.5) - 0.479425538604203) < 0x1p-50);
    CHECK(fabsl(sinl(0.5L) - 0.479425538604203000273287935215571388L) < 0x1p-108L);
    volatile long double extra = 0x1p-60L;
    volatile long double root = 1.0L + extra;
    volatile long double square = root * root;
    CHECK(sqrtl(square) == root && sqrtl(square) != (long double)sqrt((double)square));
    CHECK(ldexpl(1.0L, 100) + 1.0L != ldexpl(1.0L, 100));
    CHECK(powl(2.0L, 3.0L) == 8.0L && expl(0.0L) == 1.0L && logl(1.0L) == 0.0L);
    /* The product's low bits survive only a genuinely fused operation. */
    volatile float af = 1.0f + 0x1p-13f, bf = 1.0f - 0x1p-13f;
    volatile double ad = 1.0 + 0x1p-27, bd = 1.0 - 0x1p-27;
    volatile long double al = 1.0L + 0x1p-57L, bl = 1.0L - 0x1p-57L;
    CHECK(fmaf(af, bf, -1.0f) == -0x1p-26f);
    CHECK(fma(ad, bd, -1.0) == -0x1p-54);
    CHECK(fmal(al, bl, -1.0L) == -0x1p-114L);
    puts("posix-math: float double and binary128 long double ok");
}

/* The limits of long double in float.h are the compiler's own for binary128
 * (an x87 value would differ): the constants, and what they mean. */
static void long_double_limits(void) {
    volatile long double one = 1.0L, half = LDBL_EPSILON / 2, max = LDBL_MAX, min = LDBL_MIN;
    CHECK(LDBL_EPSILON == __LDBL_EPSILON__ && LDBL_MAX == __LDBL_MAX__ && LDBL_MIN == __LDBL_MIN__);
    CHECK(LDBL_TRUE_MIN == __LDBL_DENORM_MIN__);
    CHECK(one + LDBL_EPSILON != one);
    CHECK(one + half == one);
    CHECK(max > 1.0e4900L && max * 2.0L == INFINITY);
    CHECK(min < 1.0e-4900L && min > 0.0L && min / 2 > 0.0L);
    CHECK(feclearexcept(FE_ALL_EXCEPT) == 0);
    puts("posix-math: long double constants of binary128 ok");
}

static void special(void) {
    volatile float zf = -0.0f;
    volatile double zd = -0.0;
    volatile long double zl = -0.0L;
    CHECK(signbit(sqrtf(zf)) && signbit(sqrt(zd)) && signbit(sqrtl(zl)));
    CHECK(signbit(copysignf(1.0f, zf)) && signbit(copysign(1.0, zd)) && signbit(copysignl(1.0L, zl)));
    CHECK(!signbit(fabsf(zf)) && !signbit(fabs(zd)) && !signbit(fabsl(zl)));
    CHECK(isnan(nanf("")) && isnan(nan("")) && isnan(nanl("")));
    CHECK(isinf(INFINITY) && !signbit(INFINITY));
    puts("posix-math: NaN and signed zero ok");
}

/* Tiny results raise UNDERFLOW with INEXACT (C23 F.10, libc-test math/asin,
 * atan, atan2 and fma): the argument is subnormal, the answer is the argument
 * or a subnormal. Each call runs with clear flags. */
static int raised(int mask) {
    int flags = fetestexcept(FE_ALL_EXCEPT);
    return (flags & mask) == mask && (flags & (FE_INVALID | FE_DIVBYZERO | FE_OVERFLOW)) == 0;
}

static void underflow_flags(void) {
    volatile double dmin = 0x0.0000000000001p-1022, dhalf = 0x0.8p-1022;
    volatile float fmin = 0x1p-149f, fhalf = 0x1p-127f;
    volatile double one = 1.0, big = 0x1p1023;
    volatile float fone = 1.0f, fbig = 0x1p127f;
    const int both = FE_UNDERFLOW | FE_INEXACT;
    CHECK(fesetround(FE_TONEAREST) == 0);
#define FLAGS(name, call) do { \
    CHECK(feclearexcept(FE_ALL_EXCEPT) == 0); \
    volatile double r_ = (double)(call); (void)r_; \
    if (!raised(both)) { \
        printf("posix-math: FAIL line %d: %s flags %#x\n", __LINE__, name, \
               fetestexcept(FE_ALL_EXCEPT)); \
        fflush(stdout); _exit(1); \
    } \
} while (0)
    FLAGS("asin", asin(dmin));
    FLAGS("asin", asin(-dhalf));
    FLAGS("asinf", asinf(fmin));
    FLAGS("asinf", asinf(-fhalf));
    FLAGS("atan", atan(dmin));
    FLAGS("atan", atan(-dhalf));
    FLAGS("atanf", atanf(fmin));
    FLAGS("atan2", atan2(dhalf, one));
    FLAGS("atan2", atan2(one, big));
    FLAGS("atan2f", atan2f(fhalf, fone));
    FLAGS("atan2f", atan2f(fone, fbig));
    /* A normal result of the same functions raises INEXACT only. */
    CHECK(feclearexcept(FE_ALL_EXCEPT) == 0);
    volatile double quarter = asin(0.25); (void)quarter;
    CHECK(fetestexcept(FE_ALL_EXCEPT) == FE_INEXACT);
    /* fma: the tiny result of a fused operation under each rounding mode. */
    const int modes[] = {FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO};
    for (unsigned i = 0; i < 4; ++i) {
        CHECK(fesetround(modes[i]) == 0);
        volatile double a = 0x1.000000001p-1000, b = 0x1.000000001p-30, c = -0x0.00000000001p-1022;
        FLAGS("fma", fma(a, b, c));
    }
    for (unsigned i = 0; i < 4; ++i) {
        CHECK(fesetround(modes[i]) == 0);
        volatile float af = 0x1p-120f, bf = 0x1p-120f, cf = 0x1p-149f;
        FLAGS("fmaf", fmaf(af, bf, cf));
    }
    CHECK(fesetround(FE_TONEAREST) == 0);
    CHECK(feclearexcept(FE_ALL_EXCEPT) == 0);
    /* fmal rounds once at 113 bits: (1+2^-112)^2-1 is 2^-111 plus a tie that
     * goes to the even neighbour. Binary128 arithmetic is software and rounds
     * to nearest only, so the directed modes are not checked for it. */
    volatile long double e = 0x1p-112L, x = 1.0L + e, m = -1.0L;
    CHECK(fmal(x, x, m) == 0x1p-111L);
    /* A subnormal binary128 result keeps all its bits: 2^-16400 + 2^-16494. */
    volatile long double tiny = 0x1p-8200L, least = 0x1p-16494L;
    CHECK(fmal(tiny, tiny, least) == 0x1p-16400L + 0x1p-16494L);
    CHECK(fesetround(FE_TONEAREST) == 0);
    CHECK(feclearexcept(FE_ALL_EXCEPT) == 0);
#undef FLAGS
    puts("posix-math: underflow flags of asin atan atan2 fma ok");
}

/* exp10 is pow(10, x) rounded from double (the table of exact powers aside):
 * against the binary128 exp10l over a sweep, its error is at most one ulp. */
static void exp10_accuracy(void) {
    double worst = 0.0, worst_float = 0.0;
    CHECK(exp10(3.0) == 1000.0 && exp10(22.0) == 1e22 && exp10(-1.0) != 0.0);
    for (int k = 0; k <= 20000; ++k) {
        volatile double x = -300.0 + k * 0.03;
        volatile long double ref = exp10l(x);
        double got = exp10(x);
        double ulp = (double)(ref - (long double)got) / (double)(ref * 0x1p-52L);
        if (ulp < 0) ulp = -ulp;
        if (ulp > worst) worst = ulp;
        if (k % 8 == 0 && fabs(x) < 37.0) {
            volatile float xf = (float)x;
            long double reff = exp10l(xf);
            float gotf = exp10f(xf);
            double ulpf = (double)(reff - (long double)gotf) / (double)(reff * 0x1p-23L);
            if (ulpf < 0) ulpf = -ulpf;
            if (ulpf > worst_float) worst_float = ulpf;
        }
    }
    printf("posix-math: exp10 worst error %.3f ulp, exp10f %.3f ulp\n", worst, worst_float);
    CHECK(worst <= 1.0 && worst_float <= 1.0);
    CHECK(pow10(2.0) == 100.0 && pow10f(2.0f) == 100.0f && pow10l(2.0L) == 100.0L);
    CHECK(feclearexcept(FE_ALL_EXCEPT) == 0);
    volatile double quiet = NAN;
    CHECK(isnan(exp10(quiet)) && fetestexcept(FE_INVALID) == 0);
    puts("posix-math: exp10 accuracy ok");
}

static double rounded(double x) {
    volatile double value = x;
    return rint(value);
}

static void environment(void) {
    CHECK(math_errhandling == MATH_ERREXCEPT);
    fenv_t saved;
    CHECK(fegetenv(&saved) == 0);
    const int modes[] = {FE_TONEAREST, FE_TOWARDZERO, FE_UPWARD, FE_DOWNWARD};
    const int rounds[] = {1, 0, 2, 3};
    const double positive[] = {2.0, 1.0, 2.0, 1.0};
    const double negative[] = {-2.0, -1.0, -1.0, -2.0};
    for (unsigned i = 0; i < 4; ++i) {
        CHECK(fesetround(modes[i]) == 0 && fegetround() == modes[i]);
        CHECK(FLT_ROUNDS == rounds[i]);
        CHECK(rounded(1.5) == positive[i] && rounded(-1.5) == negative[i]);
        CHECK(feclearexcept(FE_ALL_EXCEPT) == 0);
        volatile double half = 1.5;
        CHECK(nearbyint(half) == positive[i]);
        CHECK((fetestexcept(FE_INEXACT) & FE_INEXACT) == 0);
        CHECK(rounded(half) == positive[i]);
        CHECK((fetestexcept(FE_INEXACT) & FE_INEXACT) != 0);
    }
    CHECK(fesetround(FE_TONEAREST) == 0 && feclearexcept(FE_ALL_EXCEPT) == 0);
    volatile double pole_zero = 0.0;
    volatile double logarithm = log(pole_zero);
    CHECK(isinf(logarithm) && signbit(logarithm));
    CHECK((fetestexcept(FE_DIVBYZERO) & FE_DIVBYZERO) != 0);
    CHECK(feclearexcept(FE_ALL_EXCEPT) == 0);
    volatile double positive_exponent = 13.37;
    volatile double zero_power = pow(pole_zero, positive_exponent);
    CHECK(zero_power == 0.0 && !signbit(zero_power));
    CHECK((fetestexcept(FE_DIVBYZERO) & FE_DIVBYZERO) == 0);
    CHECK(feclearexcept(FE_ALL_EXCEPT) == 0);
    volatile double negative_one = -1.0;
    CHECK(isnan(sqrt(negative_one)));
    CHECK((fetestexcept(FE_INVALID) & FE_INVALID) != 0);
    CHECK(feclearexcept(FE_ALL_EXCEPT) == 0);
    volatile double one = 1.0, zero = 0.0;
    volatile double infinity = one / zero;
    CHECK(isinf(infinity) && !signbit(infinity));
    CHECK((fetestexcept(FE_DIVBYZERO) & FE_DIVBYZERO) != 0);
    fexcept_t flag;
    CHECK(fegetexceptflag(&flag, FE_DIVBYZERO) == 0);
    CHECK(feclearexcept(FE_ALL_EXCEPT) == 0);
    CHECK(fesetexceptflag(&flag, FE_DIVBYZERO) == 0);
    CHECK(fetestexcept(FE_ALL_EXCEPT) == FE_DIVBYZERO);
    fenv_t held;
    CHECK(feholdexcept(&held) == 0 && fetestexcept(FE_ALL_EXCEPT) == 0);
    CHECK(feraiseexcept(FE_INVALID) == 0 && feupdateenv(&held) == 0);
    CHECK(fetestexcept(FE_INVALID | FE_DIVBYZERO) == (FE_INVALID | FE_DIVBYZERO));
    CHECK(fesetenv(&saved) == 0);
    puts("posix-math: rounding and exceptions ok");
}

static unsigned turn;
static unsigned started;
static unsigned failed;

static int pause_turn(unsigned wanted) {
    const struct timespec delay = {0, 1000000};
    for (unsigned i = 0; i < 10000; ++i) {
        if (__atomic_load_n(&turn, __ATOMIC_ACQUIRE) == wanted)
            return 1;
        if (__atomic_load_n(&failed, __ATOMIC_RELAXED))
            return 0;
        if (nanosleep(&delay, NULL) != 0 && errno != EINTR)
            return 0;
    }
    return 0;
}

static void *worker(void *argument) {
    unsigned id = (unsigned)(unsigned long)argument;
    const int mode = id == 0 ? FE_UPWARD : FE_DOWNWARD;
    const int flag = id == 0 ? FE_INVALID : FE_DIVBYZERO;
    /* A new thread receives its creator's environment before changing it. */
    if (fegetround() != FE_TOWARDZERO || fetestexcept(FE_ALL_EXCEPT) != FE_OVERFLOW)
        goto fail;
    if (fesetround(mode) != 0 || feclearexcept(FE_ALL_EXCEPT) != 0 || feraiseexcept(flag) != 0)
        goto fail;
    __atomic_fetch_add(&started, 1, __ATOMIC_RELEASE);
    for (unsigned i = 0; i < 32; ++i) {
        if (!pause_turn(2 * i + id))
            goto fail;
        if (fegetround() != mode || fetestexcept(FE_ALL_EXCEPT) != flag)
            goto fail;
        /* nearbyint checks the retained mode without adding an exception. */
        volatile double half = 1.5;
        if (nearbyint(half) != (id == 0 ? 2.0 : 1.0) || fetestexcept(FE_ALL_EXCEPT) != flag)
            goto fail;
        __atomic_store_n(&turn, 2 * i + id + 1, __ATOMIC_RELEASE);
    }
    return NULL;
fail:
    __atomic_store_n(&failed, 1, __ATOMIC_RELEASE);
    return (void *)1;
}

static void threads(void) {
    fenv_t saved;
    CHECK(fegetenv(&saved) == 0);
    CHECK(fesetround(FE_TOWARDZERO) == 0 && feclearexcept(FE_ALL_EXCEPT) == 0);
    CHECK(feraiseexcept(FE_OVERFLOW) == 0);
    pthread_t workers[2];
    CHECK(pthread_create(&workers[0], NULL, worker, (void *)0) == 0);
    CHECK(pthread_create(&workers[1], NULL, worker, (void *)1) == 0);
    for (unsigned i = 0; i < 2; ++i) {
        void *result = (void *)1;
        CHECK(pthread_join(workers[i], &result) == 0 && result == NULL);
    }
    CHECK(__atomic_load_n(&started, __ATOMIC_ACQUIRE) == 2);
    CHECK(__atomic_load_n(&turn, __ATOMIC_ACQUIRE) == 64);
    CHECK(!__atomic_load_n(&failed, __ATOMIC_ACQUIRE));
    CHECK(fegetround() == FE_TOWARDZERO && fetestexcept(FE_ALL_EXCEPT) == FE_OVERFLOW);
    CHECK(fesetenv(&saved) == 0);
    puts("posix-math: thread floating-point isolation ok");
}

int main(void) {
    CHECK(fesetenv(FE_DFL_ENV) == 0);
    scalar();
    long_double_limits();
    special();
    underflow_flags();
    exp10_accuracy();
    environment();
    threads();
    puts("posix-math: done failures 0");
    return 0;
}
