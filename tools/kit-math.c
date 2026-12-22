/* A program built with the kit under -D_GNU_SOURCE: the BSD and GNU names of
   math.h that musl declares are declared, defined and right. */
#include <math.h>
#include <stdio.h>

static int near(double got, double want, double ulps)
{
    return fabs(got - want) <= ulps * fabs(want) * 0x1p-52;
}

int main(void)
{
    volatile double half = 0.5, five = 5.0, minus_half = -0.5, two = 2.0, tiny = -1.0;
    int bad = 0, sign = 0;
    double s, c;
    sincos(half, &s, &c);
    bad |= s != sin(half) || c != cos(half);
    float sf, cf;
    sincosf(0.5f, &sf, &cf);
    bad |= sf != sinf(0.5f) || cf != cosf(0.5f);
    bad |= exp10(two) != 100.0 || !near(exp10(tiny), 0.1, 1) || exp10f(3.0f) != 1000.0f;
    bad |= pow10(two) != 100.0 || exp10l(2.0L) != 100.0L;
    bad |= finite(1.0) != 1 || finite(INFINITY) != 0 || finite(NAN) != 0 || finitef(1.0f) != 1;
    double l = lgamma_r(five, &sign);
    bad |= !near(l, 3.1780538303479456, 2) || sign != 1;
    l = lgamma_r(minus_half, &sign);
    bad |= !near(l, 1.2655121234846454, 2) || sign != -1;
    float lf = lgammaf_r(5.0f, &sign);
    bad |= fabsf(lf - 3.1780538f) > 1e-5f || sign != 1;
    bad |= drem(5.0, 3.0) != -1.0 || dremf(7.0f, 2.0f) != -1.0f;
    bad |= scalb(3.0, 2.0) != 12.0 || scalbf(3.0f, 2.0f) != 12.0f;
    bad |= significand(12.0) != 1.5 || significandf(-12.0f) != -1.5f;
    bad |= !near(j0f(1.0f), 0.7651977, 1e9) || !near(y1f(1.0f), -0.7812128, 1e9);
    if (bad) {
        puts("kit math wrong");
        return 1;
    }
    puts("kit math ok");
    return 0;
}
