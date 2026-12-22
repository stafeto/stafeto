/* A program built with -std=c11 and no feature macro: math.h declares none of
   the BSD and GNU names, so a program may use them for its own objects. */
#include <math.h>
#include <stdio.h>

static const char *sincos = "sincos";
static int exp10 = 10;
static int pow10 = 10;
static int finite = 1;
static int drem = 5;
static int scalb = 2;
static int significand = 3;
static int lgamma_r = 4;
static int j0f = 6;

int main(void)
{
    if (exp10 + pow10 + finite + drem + scalb + significand + lgamma_r + j0f != 41 || !sincos)
        return 1;
    puts("kit c11 ok");
    return 0;
}
