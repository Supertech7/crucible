/* FP: float/double arithmetic, int<->fp conversions, comparisons, fma-ish.
 * Only integer results are printed (bit patterns / truncations). */
#include "rt.h"

static double poly(double x) {
    return 3.0 * x * x * x - 2.0 * x * x + x - 7.5;
}

static float avg3(float a, float b, float c) { return (a + b + c) / 3.0f; }

static unsigned long long bits_of_double(double d) {
    unsigned long long u;
    memcpy(&u, &d, 8);
    return u;
}

static unsigned int bits_of_float(float f) {
    unsigned int u;
    memcpy(&u, &f, 4);
    return u;
}

static int fp_compare(double a, double b) {
    if (a < b) return 1;
    if (a == b) return 2;
    if (a > b) return 3;
    return 0; /* NaN */
}

static int convert_chain(int x) {
    double d = (double)x;
    d = d * 1.5 + 0.25;
    float f = (float)d;
    int back = (int)(f * 2.0f);
    return back;
}

int corpus_main(void) {
    RESULT("poly2", (long long)poly(2.0));
    RESULT("polym1", (long long)poly(-1.0));
    RESULT("avgbits", bits_of_float(avg3(1.5f, 2.5f, 3.0f)));
    RESULT("polybits", bits_of_double(poly(0.5)));
    RESULT("cmp12", fp_compare(1.0, 2.0));
    RESULT("cmp22", fp_compare(2.0, 2.0));
    RESULT("cmp32", fp_compare(3.0, 2.0));
    RESULT("conv7", convert_chain(7));
    RESULT("convneg", convert_chain(-13));
    return 0;
}
