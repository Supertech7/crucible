/* Varargs: va_list walking, mixed types. */
#include "rt.h"

static long vsum(int count, ...) {
    long s = 0;
    __builtin_va_list ap;
    __builtin_va_start(ap, count);
    for (int i = 0; i < count; i++) s += __builtin_va_arg(ap, int);
    __builtin_va_end(ap);
    return s;
}

static int vmax(int count, ...) {
    int m = 0;
    __builtin_va_list ap;
    __builtin_va_start(ap, count);
    for (int i = 0; i < count; i++) {
        int v = __builtin_va_arg(ap, int);
        if (i == 0 || v > m) m = v;
    }
    __builtin_va_end(ap);
    return m;
}

static double vavgf(int count, ...) {
    double s = 0.0;
    __builtin_va_list ap;
    __builtin_va_start(ap, count);
    for (int i = 0; i < count; i++) s += __builtin_va_arg(ap, double);
    __builtin_va_end(ap);
    return count ? s / count : 0.0;
}

int corpus_main(void) {
    RESULT("vsum5", vsum(5, 10, 20, 30, 40, 50));
    RESULT("vsum2", vsum(2, -7, 3));
    RESULT("vmax4", vmax(4, 5, 99, 42, 17));
    RESULT("vavgf", (long long)(vavgf(3, 1.5, 2.5, 8.0) * 100.0));
    return 0;
}
