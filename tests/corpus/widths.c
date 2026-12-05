/* Integer widths: 8/16/32/64-bit mixing, narrowing, sign extension. */
#include "rt.h"

static signed char widen8(signed char c) { return (signed char)(c * 3); }
static short widen16(short s) { return (short)(s * 7); }
static int narrow32(long x) { return (int)(x & 0x7fffffffL); }
static long extend32(int x) { return (long)x * 5; }

static unsigned char saturate_add(unsigned char a, unsigned char b) {
    unsigned int s = (unsigned int)a + b;
    return s > 255 ? 255 : (unsigned char)s;
}

static long mix_all(int x) {
    signed char c = (signed char)x;
    short s = (short)(x + 1);
    int i = x * 2;
    long l = (long)x * 1000;
    return c + s + i + l;
}

int corpus_main(void) {
    RESULT("w8", widen8(40));
    RESULT("w16", widen16(1000));
    RESULT("narrow", narrow32(0x1ffffffffLL));
    RESULT("extend", extend32(-7));
    RESULT("sat", saturate_add(200, 100));
    RESULT("sat2", saturate_add(20, 10));
    RESULT("mix", mix_all(21));
    RESULT("mixneg", mix_all(-13));
    return 0;
}
