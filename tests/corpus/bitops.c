/* Bit manipulation: rotations, popcount, bswap, parity, isolation idioms. */
#include "rt.h"

static unsigned int rotl32(unsigned int x, int r) { return (x << r) | (x >> (32 - r)); }
static unsigned int rotr32(unsigned int x, int r) { return (x >> r) | (x << (32 - r)); }

static int popcount(unsigned int x) {
    int n = 0;
    while (x) { n += x & 1; x >>= 1; }
    return n;
}

static unsigned int bswap32(unsigned int x) {
    return ((x & 0xffu) << 24) | ((x & 0xff00u) << 8) |
           ((x >> 8) & 0xff00u) | ((x >> 24) & 0xffu);
}

static int parity(unsigned int x) {
    x ^= x >> 16;
    x ^= x >> 8;
    x ^= x >> 4;
    x ^= x >> 2;
    x ^= x >> 1;
    return x & 1;
}

static unsigned int isolate_low(unsigned int x) { return x & (unsigned int)-(int)x; }
static unsigned int clear_low(unsigned int x) { return x & (x - 1); }

int corpus_main(void) {
    RESULT("rotl", rotl32(0x12345678u, 8));
    RESULT("rotr", rotr32(0x12345678u, 8));
    RESULT("pop", popcount(0xdeadbeefu));
    RESULT("bswap", bswap32(0x11223344u));
    RESULT("parity", parity(0xbf3u));
    RESULT("isol", isolate_low(0xa8u));
    RESULT("clrl", clear_low(0xa8u));
    return 0;
}
