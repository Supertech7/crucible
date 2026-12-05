/* Bitfields: mask/shift extract+insert idioms and C bitfield structs. */
#include "rt.h"

static unsigned extract_mid(unsigned v) { return (v >> 8) & 0xff; }

static unsigned insert_field(unsigned container, unsigned field) {
    container &= ~(0xfu << 12);
    container |= (field & 0xfu) << 12;
    return container;
}

static int sign_extend5(unsigned v) {
    int x = (int)(v & 0x1f);
    return (x << 27) >> 27;
}

struct Flags {
    unsigned enabled : 1;
    unsigned mode : 3;
    unsigned priority : 4;
    unsigned tag : 8;
};

static unsigned pack_flags(struct Flags f) {
    unsigned v = 0;
    v |= f.enabled;
    v |= f.mode << 1;
    v |= (unsigned)f.priority << 4;
    v |= (unsigned)f.tag << 8;
    return v;
}

int corpus_main(void) {
    RESULT("extract", extract_mid(0xabcdu));
    RESULT("insert", insert_field(0xffff0000u, 0x9u));
    RESULT("sext", sign_extend5(0x1du));
    struct Flags f;
    f.enabled = 1;
    f.mode = 5;
    f.priority = 9;
    f.tag = 0xa5;
    RESULT("packed", pack_flags(f));
    struct Flags g = {0, 2, 3, 0x11};
    RESULT("packedg", pack_flags(g));
    return 0;
}
