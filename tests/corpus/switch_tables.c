/* Switches: dense jump tables, sparse compare chains, nesting, shared arms. */
#include "rt.h"

static int dense_switch(int x) {
    switch (x) {
        case 0: return 11;
        case 1: return 22;
        case 2: return 33;
        case 3: x += 7; return x * 2;
        case 4: return 55;
        case 5: return 66;
        case 6: return 77;
        case 7: return 88;
        case 8: return 99;
        case 9: return 110;
        default: return -1;
    }
}

static int sparse_switch(int x) {
    switch (x) {
        case 2: return 100;
        case 17: return 200;
        case 41: return 300;
        case 100: return 400;
        case 999: return 500;
        default: return 7;
    }
}

static int shared_arms(int x) {
    int r = 0;
    switch (x) {
        case 1:
        case 3:
        case 5:
            r = 42;
            break;
        case 2:
        case 4:
            r = x * 3;
            break;
        case 6: {
            int t = x + 1;
            switch (t) {
                case 7: r = 1000; break;
                case 8: r = 2000; break;
                default: r = 3000; break;
            }
            break;
        }
        default:
            r = -x;
            break;
    }
    return r;
}

int corpus_main(void) {
    int acc = 0;
    for (int i = -2; i <= 11; i++) acc += dense_switch(i);
    RESULT("dense", acc);
    RESULT("sparse17", sparse_switch(17));
    RESULT("sparse999", sparse_switch(999));
    RESULT("sparse50", sparse_switch(50));
    acc = 0;
    for (int i = 0; i <= 8; i++) acc += shared_arms(i);
    RESULT("shared", acc);
    return 0;
}
