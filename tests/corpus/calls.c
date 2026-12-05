/* Call graphs: deep chains, tail calls, pass-through wrappers. */
#include "rt.h"

static int leaf3(int x) { return x * x + 1; }
static int leaf2(int x) { return leaf3(x) + x; }
static int leaf1(int x) { return leaf2(x) * 2; }

static int passthrough(int x) { return leaf1(x); }
static int passthrough2(int x) { return passthrough(x); }

static int tail_helper(int acc, int n) {
    if (n <= 0) return acc;
    return tail_helper(acc + n, n - 1);
}

static int deep4(int x) { return x + 4; }
static int deep3(int x) { return deep4(x) + 3; }
static int deep2(int x) { return deep3(x) + 2; }
static int deep1(int x) { return deep2(x) + 1; }

static int pick_call(int which, int x) {
    if (which == 0) return deep1(x);
    if (which == 1) return passthrough2(x);
    return tail_helper(0, x);
}

int corpus_main(void) {
    RESULT("leaf", leaf1(5));
    RESULT("pass", passthrough2(5));
    RESULT("tail", tail_helper(0, 10));
    RESULT("deep", deep1(100));
    RESULT("pick0", pick_call(0, 10));
    RESULT("pick1", pick_call(1, 10));
    RESULT("pick2", pick_call(2, 10));
    return 0;
}
