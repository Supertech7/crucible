/* Control flow: loops, break/continue, do-while, nested branches, ternaries. */
#include "rt.h"

static int collatz_steps(unsigned int n) {
    int steps = 0;
    while (n != 1) {
        if (n & 1) n = 3 * n + 1;
        else n >>= 1;
        steps++;
    }
    return steps;
}

static int filtered_sum(int limit) {
    int sum = 0;
    for (int i = 0; i < limit; i++) {
        if (i % 3 == 0) continue;
        if (i > 40) break;
        sum += i;
    }
    return sum;
}

static int nested_products(int n) {
    int acc = 0;
    for (int i = 1; i <= n; i++) {
        int inner = 0;
        int j = i;
        do {
            inner += i * j;
            j--;
        } while (j > 0);
        acc += inner > 50 ? inner : inner / 2;
    }
    return acc;
}

static int sign_chain(int x) {
    int r = x > 10 ? 3 : x > 5 ? 2 : x > 0 ? 1 : x == 0 ? 0 : -1;
    if (r > 0) {
        if (x % 2 == 0) r += 10;
        else r += 20;
    } else if (r < 0) {
        r = -r + 100;
    }
    return r;
}

int corpus_main(void) {
    RESULT("collatz27", collatz_steps(27));
    RESULT("collatz97", collatz_steps(97));
    RESULT("filtsum", filtered_sum(100));
    RESULT("nested", nested_products(8));
    RESULT("sign12", sign_chain(12));
    RESULT("sign7", sign_chain(7));
    RESULT("signm4", sign_chain(-4));
    return 0;
}
