/* Recursion: direct, mutual, and deeper call graphs. */
#include "rt.h"

static int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

static int is_even(unsigned int n);
static int is_odd(unsigned int n) { return n == 0 ? 0 : is_even(n - 1); }
static int is_even(unsigned int n) { return n == 0 ? 1 : is_odd(n - 1); }

static int ackermann(int m, int n) {
    if (m == 0) return n + 1;
    if (n == 0) return ackermann(m - 1, 1);
    return ackermann(m - 1, ackermann(m, n - 1));
}

static unsigned int collatz_len(unsigned int n) {
    if (n == 1) return 0;
    if (n & 1) return 1 + collatz_len(3 * n + 1);
    return 1 + collatz_len(n >> 1);
}

int corpus_main(void) {
    RESULT("fib15", fib(15));
    RESULT("even10", is_even(10));
    RESULT("even7", is_even(7));
    RESULT("ack23", ackermann(2, 3));
    RESULT("collatz27", collatz_len(27));
    return 0;
}
