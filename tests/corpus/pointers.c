/* Pointers: array walking, pointer arithmetic, function-pointer dispatch
 * (indirect calls through a table). */
#include "rt.h"

static int add_op(int a, int b) { return a + b; }
static int sub_op(int a, int b) { return a - b; }
static int mul_op(int a, int b) { return a * b; }
static int xor_op(int a, int b) { return a ^ b; }

typedef int (*binop)(int, int);
static binop ops[4] = {add_op, sub_op, mul_op, xor_op};

static int apply_all(int x, int y) {
    int acc = 0;
    for (int i = 0; i < 4; i++) acc += ops[i](x, y);
    return acc;
}

static int walk_sum(int *arr, int n) {
    int *end = arr + n;
    int s = 0;
    while (arr < end) s += *arr++;
    return s;
}

static void reverse(int *arr, int n) {
    int *lo = arr;
    int *hi = arr + n - 1;
    while (lo < hi) {
        int t = *lo;
        *lo = *hi;
        *hi = t;
        lo++;
        hi--;
    }
}

int corpus_main(void) {
    RESULT("apply", apply_all(12, 5));
    static int data[8] = {3, 1, 4, 1, 5, 9, 2, 6};
    RESULT("walk", walk_sum(data, 8));
    reverse(data, 8);
    RESULT("rev0", data[0]);
    RESULT("rev7", data[7]);
    RESULT("walkrev", walk_sum(data, 8));
    /* indirect single dispatch */
    binop f = ops[2];
    RESULT("disp", f(21, 3));
    return 0;
}
