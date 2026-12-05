/* Structs: by-value params/returns (ABI register packing), arrays, nesting. */
#include "rt.h"

struct Point { int x, y; };
struct Rect { struct Point lo, hi; };
struct Wide { long a, b, c; };

static struct Point add_points(struct Point a, struct Point b) {
    struct Point r;
    r.x = a.x + b.x;
    r.y = a.y + b.y;
    return r;
}

static int rect_area(struct Rect r) {
    int w = r.hi.x - r.lo.x;
    int h = r.hi.y - r.lo.y;
    return w * h;
}

static long wide_sum(struct Wide w) { return w.a + w.b + w.c; }

static int array_accum(void) {
    struct Point pts[6];
    for (int i = 0; i < 6; i++) {
        pts[i].x = i * 2;
        pts[i].y = i * i;
    }
    int acc = 0;
    for (int i = 0; i < 6; i++) acc += pts[i].x * pts[i].y;
    return acc;
}

int corpus_main(void) {
    struct Point a = {3, 4}, b = {10, 20};
    struct Point c = add_points(a, b);
    RESULT("ptx", c.x);
    RESULT("pty", c.y);
    struct Rect r = {{1, 2}, {7, 9}};
    RESULT("area", rect_area(r));
    struct Wide w = {100, 200, 300};
    RESULT("wide", wide_sum(w));
    RESULT("arr", array_accum());
    return 0;
}
