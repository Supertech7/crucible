/* Tier B real-world probe: libm-free fp formatting through printf. */
#include <stdio.h>

int main(void) {
    double x = 1.0;
    for (int i = 1; i <= 10; i++) x = x * 1.5 + 0.25;
    float f = (float)x / 3.0f;
    printf("x=%.4f f=%.4f int=%d\n", x, (double)f, (int)x);
    return 0;
}
