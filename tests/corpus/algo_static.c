/* Tier B real-world probe: qsort (indirect comparator calls) + printf. */
#include <stdio.h>
#include <stdlib.h>

static int cmp_ints(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

int main(void) {
    int v[12] = {9, -3, 7, 1, 0, 12, -8, 5, 5, 2, 11, 4};
    qsort(v, 12, sizeof(int), cmp_ints);
    long sum = 0;
    for (int i = 0; i < 12; i++) sum += v[i] * (i + 1);
    printf("sorted=%ld first=%d last=%d\n", sum, v[0], v[11]);
    return 0;
}
