/* Tier B real-world probe: static libc, printf formatting paths. */
#include <stdio.h>

int main(void) {
    printf("hello %d %s %x\n", 42, "world", 0xbeef);
    printf("chars=%d pi~=%d\n", (int)sizeof("hello") - 1, 3);
    return 0;
}
