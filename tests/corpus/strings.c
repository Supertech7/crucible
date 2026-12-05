/* Strings/bytes: manual strlen/strcmp/copy over static data, checksums. */
#include "rt.h"

static unsigned long my_strlen(const char *s) {
    unsigned long n = 0;
    while (s[n]) n++;
    return n;
}

static int my_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

static unsigned int checksum(const char *s) {
    unsigned int h = 5381;
    while (*s) h = h * 33u + (unsigned char)*s++;
    return h;
}

static void str_reverse(char *s) {
    unsigned long n = my_strlen(s);
    for (unsigned long i = 0; i < n / 2; i++) {
        char t = s[i];
        s[i] = s[n - 1 - i];
        s[n - 1 - i] = t;
    }
}

static int count_char(const char *s, char c) {
    int n = 0;
    while (*s) { if (*s == c) n++; s++; }
    return n;
}

static const char msg[] = "the quick brown fox jumps over the lazy dog";

int corpus_main(void) {
    RESULT("len", my_strlen(msg));
    RESULT("sum", checksum(msg));
    RESULT("cmp", my_strcmp("abc", "abd") < 0 ? 1 : 0);
    RESULT("cmp2", my_strcmp("abc", "abc"));
    RESULT("counto", count_char(msg, 'o'));
    char buf[64];
    unsigned long n = my_strlen(msg);
    for (unsigned long i = 0; i <= n; i++) buf[i] = msg[i];
    str_reverse(buf);
    RESULT("revsum", checksum(buf));
    return 0;
}
