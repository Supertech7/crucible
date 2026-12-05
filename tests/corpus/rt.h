/*
 * tests/corpus/rt.h — freestanding runtime for the real-binary validation
 * corpus. No libc: raw Linux syscalls per arch, manual mem* (freestanding
 * requires memcpy/memmove/memset/memcmp), hex-only printing (no division,
 * so rv32 needs no libgcc helpers).
 *
 * Contract: each program defines `int corpus_main(void)`; rt.h provides
 * _start. Output lines are `label=hexvalue` — deterministic across hosts.
 */
#ifndef DC_CORPUS_RT_H
#define DC_CORPUS_RT_H

#if defined(__x86_64__)
static long rt_write(int fd, const void *p, unsigned long n) {
    long r;
    __asm__ volatile("syscall"
                     : "=a"(r)
                     : "a"(1L), "D"((long)fd), "S"((long)p), "d"((long)n)
                     : "rcx", "r11", "memory");
    return r;
}
static void rt_exit(int code) {
    __asm__ volatile("syscall" :: "a"(60L), "D"((long)code) : "memory");
    __builtin_unreachable();
}
#elif defined(__aarch64__)
static long rt_write(int fd, const void *p, unsigned long n) {
    register long x8 __asm__("x8") = 64;
    register long x0 __asm__("x0") = fd;
    register const void *x1 __asm__("x1") = p;
    register unsigned long x2 __asm__("x2") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}
static void rt_exit(int code) {
    register long x8 __asm__("x8") = 93;
    register long x0 __asm__("x0") = code;
    __asm__ volatile("svc #0" :: "r"(x0), "r"(x8) : "memory");
    __builtin_unreachable();
}
#elif defined(__riscv)
static long rt_write(int fd, const void *p, unsigned long n) {
    register long a7 __asm__("a7") = 64;
    register long a0 __asm__("a0") = fd;
    register const void *a1 __asm__("a1") = p;
    register unsigned long a2 __asm__("a2") = n;
    __asm__ volatile("ecall" : "+r"(a0) : "r"(a1), "r"(a2), "r"(a7) : "memory");
    return a0;
}
static void rt_exit(int code) {
    register long a7 __asm__("a7") = 93;
    register long a0 __asm__("a0") = code;
    __asm__ volatile("ecall" :: "r"(a0), "r"(a7) : "memory");
    __builtin_unreachable();
}
#else
#error unsupported corpus architecture
#endif

void *memcpy(void *dst, const void *src, unsigned long n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (unsigned long i = 0; i < n; i++) d[i] = s[i];
    return dst;
}
void *memmove(void *dst, const void *src, unsigned long n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    if ((unsigned long)d < (unsigned long)s)
        for (unsigned long i = 0; i < n; i++) d[i] = s[i];
    else
        for (unsigned long i = n; i > 0; i--) d[i - 1] = s[i - 1];
    return dst;
}
void *memset(void *dst, int c, unsigned long n) {
    unsigned char *d = (unsigned char *)dst;
    for (unsigned long i = 0; i < n; i++) d[i] = (unsigned char)c;
    return dst;
}
int memcmp(const void *a, const void *b, unsigned long n) {
    const unsigned char *x = (const unsigned char *)a;
    const unsigned char *y = (const unsigned char *)b;
    for (unsigned long i = 0; i < n; i++) {
        if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    }
    return 0;
}

static void print_str(const char *s) {
    unsigned long n = 0;
    while (s[n]) n++;
    rt_write(1, s, n);
}
static void print_hex64(unsigned long long v) {
    char buf[16];
    int i = 0, started = 0;
    for (int s = 60; s >= 0; s -= 4) {
        unsigned d = (unsigned)((v >> s) & 0xf);
        if (d || started || s == 0) {
            buf[i++] = "0123456789abcdef"[d];
            started = 1;
        }
    }
    rt_write(1, buf, (unsigned long)i);
}
static void print_nl(void) { rt_write(1, "\n", 1); }

#define RESULT(label, val)                          \
    do {                                            \
        print_str(label);                           \
        print_str("=");                             \
        print_hex64((unsigned long long)(val));     \
        print_nl();                                 \
    } while (0)

int corpus_main(void);
void _start(void) { rt_exit(corpus_main()); }

#endif /* DC_CORPUS_RT_H */
