/* ptrace_target — fixture for dc_ptrace_smoke (tests/ptrace_smoke.cpp).
 *
 * Shape is deliberate:
 *   - non-static `main`/`foo`/`g` symbols so the smoke test can find
 *     them through PtraceDebuggerBackend::symbols() (ELF symtab);
 *   - TWO `call foo` sites in main so the stepOver (callsite 1) and
 *     foo-entry/stepOut (callsite 2) phases each get a live call;
 *   - writes to global `g` so the DR0-DR3 hardware watchpoint has a
 *     real target;
 *   - compiled -O0 -fno-omit-frame-pointer (see CMakeLists) so the
 *     calls survive and the frame-pointer stackTrace walk has frames.
 *
 * argv[1] == "mt" selects the multithreaded mode used by the smoke
 * test's clone-following phase: main spawns two pthread workers that
 * spin on a volatile flag (writing their own counters, NOT `g`, so
 * the single-threaded watchpoint phase is unaffected), then makes
 * the same two `call foo` sites. The workers stay alive until main
 * sets mt_stop and returns — process exit reaps them.
 *
 * pthread_create needs no -pthread on glibc >= 2.34 (libpthread is
 * folded into libc); the CMake target cannot be edited, so this
 * relies on that. On older libcs the mt mode degrades to the
 * single-threaded path rather than failing to link.
 */
#include <string.h>

#if defined(__GLIBC__) && \
    (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 34))
#define DC_TARGET_HAS_PTHREAD 1
#include <pthread.h>
#endif

int g;

int foo(int x) { return x + 1; }

#ifdef DC_TARGET_HAS_PTHREAD
static volatile int mt_stop;
static volatile unsigned long mt_count[2];

static void* mt_worker(void* arg) {
    const long i = (long)arg;
    while (!mt_stop) {
        /* foo() is called from workers on purpose: when the smoke
         * test arms a breakpoint on foo, worker tids hit the same
         * int3 — exercising the backend's per-tid breakpoint
         * restore/rewind/single-step/re-arm path. */
        mt_count[i] += (unsigned long)foo(1);
    }
    return 0;
}

static void mt_spawn(void) {
    pthread_t t[2];
    for (long i = 0; i < 2; ++i)
        pthread_create(&t[i], 0, mt_worker, (void*)i);
    /* Deliberately NOT joined: the workers must still be alive (and
     * spinning) while main reaches the `call foo` sites so the
     * debugger's threads() sees them. mt_stop + process exit reaps
     * them. */
}
#endif

int main(int argc, char** argv) {
    /* IMPORTANT: main must keep exactly the same two unconditional
     * `call foo` sites in both modes — the smoke test auto-detects
     * them by scanning main's bytes, so no `call foo` may appear
     * inside a conditional branch (a dead-code callsite would be
     * armed but never executed). mt_spawn/mt_stop live in separate
     * functions/statics for that reason. */
    const int mt =
#ifdef DC_TARGET_HAS_PTHREAD
        argc > 1 && strcmp(argv[1], "mt") == 0;
#else
        0;
#endif
#ifdef DC_TARGET_HAS_PTHREAD
    if (mt) mt_spawn();
#endif
    int r = foo(41);
    g = r;
    int r2 = foo(r);
    g = r2 + 1;
#ifdef DC_TARGET_HAS_PTHREAD
    if (mt) mt_stop = 1;
#endif
    return g & 0xff;
}
