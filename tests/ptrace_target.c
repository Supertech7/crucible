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
 * argv[1] == "gs" selects the group-stop mode: three workers spin
 * incrementing gs_count[] (external linkage so the smoke test can
 * read it via symbols()); the same two unconditional `call foo`
 * sites bracket the worker lifetime for the all-stop check.
 *
 * argv[1] == "forkexec" (argv[2] = helper path) forks a child that
 * execl()s the helper in "hold" mode — exercises the backend's
 * per-process PTRACE_EVENT_EXEC symbol reload for non-leader tids.
 * argv[1] == "fork" forks a child that writes a private copy of `g`
 * then parks — exercises readMemTid() on a separate mm.
 *
 * pthread_create needs no -pthread on glibc >= 2.34 (libpthread is
 * folded into libc); the CMake target cannot be edited, so this
 * relies on that. On older libcs the mt mode degrades to the
 * single-threaded path rather than failing to link.
 */
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>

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

/* group-stop mode ("gs"): three workers spin incrementing their own
 * slot of the EXTERNAL gs_count[] — recognizable, debugger-visible
 * work (non-static so the smoke test can locate it via symbols()).
 * Unlike mt workers they never call foo(), so a breakpoint on
 * main's `call foo` sites can only fire in the leader. The smoke
 * test halts the session at the first callsite, checks every tid is
 * ptrace-stopped, resumes to the second callsite, and verifies the
 * counters advanced — proving the group-stopped tids ran again. */
volatile unsigned long gs_count[3];
static volatile int gs_stop;

static void* gs_worker(void* arg) {
    const long i = (long)arg;
    while (!gs_stop) gs_count[i] += 1;
    return 0;
}

static void gs_spawn(void) {
    pthread_t t[3];
    for (long i = 0; i < 3; ++i)
        pthread_create(&t[i], 0, gs_worker, (void*)i);
    /* Not joined — same lifetime contract as mt_spawn. */
}
#endif

/* fork mode: spawn a child that writes a PRIVATE copy of `g` (fork
 * copies the mm — the child's g diverges from the parent's) then
 * parks in pause() forever. The smoke test finds the child tid via
 * threads() (its tgid differs from the leader's) and reads the
 * marker through readMemTid(); it kills the tid during cleanup.
 * The parent waits on a pipe the child writes AFTER storing g, so
 * the `call foo` sites are never reached before the child's private
 * g write is done — a fixed sleep races the child's scheduling
 * under parallel load. */
static void fork_mode(void) {
    int fds[2];
    if (pipe(fds) != 0) {
        /* No sync channel: keep the old bounded sleep fallback. */
        pid_t c = fork();
        if (c == 0) {
            g = 0xC0FFEE;
            for (;;) pause();
        }
        usleep(300000);
        return;
    }
    pid_t c = fork();
    if (c == 0) {
        close(fds[0]);
        g = 0xC0FFEE;
        /* Signal the parent only after g is stored, then park. */
        char b = 'x';
        (void)write(fds[1], &b, 1);
        for (;;) pause();
    }
    close(fds[1]);
    /* Bounded wait (~5s) for the child's marker write; POLLIN on
     * data or POLLHUP/timeout both let the parent proceed — the
     * smoke test reports any missing marker honestly. */
    struct pollfd pfd;
    pfd.fd = fds[0];
    pfd.events = POLLIN;
    pfd.revents = 0;
    (void)poll(&pfd, 1, 5000);
    close(fds[0]);
}

/* fork+exec mode (argv[1] == "forkexec", argv[2] = helper path):
 * fork a child that execl()s the helper in "hold" mode (it parks
 * after exec). PTRACE_O_TRACEFORK auto-attaches the child and its
 * PTRACE_EVENT_EXEC must reload the CHILD's per-process symbol
 * state (procImages[tgid]) — NOT the leader's. The parent waits for
 * /proc/<pid>/exe to actually name the helper (bounded ~5s) instead
 * of guessing with a fixed sleep: under parallel load the child may
 * need far longer than 300ms to be scheduled through execve, and
 * the smoke test asserts the child's post-exec symbol state at the
 * first `call foo` breakpoint. The smoke test kills the child tid
 * during cleanup. */
static void forkexec_mode(const char* helper) {
    pid_t c = fork();
    if (c == 0) {
        execl(helper, helper, "hold", (char*)0);
        _exit(127);
    }
    /* Poll /proc/<pid>/exe until it resolves to the helper image —
     * the honest precondition for "the child has exec'd". Pre-exec
     * it names THIS binary; a failed execl exits the child and the
     * readlink simply never matches (bounded wait, then proceed —
     * the smoke test reports the missing image honestly). */
    char procExe[64];
    snprintf(procExe, sizeof(procExe), "/proc/%d/exe", (int)c);
    char canon[4096];
    const char* resolved = realpath(helper, canon) ? canon : helper;
    for (int i = 0; i < 5000; ++i) {
        char buf[4096];
        ssize_t n = readlink(procExe, buf, sizeof(buf) - 1);
        if (n > 0) {
            buf[n] = '\0';
            /* /proc/<pid>/exe appends " (deleted)" for unlinked
             * images — strip before comparing. */
            char* del = strstr(buf, " (deleted)");
            if (del != 0) *del = '\0';
            if (strcmp(buf, helper) == 0 || strcmp(buf, resolved) == 0)
                break;
        }
        if (kill(c, 0) != 0) break;  /* child gone — stop waiting */
        usleep(1000);
    }
}

int main(int argc, char** argv) {
    /* IMPORTANT: main must keep exactly the same two unconditional
     * `call foo` sites in both modes — the smoke test auto-detects
     * them by scanning main's bytes, so no `call foo` may appear
     * inside a conditional branch (a dead-code callsite would be
     * armed but never executed). mt_spawn/mt_stop live in separate
     * functions/statics for that reason. */
    /* exec mode: replace this image with argv[2] (the smoke test's
     * dc_ptrace_exec_helper fixture). The backend sees
     * PTRACE_EVENT_EXEC and must reload symbols/loadBias for the
     * NEW image; the `call foo` sites below are never reached. */
    if (argc > 2 && strcmp(argv[1], "exec") == 0) {
        execl(argv[2], argv[2], (char*)0);
        _exit(127);
    }
    /* fork+exec mode: fork a child that execl()s argv[2] "hold" —
     * the backend must re-symbolize the CHILD's image on its
     * PTRACE_EVENT_EXEC while the leader keeps running this image. */
    if (argc > 2 && strcmp(argv[1], "forkexec") == 0)
        forkexec_mode(argv[2]);
    if (argc > 1 && strcmp(argv[1], "fork") == 0) fork_mode();
    const int mt =
#ifdef DC_TARGET_HAS_PTHREAD
        argc > 1 && strcmp(argv[1], "mt") == 0;
#else
        0;
#endif
    const int gs =
#ifdef DC_TARGET_HAS_PTHREAD
        argc > 1 && strcmp(argv[1], "gs") == 0;
#else
        0;
#endif
#ifdef DC_TARGET_HAS_PTHREAD
    if (mt) mt_spawn();
    if (gs) gs_spawn();
#endif
    int r = foo(41);
    g = r;
#ifdef DC_TARGET_HAS_PTHREAD
    if (gs) {
        /* The two `call foo` sites are ~ns apart: after the group
         * stop at callsite 1 is resumed, the leader reaches callsite
         * 2 long before a SIGSTOP'd-then-CONT'd worker can be
         * rescheduled on a busy/loaded host — the smoke test's
         * "workers made progress" check then flakes (~1%). Sleep
         * ONLY in gs mode (mt/fork/exec/default keep the original
         * tight timing) so the workers get a real window between
         * the two breakpoints. usleep is not a `call foo` site, so
         * the smoke test's callsite scan is unaffected. */
        usleep(20000);
    }
#endif
    int r2 = foo(r);
    g = r2 + 1;
#ifdef DC_TARGET_HAS_PTHREAD
    if (mt) mt_stop = 1;
    if (gs) {
        /* The two `call foo` sites above are ~ns apart, so without
         * a pause the leader reaches exit before a descheduled
         * worker ever writes gs_count — the smoke test's group-stop
         * and worker-watchpoint phases would race thread scheduling.
         * usleep keeps the leader out of ptrace stops (nanosleep is
         * not a ptrace event) while the workers keep spinning, giving
         * them a real window to run. */
        usleep(30000);
        gs_stop = 1;
    }
#endif
    return g & 0xff;
}
