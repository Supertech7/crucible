// ptrace_smoke — Linux-only runtime smoke test for
// PtraceDebuggerBackend (src/ptrace_debugger.cpp). Exercises the real
// ptrace paths end-to-end against a live process:
//
//   * launch via PTRACE_TRACEME + exec (open/PtraceOpenParams)
//   * attach via PTRACE_ATTACH (--attach <pid>)
//   * register read/write (GPRs + fp-regs lane), pc()/setPc()
//   * guest memory read/write (process_vm_* + /proc/pid/mem paths)
//   * int3 software breakpoints (add/run/lastBreakpointHit/restore)
//   * PTRACE_SINGLESTEP stepping + stepOver (call detect + ret trap)
//   * stepOut via the [rsp] return-address heuristic
//   * DR0-DR3/DR7/DR6 hardware watchpoints (x86-64)
//   * /proc maps region enumeration + FP-chain stackTrace + ELF
//     symbol naming
//   * leader exec image reload AND fork-child exec re-symbolization
//     (procImage per-process symbol state)
//   * process-exit and detach paths
//
// Usage:
//   ptrace_smoke <exe> [callsite1_hex [callsite2_hex]]
//   ptrace_smoke --attach <pid>
//
// <exe> should be an ELF64 x86-64 binary with symbols "main", "foo",
// "g" and TWO `call foo` sites in main; callsite1/callsite2 are the
// byte offsets from `main` to each call site (objdump), so PIE and
// non-PIE both work. 0 skips a phase.
//
// Exit code 0 = all checks passed. Every check prints PASS/FAIL.

#include "dc/debugger.hpp"

#include <cinttypes>
#include <cstdint>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/types.h>
#include <utility>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

using namespace dc;

static int failures = 0;
static int checks = 0;

#define CHECK(cond, ...)                                              \
    do {                                                               \
        ++checks;                                                      \
        if (cond) {                                                    \
            std::printf("PASS  %s:%d  ", __func__, __LINE__);          \
            std::printf(__VA_ARGS__);                                  \
            std::printf("\n");                                         \
        } else {                                                       \
            ++failures;                                                \
            std::printf("FAIL  %s:%d  ", __func__, __LINE__);          \
            std::printf(__VA_ARGS__);                                  \
            std::printf("\n");                                         \
        }                                                              \
    } while (0)

static Addr findSym(const std::vector<std::pair<std::string, Addr>>& syms,
                    const char* name) {
    for (const auto& s : syms)
        if (s.first == name) return s.second;
    return 0;
}

// Finds `call foo` (E8 rel32) sites inside main by scanning its bytes:
// a position p is a callsite when buf[p]==0xE8 and
// p+5+rel32(p) == fooAddr. Returns up to `want` sites in order; used
// when no explicit callsite offsets are passed (keeps the test free
// of objdump/nm fixtures — works for PIE and non-PIE alike).
static std::vector<Addr> findCallSites(IDebuggerBackend& dbg, Addr mainAddr,
                                     Addr fooAddr, size_t want) {
    std::vector<Addr> out;
    if (mainAddr == 0 || fooAddr == 0) return out;
    // Scan a generous window: -O0 main bodies are tiny; 4 KiB covers
    // even much larger functions before the next symbol.
    constexpr size_t kScan = 4096;
    std::vector<uint8_t> buf(kScan);
    for (size_t off = 0; off + 8 <= kScan; off += 8) {
        uint64_t v = 0;
        if (!dbg.readMem(mainAddr + off, 8, v)) break;
        std::memcpy(buf.data() + off, &v, 8);
    }
    for (size_t i = 0; i + 5 <= kScan && out.size() < want; ++i) {
        if (buf[i] != 0xE8) continue;
        int32_t rel = 0;
        std::memcpy(&rel, buf.data() + i + 1, 4);
        const Addr target =
            mainAddr + i + 5 + static_cast<int64_t>(rel);
        if (target == fooAddr) out.push_back(mainAddr + i);
    }
    return out;
}

// Attach-mode run: minimal checks (regs + memory + detach).
static int runAttach(uint32_t pid) {
    PtraceOpenParams params;
    params.pid = pid;
    PtraceImageInfo info;
    auto res = PtraceDebuggerBackend::open(params, info);
    CHECK(res.has_value(), "attach open failed: %s",
          res.has_value() ? "" : res.error.c_str());
    if (!res.has_value()) return 1;
    auto& dbg = res.value;  // unique_ptr<IDebuggerBackend>
    CHECK(info.pid == pid, "attach info.pid=%u want %u", info.pid, pid);
    CHECK(dbg->archName() == "x86-64", "attach arch=%s",
          dbg->archName().c_str());
    CHECK(dbg->pc() != 0, "attach pc=0x%" PRIx64, dbg->pc());
    uint64_t v = 0;
    CHECK(dbg->readMem(dbg->pc(), 4, v), "attach readMem@pc failed");
    CHECK(dbg->threadCount() >= 1, "attach threadCount=%u",
          dbg->threadCount());
    // Destructor detaches without killing — caller verifies liveness.
    return failures ? 1 : 0;
}

// Spawn-attach run: fork+exec `exe arg`, then PTRACE_ATTACH the child.
// Needed under yama ptrace_scope=1 (attach is restricted to
// descendants — a sibling attach correctly fails EPERM).
static int runSpawnAttach(const char* exe, const char* arg) {
    pid_t child = fork();
    if (child < 0) {
        std::fprintf(stderr, "fork failed\n");
        return 2;
    }
    if (child == 0) {
        execl(exe, exe, arg, static_cast<char*>(nullptr));
        _exit(127);
    }
    usleep(100000);  // let the child reach a steady state
    PtraceOpenParams params;
    params.pid = static_cast<uint32_t>(child);
    PtraceImageInfo info;
    auto res = PtraceDebuggerBackend::open(params, info);
    CHECK(res.has_value(), "spawn-attach open failed: %s",
          res.has_value() ? "" : res.error.c_str());
    if (res.has_value()) {
        auto& dbg = res.value;
        CHECK(info.pid == static_cast<uint32_t>(child),
              "spawn-attach info.pid=%u want %d", info.pid, child);
        CHECK(dbg->archName() == "x86-64", "spawn-attach arch=%s",
              dbg->archName().c_str());
        CHECK(dbg->pc() != 0, "spawn-attach pc=0x%" PRIx64, dbg->pc());
        uint64_t v = 0;
        CHECK(dbg->readMem(dbg->pc(), 4, v),
              "spawn-attach readMem@pc failed");
        // Step a few instructions while attached.
        DebugRunResult s = dbg->stepN(2);
        CHECK(s.rc == 0, "spawn-attach stepN rc=%d", s.rc);
        // `dbg` destructs here -> PTRACE_DETACH, child keeps running.
    }
    // Verify the tracee survived detach, then clean up.
    usleep(100000);
    if (kill(child, 0) == 0) {
        CHECK(true, "tracee alive after detach");
        kill(child, SIGKILL);
    } else {
        CHECK(false, "tracee died after detach");
    }
    int st = 0;
    waitpid(child, &st, 0);
    return failures ? 1 : 0;
}

// Multithreaded phase: launch `<exe> mt` — the fixture spawns two
// pthread workers BEFORE its first `call foo` site, so a breakpoint
// there is reached only after the workers exist. PTRACE_O_TRACECLONE
// must have auto-attached them: threads() should then list the
// leader plus both workers (>= 3 tids, all sharing the leader's
// tgid). Workers run freely — contextOk=false while running; the
// stopped leader reports contextOk=true. Then run to process exit.
static int runMt(const std::string& exe) {
    PtraceOpenParams params;
    params.exePath = exe;
    params.cmdArgs = {"mt"};
    PtraceImageInfo info;
    auto res = PtraceDebuggerBackend::open(params, info);
    CHECK(res.has_value(), "mt open failed: %s",
          res.has_value() ? "" : res.error.c_str());
    if (!res.has_value()) return 1;
    std::unique_ptr<IDebuggerBackend> dbg = std::move(res.value);
    const Addr mainAddr = findSym(dbg->symbols(), "main");
    const Addr fooAddr = findSym(dbg->symbols(), "foo");
    CHECK(mainAddr != 0 && fooAddr != 0, "mt symbols missing");
    if (mainAddr == 0 || fooAddr == 0) return 1;
    const auto sites = findCallSites(*dbg, mainAddr, fooAddr, 1);
    CHECK(!sites.empty(), "mt: no `call foo` site found");
    if (sites.empty()) return 1;
    CHECK(dbg->addBreakpoint(sites[0]),
          "mt addBreakpoint failed: %s", dbg->lastError().c_str());
    DebugRunResult r = dbg->run(0);
    CHECK(r.rc == -6 && dbg->pc() == sites[0],
          "mt run->callsite rc=%d pc=0x%" PRIx64, r.rc, dbg->pc());
    auto th = static_cast<PtraceDebuggerBackend*>(dbg.get())->threads();
    std::printf("info  mt threads(): %zu tids\n", th.size());
    for (const auto& t : th) {
        std::printf("info    tid=%u tgid=%u pc=0x%" PRIx64
                    " sp=0x%" PRIx64 " ctx=%d cur=%d\n",
                    t.tid, t.tgid, t.pc, t.sp,
                    t.contextOk ? 1 : 0, t.isCurrent ? 1 : 0);
    }
    CHECK(th.size() >= 3, "mt threads()=%zu want >=3", th.size());
    uint32_t cur = 0, ctxOk = 0;
    bool allSameTgid = true;
    for (const auto& t : th) {
        if (t.isCurrent) ++cur;
        if (t.contextOk) ++ctxOk;
        if (t.tgid != info.pid) allSameTgid = false;
    }
    CHECK(cur == 1, "mt isCurrent count=%u want 1", cur);
    CHECK(ctxOk >= 1, "mt contextOk tids=%u want >=1", ctxOk);
    CHECK(allSameTgid, "mt: tids with tgid!=%u present", info.pid);
    CHECK(dbg->threadCount() >= 3, "mt threadCount=%u want >=3",
          dbg->threadCount());

    // Worker breakpoint hits: workers call foo() in their spin
    // loop, so arming foo puts the shared int3 in front of worker
    // tids too. The backend must restore/rewind/step/re-arm on the
    // HITTING tid inside waitForStop without disturbing the
    // leader's DebugRunResult stream. A few runs exercise both
    // leader hits (rc -6) and the inline worker-hit path.
    CHECK(dbg->addBreakpoint(fooAddr),
          "mt addBreakpoint(foo) failed: %s", dbg->lastError().c_str());
    for (int i = 0; i < 6; ++i) {
        r = dbg->run(0);
        if (r.rc == 1) break;  // process exited — done either way
    }
    dbg->removeBreakpoint(fooAddr);

    // Continue to process exit: workers are killed by exit().
    r = dbg->run(0);
    CHECK(r.rc == 1, "mt run->exit rc=%d want 1", r.rc);
    return failures ? 1 : 0;
}

// Group-stop phase: launch `<exe> gs` — three pthread workers spin
// incrementing their gs_count[] slots (shared mm, no foo calls).
// A breakpoint on main's FIRST `call foo` site must trigger the
// default group stop: every traced tid has to be ptrace-stopped
// (contextOk) when the leader's stop is reported. gs_count is then
// sampled at two consecutive leader stops — the counters MUST
// advance across the resume, proving the halted tids ran again.
static int runGs(const std::string& exe) {
    PtraceOpenParams params;
    params.exePath = exe;
    params.cmdArgs = {"gs"};
    PtraceImageInfo info;
    auto res = PtraceDebuggerBackend::open(params, info);
    CHECK(res.has_value(), "gs open failed: %s",
          res.has_value() ? "" : res.error.c_str());
    if (!res.has_value()) return 1;
    std::unique_ptr<IDebuggerBackend> dbg = std::move(res.value);
    auto* pdbg = static_cast<PtraceDebuggerBackend*>(dbg.get());
    const Addr mainAddr = findSym(dbg->symbols(), "main");
    const Addr fooAddr = findSym(dbg->symbols(), "foo");
    const Addr cntAddr = findSym(dbg->symbols(), "gs_count");
    CHECK(mainAddr != 0 && fooAddr != 0 && cntAddr != 0,
          "gs symbols missing (main=0x%" PRIx64 " foo=0x%" PRIx64
          " gs_count=0x%" PRIx64 ")",
          mainAddr, fooAddr, cntAddr);
    if (mainAddr == 0 || fooAddr == 0 || cntAddr == 0) return 1;
    const auto sites = findCallSites(*dbg, mainAddr, fooAddr, 2);
    CHECK(sites.size() >= 2, "gs: need 2 `call foo` sites, got %zu",
          sites.size());
    if (sites.size() < 2) return 1;

    auto sample = [&](unsigned long* out3) {
        for (int i = 0; i < 3; ++i) {
            uint64_t v = 0;
            if (!dbg->readMem(cntAddr + 8 * i, 8, v)) return false;
            out3[i] = v;
        }
        return true;
    };
    auto stoppedCount = [&]() {
        const auto th = pdbg->threads();
        uint32_t n = 0;
        for (const auto& t : th)
            if (t.contextOk) ++n;
        return std::pair<size_t, uint32_t>(th.size(), n);
    };

    // ---- stop 1: bp on the first `call foo` in main ----
    CHECK(dbg->addBreakpoint(sites[0]),
          "gs addBreakpoint(cs1) failed: %s", dbg->lastError().c_str());
    DebugRunResult r = dbg->run(0);
    CHECK(r.rc == -6 && dbg->pc() == sites[0],
          "gs run->cs1 rc=%d pc=0x%" PRIx64 " err=%s", r.rc, dbg->pc(),
          dbg->lastError().c_str());
    {
        const auto th = pdbg->threads();
        std::printf("info  gs threads() at stop1: %zu tids\n", th.size());
        for (const auto& t : th) {
            std::printf("info    tid=%u tgid=%u pc=0x%" PRIx64
                        " ctx=%d cur=%d\n",
                        t.tid, t.tgid, t.pc, t.contextOk ? 1 : 0,
                        t.isCurrent ? 1 : 0);
        }
        const auto sc = stoppedCount();
        CHECK(sc.first >= 4, "gs threads()=%zu want >=4", sc.first);
        CHECK(sc.second == sc.first,
              "gs: only %u/%zu tids stopped after bp hit "
              "(group stop failed)",
              sc.second, sc.first);
    }
    unsigned long c1[3] = {}, c2[3] = {};
    CHECK(sample(c1), "gs readMem gs_count@stop1 failed");

    // ---- stop 2: bp on the second `call foo`; workers must run ----
    CHECK(dbg->addBreakpoint(sites[1]),
          "gs addBreakpoint(cs2) failed: %s", dbg->lastError().c_str());
    r = dbg->run(0);
    CHECK(r.rc == -6 && dbg->pc() == sites[1],
          "gs run->cs2 rc=%d pc=0x%" PRIx64 " err=%s", r.rc, dbg->pc(),
          dbg->lastError().c_str());
    {
        const auto sc = stoppedCount();
        CHECK(sc.first >= 4 && sc.second == sc.first,
              "gs: tids not all stopped at stop2 (%u/%zu)",
              sc.second, sc.first);
    }
    CHECK(sample(c2), "gs readMem gs_count@stop2 failed");
    unsigned long delta = 0;
    for (int i = 0; i < 3; ++i) {
        std::printf("info  gs_count[%d]: %lu -> %lu\n", i, c1[i], c2[i]);
        if (c2[i] > c1[i]) delta += c2[i] - c1[i];
    }
    CHECK(delta > 0,
          "gs: workers made no progress across resume (delta=%lu)",
          delta);

    dbg->removeBreakpoint(sites[0]);
    dbg->removeBreakpoint(sites[1]);
    r = dbg->run(0);
    CHECK(r.rc == 1, "gs run->exit rc=%d want 1", r.rc);
    return failures ? 1 : 0;
}

// Worker watchpoint phase: launch `<exe> gs` — three pthread workers
// spin incrementing gs_count[] slots; ONLY non-leader tids ever
// write that memory (main writes `g`). A DR watchpoint on gs_count
// can therefore only fire on a worker tid: the backend must have
// armed the watch set on the worker's debug registers and routed
// the hit back as a WatchHit stop (rc -5) with the hit recorded.
// After clearWatchpoints the session must run cleanly to exit.
static int runGsWatch(const std::string& exe) {
    PtraceOpenParams params;
    params.exePath = exe;
    params.cmdArgs = {"gs"};
    PtraceImageInfo info;
    auto res = PtraceDebuggerBackend::open(params, info);
    CHECK(res.has_value(), "gswatch open failed: %s",
          res.has_value() ? "" : res.error.c_str());
    if (!res.has_value()) return 1;
    std::unique_ptr<IDebuggerBackend> dbg = std::move(res.value);
    auto* pdbg = static_cast<PtraceDebuggerBackend*>(dbg.get());
    const Addr mainAddr = findSym(dbg->symbols(), "main");
    const Addr fooAddr = findSym(dbg->symbols(), "foo");
    const Addr cntAddr = findSym(dbg->symbols(), "gs_count");
    CHECK(mainAddr != 0 && fooAddr != 0 && cntAddr != 0,
          "gswatch symbols missing (main=0x%" PRIx64 " foo=0x%" PRIx64
          " gs_count=0x%" PRIx64 ")",
          mainAddr, fooAddr, cntAddr);
    if (mainAddr == 0 || fooAddr == 0 || cntAddr == 0) return 1;
    const auto sites = findCallSites(*dbg, mainAddr, fooAddr, 2);
    CHECK(sites.size() >= 1, "gswatch: no `call foo` site found");
    if (sites.empty()) return 1;

    // Pause the leader at the first `call foo`: the group halt
    // leaves every worker ptrace-stopped AND gives them run time
    // beforehand (without a stop, main reaches exit before the
    // workers are even scheduled — no writes, no hits).
    CHECK(dbg->addBreakpoint(sites[0]),
          "gswatch addBreakpoint(cs1) failed: %s",
          dbg->lastError().c_str());
    DebugRunResult r = dbg->run(0);
    CHECK(r.rc == -6 && dbg->pc() == sites[0],
          "gswatch run->cs1 rc=%d pc=0x%" PRIx64 " err=%s", r.rc,
          dbg->pc(), dbg->lastError().c_str());

    // Arm the watch set while ALL tids are group-stopped: the DR
    // pokes succeed on every worker tid, not just the leader.
    // gs_count[0..2] (3 x 8 bytes = DR0-DR2) are written ONLY by
    // the worker spins — the leader never touches them, so any
    // hit is a non-leader hit. All three slots are armed because
    // worker scheduling is nondeterministic: whichever worker gets
    // CPU first during the window must land a watched write.
    dbg->clearWatchHits();
    bool armed = true;
    for (int i = 0; i < 3 && armed; ++i)
        armed = dbg->addWatchpoint(cntAddr + 8 * i, 8,
                                   WatchKind::Write);
    CHECK(armed, "gswatch addWatchpoint failed: %s",
          dbg->lastError().c_str());
    // A second breakpoint keeps the leader from racing to exit
    // while the workers spin up their first watched write.
    if (sites.size() >= 2)
        CHECK(dbg->addBreakpoint(sites[1]),
              "gswatch addBreakpoint(cs2) failed: %s",
              dbg->lastError().c_str());

    // Workers resume spinning; worker 0's next gs_count[0] write
    // must surface as a WatchHit (rc -5). Leader breakpoint hits
    // (rc -6) may interleave — keep running until the watch fires.
    bool gotWatch = false;
    for (int i = 0; i < 32 && !gotWatch; ++i) {
        r = dbg->run(0);
        if (r.rc == -5) gotWatch = true;
        else if (r.rc == 1) break;  // exited without a hit — fail
        if (i == 4 || i == 12) {
            uint64_t c0 = 0, c1 = 0, c2 = 0;
            dbg->readMem(cntAddr, 8, c0);
            dbg->readMem(cntAddr + 8, 8, c1);
            dbg->readMem(cntAddr + 16, 8, c2);
            const auto th = pdbg->threads();
            std::printf("info  gswatch i=%d rc=%d gs_count=%llu/%llu/%llu"
                        " tids=%zu\n",
                        i, r.rc,
                        (unsigned long long)c0, (unsigned long long)c1,
                        (unsigned long long)c2, th.size());
        }
    }
    CHECK(gotWatch,
          "gswatch: no worker watchpoint hit (last rc=%d err=%s)",
          r.rc, dbg->lastError().c_str());
    CHECK(!dbg->watchHits().empty(), "gswatch: watchHits empty");
    if (!dbg->watchHits().empty()) {
        const WatchHit& h = dbg->watchHits().back();
        CHECK(h.watchAddr >= cntAddr && h.watchAddr < cntAddr + 24 &&
                  (h.watchAddr - cntAddr) % 8 == 0,
              "gswatch watchAddr=0x%" PRIx64
              " want one of gs_count[0..2] @0x%" PRIx64,
              h.watchAddr, cntAddr);
        CHECK(h.pc != 0, "gswatch hit pc=0");
        std::printf("info  gswatch hit: addr=0x%" PRIx64 " pc=0x%"
                    PRIx64 " write=%d\n",
                    h.addr, h.pc, h.write ? 1 : 0);
    }
    // The hitting tid should be among the stopped threads (group
    // halt on the WatchHit stop parks every traced tid). If the
    // hit only surfaced when the leader exited (watchReportPending
    // on the exit path), the session is already dead and threads()
    // is legitimately empty — the hit itself was still verified.
    {
        const auto th = pdbg->threads();
        uint32_t stopped = 0;
        for (const auto& t : th)
            if (t.contextOk) ++stopped;
        CHECK(th.empty() || (stopped == th.size()),
              "gswatch: tids not group-stopped at watch hit "
              "(%u/%zu)", stopped, th.size());
    }

    // Disarm everywhere, drop the callsite breakpoints, then run
    // to exit: workers keep spinning (no more hits) until main
    // sets gs_stop.
    dbg->clearWatchpoints();
    dbg->removeBreakpoint(sites[0]);
    if (sites.size() >= 2) dbg->removeBreakpoint(sites[1]);
    r = dbg->run(0);
    CHECK(r.rc == 1, "gswatch run->exit rc=%d want 1", r.rc);
    return failures ? 1 : 0;
}

// Fork-child phase: launch `<exe> fork` — the fixture forks a child
// that writes a PRIVATE copy of `g` (0xC0FFEE) then parks in
// pause(). PTRACE_O_TRACEFORK must auto-attach it: threads() lists a
// tid whose tgid differs from the leader's. readMemTid() must read
// the CHILD's mm (marker visible, leader's g untouched), while
// writeMem must NOT leak into the child. The child tid is killed
// during cleanup (it's a single-threaded fork child: tid==pid).
static int runFork(const std::string& exe) {
    PtraceOpenParams params;
    params.exePath = exe;
    params.cmdArgs = {"fork"};
    PtraceImageInfo info;
    auto res = PtraceDebuggerBackend::open(params, info);
    CHECK(res.has_value(), "fork open failed: %s",
          res.has_value() ? "" : res.error.c_str());
    if (!res.has_value()) return 1;
    std::unique_ptr<IDebuggerBackend> dbg = std::move(res.value);
    auto* pdbg = static_cast<PtraceDebuggerBackend*>(dbg.get());
    const Addr fooAddr = findSym(dbg->symbols(), "foo");
    const Addr gAddr = findSym(dbg->symbols(), "g");
    CHECK(fooAddr != 0 && gAddr != 0, "fork symbols missing");
    if (fooAddr == 0 || gAddr == 0) return 1;
    CHECK(dbg->addBreakpoint(fooAddr),
          "fork addBreakpoint(foo) failed: %s", dbg->lastError().c_str());
    DebugRunResult r = dbg->run(0);
    CHECK(r.rc == -6 && dbg->pc() == fooAddr,
          "fork run->foo rc=%d pc=0x%" PRIx64 " err=%s", r.rc, dbg->pc(),
          dbg->lastError().c_str());
    auto th = pdbg->threads();
    for (const auto& t : th) {
        std::printf("info  fork tid=%u tgid=%u ctx=%d cur=%d\n", t.tid,
                    t.tgid, t.contextOk ? 1 : 0, t.isCurrent ? 1 : 0);
    }
    uint32_t childTid = 0;
    for (const auto& t : th) {
        if (!t.isCurrent && t.tgid != 0 && t.tgid != info.pid) {
            childTid = t.tid;
            break;
        }
    }
    CHECK(childTid != 0, "fork: no separate-tgid child tid found");
    if (childTid != 0) {
        uint64_t cv = 0;
        CHECK(pdbg->readMemTid(childTid, gAddr, 4, cv),
              "fork readMemTid(child) failed: %s",
              dbg->lastError().c_str());
        CHECK((cv & 0xFFFFFFFFull) == 0xC0FFEEull,
              "fork child g=0x%" PRIx64 " want 0xC0FFEE", cv);
        uint64_t lv = 0;
        CHECK(dbg->readMem(gAddr, 4, lv), "fork leader readMem g failed");
        CHECK((lv & 0xFFFFFFFFull) != 0xC0FFEEull,
              "fork leader g=0x%" PRIx64 " unexpectedly child marker",
              lv);
        // Writes target the leader's mm only — the child's copy of
        // g must keep its marker.
        CHECK(dbg->writeMem(gAddr, 4, 0x12345678ull),
              "fork writeMem failed");
        uint64_t cv2 = 0;
        CHECK(pdbg->readMemTid(childTid, gAddr, 4, cv2) &&
                  (cv2 & 0xFFFFFFFFull) == 0xC0FFEEull,
              "fork: writeMem leaked into child mm (g=0x%" PRIx64 ")",
              cv2);
        // Unknown tids are refused.
        uint64_t bv = 0;
        CHECK(!pdbg->readMemTid(999999, gAddr, 4, bv),
              "fork: readMemTid on unknown tid succeeded");
        // Kill the child; reads must then fail (mm is gone).
        kill(childTid, SIGKILL);
        usleep(100000);
        CHECK(!pdbg->readMemTid(childTid, gAddr, 4, bv),
              "fork: readMemTid on dead child succeeded");
    }
    dbg->removeBreakpoint(fooAddr);
    r = dbg->run(0);
    CHECK(r.rc == 1, "fork run->exit rc=%d want 1", r.rc);
    return failures ? 1 : 0;
}

// Exec phase: launch `<exe> exec <helper>` — the fixture execl()s the
// helper ELF. PTRACE_EVENT_EXEC must trigger a full image reload:
// symbols for the helper appear, the target's symbols are gone, and
// entry() is non-zero. The helper exits immediately; symbols persist
// after process exit, so the checks run post-mortem.
static int runExec(const std::string& exe, const std::string& helper) {
    PtraceOpenParams params;
    params.exePath = exe;
    params.cmdArgs = {"exec", helper};
    PtraceImageInfo info;
    auto res = PtraceDebuggerBackend::open(params, info);
    CHECK(res.has_value(), "exec open failed: %s",
          res.has_value() ? "" : res.error.c_str());
    if (!res.has_value()) return 1;
    std::unique_ptr<IDebuggerBackend> dbg = std::move(res.value);
    auto* pdbg = static_cast<PtraceDebuggerBackend*>(dbg.get());
    CHECK(findSym(dbg->symbols(), "foo") != 0,
          "exec: pre-exec target symbol 'foo' missing");
    DebugRunResult r{};
    for (int i = 0; i < 8; ++i) {
        r = dbg->run(0);
        if (r.rc == 1) break;  // process exit
        // Foreign/signal stops (-1/-3) may surface once; running
        // again delivers any pending signal and continues.
    }
    CHECK(r.rc == 1, "exec run->exit rc=%d want 1", r.rc);
    CHECK(findSym(dbg->symbols(), "exec_helper_marker") != 0,
          "exec: helper symbol 'exec_helper_marker' missing "
          "(note=%s)", pdbg->symbolNote().c_str());
    CHECK(findSym(dbg->symbols(), "g_helper") != 0,
          "exec: helper symbol 'g_helper' missing");
    CHECK(findSym(dbg->symbols(), "foo") == 0,
          "exec: stale target symbol 'foo' remains after exec");
    CHECK(dbg->entry() != 0, "exec: entry()=0 after image reload");
    return failures ? 1 : 0;
}

// Sibling fixture lookup: <dir-of-exe>/dc_ptrace_exec_helper must
// exist and be executable (built next to dc_ptrace_target by the
// same CMake block). Returns "" when absent so the phase skips
// cleanly on partial builds.
static std::string siblingHelper(const std::string& exe) {
    const size_t slash = exe.find_last_of('/');
    const std::string dir = slash == std::string::npos
                                ? std::string(".")
                                : exe.substr(0, slash);
    const std::string cand = dir + "/dc_ptrace_exec_helper";
    if (access(cand.c_str(), X_OK) == 0) return cand;
    return "";
}

// Fork+exec phase: launch `<exe> forkexec <helper>` — the fixture
// forks a child that execl()s the helper in "hold" mode (parks
// forever after touching its globals). The child's
// PTRACE_EVENT_EXEC must reload ITS OWN per-process symbol state:
// procImage(childTid) must show the helper's symbols
// (exec_helper_marker/g_helper), must NOT show the target's (foo),
// and must report entry()!=0 — while the leader's symbols() stays
// untouched (child execs never leak into the leader's table).
// Before the exec the child reports the INHERITED leader image
// (inherited=true). The child tid is killed during cleanup
// (single-threaded fork child: tid==pid).
static int runForkExec(const std::string& exe,
                       const std::string& helper) {
    PtraceOpenParams params;
    params.exePath = exe;
    params.cmdArgs = {"forkexec", helper};
    PtraceImageInfo info;
    auto res = PtraceDebuggerBackend::open(params, info);
    CHECK(res.has_value(), "forkexec open failed: %s",
          res.has_value() ? "" : res.error.c_str());
    if (!res.has_value()) return 1;
    std::unique_ptr<IDebuggerBackend> dbg = std::move(res.value);
    auto* pdbg = static_cast<PtraceDebuggerBackend*>(dbg.get());
    const Addr fooAddr = findSym(dbg->symbols(), "foo");
    CHECK(fooAddr != 0, "forkexec: leader symbol 'foo' missing");
    if (fooAddr == 0) return 1;
    CHECK(dbg->addBreakpoint(fooAddr),
          "forkexec addBreakpoint(foo) failed: %s",
          dbg->lastError().c_str());

    // Run until the leader stops (the foo breakpoint is preferred;
    // a few extra runs cover foreign/signal stops surfacing first).
    // The child's fork/exec event stops are consumed inline by
    // waitForStop — or parked by the group halt and classified on
    // the next pump — so its per-process image may already be
    // refreshed by the time the first bp stop is reported.
    DebugRunResult r = dbg->run(0);
    for (int i = 0; i < 8 && r.rc != -6 && r.rc != 1; ++i)
        r = dbg->run(0);
    CHECK(r.rc == -6 && dbg->pc() == fooAddr,
          "forkexec: leader did not reach foo bp (rc=%d pc=0x%" PRIx64
          " err=%s)", r.rc, dbg->pc(), dbg->lastError().c_str());

    // Find the fork child's tid: a traced tid whose tgid differs
    // from the leader's (separate thread group).
    auto findChildTid = [&]() -> uint32_t {
        for (const auto& t : pdbg->threads()) {
            if (!t.isCurrent && t.tgid != 0 && t.tgid != info.pid)
                return t.tid;
        }
        return 0;
    };
    uint32_t childTid = findChildTid();
    CHECK(childTid != 0, "forkexec: no separate-tgid child tid found");
    PtraceProcImage cimg{};

    // WAIT for the asserted condition instead of guessing with a
    // fixed sleep: poll procImage(childTid) until the child's exec'd
    // image is symbolized or a bounded ~5s budget expires. NOTE
    // procImage() only reflects PTRACE_EVENT_EXEC stops that
    // waitForStop has already classified, so each poll is paired
    // with a single-step pump: stepN(1) services every pending
    // ptrace event (the child's exec stop included) inside
    // waitForStop while advancing the leader by ONE instruction —
    // the traced child runs free the whole time. The fixture's
    // forkexec_mode waits for /proc/<pid>/exe to name the helper
    // before the leader reaches its call sites, so the exec is
    // normally classified by the first pump; the budget only covers
    // scheduling jitter under parallel load. The loop also ends
    // early if the leader exits (rc 1) — the session is then dead
    // and procImage can no longer report.
    bool gotChildImage = false;
    for (int i = 0; i < 5000 && !gotChildImage; ++i) {
        if (childTid == 0) childTid = findChildTid();
        if (childTid != 0 && pdbg->procImage(childTid, cimg) &&
            !cimg.inherited &&
            findSym(cimg.symbols, "exec_helper_marker") != 0) {
            gotChildImage = true;
            break;
        }
        const DebugRunResult s = dbg->stepN(1);
        if (s.rc == 1) break;
        usleep(1000);
    }
    CHECK(gotChildImage,
          "forkexec: child exec image not symbolized "
          "(note=%s)", cimg.symbolNote.c_str());
    if (gotChildImage) {
        CHECK(findSym(cimg.symbols, "g_helper") != 0,
              "forkexec: child symbol 'g_helper' missing");
        CHECK(findSym(cimg.symbols, "foo") == 0,
              "forkexec: stale leader symbol 'foo' in child image");
        CHECK(cimg.entry != 0, "forkexec: child entry=0");
        CHECK(!cimg.isLeader, "forkexec: child reported isLeader");
        CHECK(cimg.tgid != 0, "forkexec: child tgid=0");
        CHECK(cimg.inherited == false,
              "forkexec: post-exec child still marked inherited");
        // The leader's symbol table must be UNTOUCHED by the child's
        // exec — foo is still there and the helper's symbols are not.
        CHECK(findSym(dbg->symbols(), "foo") != 0,
              "forkexec: leader lost 'foo' after child exec");
        CHECK(findSym(dbg->symbols(), "exec_helper_marker") == 0,
              "forkexec: leader gained child symbol "
              "'exec_helper_marker'");
        // procImage on the leader tid reports the leader image.
        PtraceProcImage limg{};
        CHECK(pdbg->procImage(info.pid, limg) && limg.isLeader,
              "forkexec: procImage(leader) not isLeader");
        // Unknown tids are refused.
        PtraceProcImage bogus{};
        CHECK(!pdbg->procImage(999999, bogus),
              "forkexec: procImage on unknown tid succeeded");
    }
    if (childTid != 0) {
        kill(childTid, SIGKILL);
        usleep(100000);
    }
    dbg->removeBreakpoint(fooAddr);
    // The poll loop may have stepped the leader into foo's body or
    // parked it on a second foo hit — run until the process exits.
    DebugRunResult rx = dbg->run(0);
    for (int i = 0; i < 8 && rx.rc != 1; ++i) rx = dbg->run(0);
    CHECK(rx.rc == 1, "forkexec run->exit rc=%d want 1", rx.rc);
    return failures ? 1 : 0;
}

int main(int argc, char** argv) {
    if (argc >= 3 && std::strcmp(argv[1], "--attach") == 0) {
        return runAttach(static_cast<uint32_t>(std::strtoul(argv[2],
                                                          nullptr, 0)));
    }
    if (argc >= 4 && std::strcmp(argv[1], "--spawn-attach") == 0) {
        return runSpawnAttach(argv[2], argv[3]);
    }
    if (argc < 2) {
        std::fprintf(stderr,
                     "usage: %s <exe> [callsite1_hex [callsite2_hex]]\n"
                     "       %s --attach <pid>\n",
                     argv[0], argv[0]);
        return 2;
    }
    const std::string exe = argv[1];
    // Optional callsite byte-offsets from `main`; when both are 0 the
    // harness auto-detects `call foo` (E8 rel32) sites itself.
    const uint64_t callsite1Off =
        argc >= 3 ? std::strtoull(argv[2], nullptr, 0) : 0;
    const uint64_t callsite2Off =
        argc >= 4 ? std::strtoull(argv[3], nullptr, 0) : 0;

    // ---------- open (launch) ----------
    PtraceOpenParams params;
    params.exePath = exe;
    PtraceImageInfo info;
    auto res = PtraceDebuggerBackend::open(params, info);
    CHECK(res.has_value(), "open failed: %s",
          res.has_value() ? "" : res.error.c_str());
    if (!res.has_value()) return 1;
    std::unique_ptr<IDebuggerBackend> dbg = std::move(res.value);

    CHECK(dbg->name() && std::strcmp(dbg->name(), "ptrace") == 0,
          "name=%s", dbg->name());
    CHECK(dbg->archName() == "x86-64", "arch=%s",
          dbg->archName().c_str());
    CHECK(info.pid != 0, "info.pid=0");
    CHECK(info.entry != 0, "info.entry=0");
    CHECK(info.imageBase != 0, "info.imageBase=0");
    CHECK(dbg->supportsWatchpoints(), "supportsWatchpoints false");
    CHECK(dbg->supportsStepOver(), "supportsStepOver false");
    CHECK(dbg->supportsStepOut(), "supportsStepOut false");
    CHECK(dbg->threadCount() >= 1, "threadCount=%u",
          dbg->threadCount());
    CHECK(dbg->regionCount() > 0, "regionCount=0");
    CHECK(!dbg->symbols().empty(), "no symbols (note=%s)",
          static_cast<PtraceDebuggerBackend*>(dbg.get())
              ->symbolNote()
              .c_str());

    const Addr mainAddr = findSym(dbg->symbols(), "main");
    const Addr fooAddr = findSym(dbg->symbols(), "foo");
    const Addr gAddr = findSym(dbg->symbols(), "g");
    CHECK(mainAddr != 0, "symbol 'main' missing");
    CHECK(fooAddr != 0, "symbol 'foo' missing");
    CHECK(gAddr != 0, "symbol 'g' missing");

    // ---------- registers ----------
    const auto& desc = dbg->regDesc();
    CHECK(desc.size() == 56, "regDesc size=%zu want 56", desc.size());
    uint8_t rb[8] = {};
    CHECK(dbg->regRead(16, rb, 8), "regRead rip failed");
    uint64_t rip = 0;
    for (int i = 7; i >= 0; --i) rip = (rip << 8) | rb[i];
    CHECK(rip == dbg->pc(), "rip reg 0x%" PRIx64 " != pc() 0x%" PRIx64,
          rip, dbg->pc());
    CHECK(dbg->regRead(7, rb, 8), "regRead rsp failed");
    uint64_t rsp = 0;
    for (int i = 7; i >= 0; --i) rsp = (rsp << 8) | rb[i];
    CHECK(rsp != 0, "rsp=0");

    // regWrite/regRead round-trip on rcx (idx 2) — clobbers a
    // caller-saved reg at the exec stop; harmless.
    const uint8_t rcxVal[8] = {0x41, 0x42, 0x43, 0x44,
                               0x45, 0x46, 0x47, 0x48};
    CHECK(dbg->regWrite(2, rcxVal, 8), "regWrite rcx failed");
    uint8_t rb2[8] = {};
    CHECK(dbg->regRead(2, rb2, 8) && std::memcmp(rb2, rcxVal, 8) == 0,
          "rcx round-trip mismatch");

    // ---------- memory ----------
    if (gAddr != 0) {
        CHECK(dbg->writeMem(gAddr, 4, 0x11223344ull),
              "writeMem g failed");
        uint64_t mv = 0;
        CHECK(dbg->readMem(gAddr, 4, mv) &&
                  (mv & 0xFFFFFFFFull) == 0x11223344ull,
              "readMem g=0x%" PRIx64, mv);
        dbg->writeMem(gAddr, 4, 0);
    }
    uint64_t spv = 0;
    CHECK(dbg->readMem(rsp, 8, spv), "readMem [rsp] failed");

    // ---------- stepping ----------
    DebugRunResult s = dbg->stepN(4);
    CHECK(s.rc == 0, "stepN(4) rc=%d", s.rc);
    CHECK(dbg->steps() >= 4, "steps()=%" PRIu64, dbg->steps());
    CHECK(dbg->pc() != rip, "pc unchanged after steps");

    // ---------- breakpoint at main ----------
    CHECK(mainAddr != 0 && dbg->addBreakpoint(mainAddr),
          "addBreakpoint(main) failed: %s", dbg->lastError().c_str());
    DebugRunResult r = dbg->run(0);
    CHECK(r.rc == -6, "run->main rc=%d want -6 (err=%s)", r.rc,
          dbg->lastError().c_str());
    CHECK(dbg->lastBreakpointHit() == mainAddr,
          "lastBreakpointHit=0x%" PRIx64 " want 0x%" PRIx64,
          dbg->lastBreakpointHit(), mainAddr);
    CHECK(dbg->pc() == mainAddr, "pc after bp=0x%" PRIx64,
          dbg->pc());

    // ---------- stackTrace inside main ----------
    {
        auto frames = static_cast<PtraceDebuggerBackend*>(dbg.get())
                          ->stackTrace();
        CHECK(!frames.empty(), "stackTrace empty (note=%s)",
              static_cast<PtraceDebuggerBackend*>(dbg.get())
                  ->unwindNote()
                  .c_str());
        if (!frames.empty()) {
            CHECK(frames[0].pc == mainAddr, "frame0 pc=0x%" PRIx64,
                  frames[0].pc);
            CHECK(!frames[0].module.empty(), "frame0 module empty");
            std::printf("info  frame0: pc=0x%" PRIx64 " mod=%s fn=%s\n",
                        frames[0].pc, frames[0].module.c_str(),
                        frames[0].function.c_str());
        }
    }

    // ---------- stepOver across the FIRST `call foo` ----------
    // Lands just past callsite1; foo has NOT been breakpointed yet —
    // the second call below still reaches it.
    Addr callsite1 = mainAddr + callsite1Off;
    Addr callsite2 = mainAddr + callsite2Off;
    if (callsite1Off == 0 && callsite2Off == 0 && mainAddr != 0) {
        const auto sites = findCallSites(*dbg, mainAddr, fooAddr, 2);
        if (sites.size() > 0) callsite1 = sites[0];
        if (sites.size() > 1) callsite2 = sites[1];
        std::printf("info  auto callsites: %zu found (cs1=0x%" PRIx64
                    " cs2=0x%" PRIx64 ")\n",
                    sites.size(), callsite1, callsite2);
    }
    const bool haveCs1 = callsite1 != mainAddr && callsite1 != 0;
    const bool haveCs2 = callsite2 != mainAddr && callsite2 != 0;
    if (haveCs1) {
        CHECK(dbg->addBreakpoint(callsite1),
              "addBreakpoint(callsite1) failed: %s",
              dbg->lastError().c_str());
        r = dbg->run(0);
        CHECK(r.rc == -6 && dbg->pc() == callsite1,
              "run->callsite1 rc=%d pc=0x%" PRIx64 " err=%s", r.rc,
              dbg->pc(), dbg->lastError().c_str());
        uint64_t insn = 0;
        CHECK(dbg->readMem(callsite1, 8, insn), "readMem callsite1");
        CHECK((insn & 0xFF) == 0xE8,
              "callsite1 insn not E8 call: 0x%" PRIx64, insn & 0xFF);
        const Addr expectedRet = callsite1 + 5;
        DebugRunResult so = dbg->stepOver();
        CHECK(so.rc == 0, "stepOver rc=%d (err=%s)", so.rc,
              dbg->lastError().c_str());
        CHECK(dbg->pc() == expectedRet,
              "stepOver pc=0x%" PRIx64 " want 0x%" PRIx64, dbg->pc(),
              expectedRet);
        dbg->removeBreakpoint(callsite1);
    }

    // ---------- bp at foo (via 2nd call) + stepOut ----------
    // Run to callsite2 first so pc sits at the second `call foo`;
    // then a foo breakpoint + stepOut exercises the return-address
    // heuristic back into main.
    if (fooAddr != 0 && haveCs2) {
        CHECK(dbg->addBreakpoint(callsite2),
              "addBreakpoint(callsite2) failed: %s",
              dbg->lastError().c_str());
        r = dbg->run(0);
        CHECK(r.rc == -6 && dbg->pc() == callsite2,
              "run->callsite2 rc=%d pc=0x%" PRIx64, r.rc, dbg->pc());
        CHECK(dbg->addBreakpoint(fooAddr),
              "addBreakpoint(foo) failed: %s", dbg->lastError().c_str());
        r = dbg->run(0);
        CHECK(r.rc == -6 && dbg->pc() == fooAddr,
              "run->foo rc=%d pc=0x%" PRIx64, r.rc, dbg->pc());
        // stackTrace while stopped at foo's entry.
        auto frames = static_cast<PtraceDebuggerBackend*>(dbg.get())
                          ->stackTrace();
        CHECK(!frames.empty(), "stackTrace@foo empty");
        if (!frames.empty()) {
            std::printf("info  @foo frame0: pc=0x%" PRIx64 " fn=%s "
                        "nframes=%zu\n",
                        frames[0].pc, frames[0].function.c_str(),
                        frames.size());
        }
        DebugRunResult so = dbg->stepOut();
        // stepOut returns to the insn after `call foo` in main.
        CHECK(so.rc == 0, "stepOut rc=%d (err=%s)", so.rc,
              dbg->lastError().c_str());
        CHECK(dbg->pc() == callsite2 + 5,
              "stepOut pc=0x%" PRIx64 " want 0x%" PRIx64, dbg->pc(),
              callsite2 + 5);
        dbg->removeBreakpoint(fooAddr);
        dbg->removeBreakpoint(callsite2);
    }

    // ---------- hardware watchpoint on g ----------
    if (gAddr != 0) {
        dbg->clearWatchHits();
        CHECK(dbg->addWatchpoint(gAddr, 4, WatchKind::Write),
              "addWatchpoint failed: %s", dbg->lastError().c_str());
        r = dbg->run(0);
        CHECK(r.rc == -5, "run->watch rc=%d want -5 (err=%s)", r.rc,
              dbg->lastError().c_str());
        CHECK(!dbg->watchHits().empty(), "watchHits empty");
        if (!dbg->watchHits().empty()) {
            const WatchHit& h = dbg->watchHits().back();
            CHECK(h.watchAddr == gAddr,
                  "watchAddr=0x%" PRIx64 " want 0x%" PRIx64, h.watchAddr,
                  gAddr);
            std::printf("info  watch hit: addr=0x%" PRIx64 " pc=0x%" PRIx64
                        " write=%d\n",
                        h.addr, h.pc, h.write ? 1 : 0);
        }
        dbg->clearWatchpoints();
        // Continue to exit: rc 1 = process exit.
        r = dbg->run(0);
        CHECK(r.rc == 1, "run->exit rc=%d want 1", r.rc);
        CHECK(dbg->threadCount() == 0, "threadCount after exit=%u",
              dbg->threadCount());
    }

    // ---------- regions sanity ----------
    bool sawExec = false;
    for (size_t i = 0; i < dbg->regionCount(); ++i) {
        (void)dbg->regionBase(i);
        (void)dbg->regionSize(i);
        (void)dbg->regionWritable(i);
    }
    // (perms aren't exposed; just ensure enumeration didn't crash)
    CHECK(true, "region enumeration ok (%zu regions)",
          dbg->regionCount());
    (void)sawExec;

    // ---------- multithreaded clone-following phase ----------
    runMt(exe);

    // ---------- group-stop phase ----------
    runGs(exe);

    // ---------- worker-tid hardware watchpoint phase ----------
    runGsWatch(exe);

    // ---------- fork-child read-only memory phase ----------
    runFork(exe);

    // ---------- exec image-reload phase ----------
    const std::string helper = siblingHelper(exe);
    if (!helper.empty()) {
        runExec(exe, helper);
        // Same helper image, but exec'd by a fork CHILD: the
        // backend must re-symbolize the child's own process image.
        runForkExec(exe, helper);
    } else {
        std::printf("info  dc_ptrace_exec_helper not found — "
                    "exec phase skipped\n");
    }

    std::printf("\n%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
