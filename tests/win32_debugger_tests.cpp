// Win32DebuggerBackend tests (src/win32_debugger.cpp,
// include/dc/debugger.hpp): capability honesty, open() failure paths,
// and a real launch+attach+step+breakpoint session against a child
// process — the test binary itself re-launched with
// "--win32-dbg-child <parentpid>", which just waits on the parent
// handle (self-terminating if the test dies, so no orphans).

#include "dc/debugger.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace {

int failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__,   \
                         #cond);                                           \
            ++failures;                                                    \
        }                                                                  \
    } while (0)

int regIndex(const dc::IDebuggerBackend& dbg, const char* name) {
    const auto& descs = dbg.regDesc();
    for (size_t i = 0; i < descs.size(); ++i) {
        if (std::strcmp(descs[i].name, name) == 0)
            return static_cast<int>(i);
    }
    return -1;
}

#ifdef _WIN32

// Child mode: wait on the parent's process handle so the debuggee
// cannot outlive the test (which would orphan a sleeper).
int runChild(uint32_t parentPid) {
    HANDLE parent = OpenProcess(SYNCHRONIZE, FALSE, parentPid);
    if (parent) {
        WaitForSingleObject(parent, INFINITE);
        CloseHandle(parent);
    } else {
        for (;;) Sleep(1000);  // fallback: still self-limiting via kill
    }
    return 0;
}

std::string selfExe() {
    char buf[MAX_PATH * 2] = {};
    const DWORD n = GetModuleFileNameA(nullptr, buf, sizeof(buf));
    return std::string(buf, n ? static_cast<size_t>(n) : 0);
}

void killPid(uint32_t pid) {
    HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
    if (h) {
        TerminateProcess(h, 1);
        CloseHandle(h);
    }
}

#endif  // _WIN32

}  // namespace

int main(int argc, char** argv) {
#ifdef _WIN32
    // Child mode: argv[1] == "--win32-dbg-child", argv[2] = parent pid.
    if (argc >= 3 && std::strcmp(argv[1], "--win32-dbg-child") == 0) {
        return runChild(static_cast<uint32_t>(std::strtoul(argv[2],
                                                         nullptr, 10)));
    }

    // ---- open() validation failures (no debug session leaked) ----
    {
        dc::Win32ImageInfo info;
        dc::Win32OpenParams p;  // neither pid nor exePath
        auto r = dc::Win32DebuggerBackend::open(p, info);
        CHECK(!r);
        p.pid = 4;
        p.exePath = "C:\\nonexistent\\nope.exe";
        r = dc::Win32DebuggerBackend::open(p, info);
        CHECK(!r);  // both set -> rejected before touching the OS
    }
    {
        dc::Win32ImageInfo info;
        dc::Win32OpenParams p;
        p.exePath = "C:\\definitely\\not\\a\\real\\binary.exe";
        auto r = dc::Win32DebuggerBackend::open(p, info);
        CHECK(!r);  // PE parse fails
    }
    {
        dc::Win32ImageInfo info;
        dc::Win32OpenParams p;
        p.pid = 0xFFFFFFFEu;  // no such process
        auto r = dc::Win32DebuggerBackend::open(p, info);
        CHECK(!r);  // DebugActiveProcess fails
    }

    // ---- real launch: debuggee = this test binary in child mode ----
    const std::string exe = selfExe();
    CHECK(!exe.empty());
    uint32_t childPid = 0;
    {
        dc::Win32OpenParams p;
        p.exePath = exe;
        p.cmdArgs = {"--win32-dbg-child",
                     std::to_string(GetCurrentProcessId())};
        dc::Win32ImageInfo info;
        auto opened = dc::Win32DebuggerBackend::open(p, info);
        CHECK(opened);
        if (!opened) {
            std::fprintf(stderr, "launch failed: %s\n",
                         opened.error.c_str());
            return 1;
        }
        dc::IDebuggerBackend& dbg = *opened.value;
        childPid = info.pid;
        CHECK(childPid != 0);
        CHECK(info.imageBase != 0);
        CHECK(info.entry != 0);

        // ---- identity & honest capabilities ----
        CHECK(std::string(dbg.name()) == "win32");
        CHECK(dbg.archName() == "x86-64");
        CHECK(dbg.threadCount() >= 1);
        CHECK(!dbg.supportsWatchpoints());
        CHECK(!dbg.supportsReverse());
        CHECK(!dbg.supportsStepOver());
        CHECK(dbg.supportsStepOut());   // [rsp] heuristic
        CHECK(dbg.supportsBreakpoints());
        CHECK(!dbg.tracing());
        CHECK(dbg.symbols().empty());   // no PDB lane yet

        // ---- registers: amd64 table, rip/rsp sane ----
        CHECK(dbg.regDesc().size() == 56);
        const int ripIdx = regIndex(dbg, "rip");
        const int rspIdx = regIndex(dbg, "rsp");
        const int raxIdx = regIndex(dbg, "rax");
        CHECK(ripIdx >= 0 && rspIdx >= 0 && raxIdx >= 0);
        const dc::Addr rip0 = dbg.pc();
        CHECK(rip0 != 0);
        CHECK(dbg.regValue(rspIdx) != 0);

        // ---- memory: read the insn bytes at rip ----
        uint64_t insn = 0;
        CHECK(dbg.readMem(rip0, 8, insn));
        // Poke-and-verify through writeMem (read-modify-write same qword).
        CHECK(dbg.writeMem(rip0, 8, insn));
        uint64_t back = 0;
        CHECK(dbg.readMem(rip0, 8, back) && back == insn);

        // ---- regions ----
        CHECK(dbg.regionCount() > 0);
        bool sawImage = false;
        for (size_t i = 0; i < dbg.regionCount(); ++i) {
            if (dbg.regionBase(i) <= rip0 &&
                rip0 < dbg.regionBase(i) + dbg.regionSize(i))
                sawImage = true;
        }
        CHECK(sawImage);

        // ---- breakpoints: int3 at current rip, then step over it ----
        CHECK(dbg.addBreakpoint(rip0));
        CHECK(!dbg.addBreakpoint(rip0));  // dup -> false
        CHECK(dbg.breakpoints().size() == 1);
        dc::DebugRunResult r = dbg.stepN(1);
        // First step executes the int3 -> breakpoint hit, rip rewound.
        CHECK(r.rc == -6);
        CHECK(dbg.pc() == rip0);
        CHECK(dbg.lastBreakpointHit() == rip0);
        // Second step executes the restored insn -> rip advances.
        r = dbg.stepN(1);
        CHECK(r.rc == 0);
        CHECK(dbg.pc() != rip0);
        CHECK(dbg.steps() >= 1);  // the restored insn stepped once
        // bp re-armed after the step: hitting it again works.
        // (rip moved; set a fresh bp at the new pc and step into it.)
        const dc::Addr rip1 = dbg.pc();
        CHECK(dbg.addBreakpoint(rip1));
        r = dbg.stepN(1);
        CHECK(r.rc == -6);
        CHECK(dbg.pc() == rip1);
        CHECK(dbg.removeBreakpoint(rip1));
        CHECK(dbg.removeBreakpoint(rip0));
        CHECK(dbg.breakpoints().empty());
        CHECK(dbg.lastBreakpointHit() == 0);

        // ---- register write: rax round-trip ----
        const uint8_t raxBytes[8] = {0x34, 0x12, 0, 0, 0, 0, 0, 0};
        CHECK(dbg.regWrite(raxIdx, raxBytes, 8));
        CHECK(dbg.regValue(raxIdx) == 0x1234);

        // ---- setPc: jump pc forward one byte is unsafe; just verify
        // the write path sticks (set to current pc). ----
        dbg.setPc(dbg.pc());
        CHECK(dbg.pc() != 0);

        // ---- detach on destruction: child keeps running (sleeps on
        // the parent handle) ----
        const uint32_t pid = childPid;
        opened.value.reset();  // ~Win32DebuggerBackend detaches
        // Child should still be alive (detach != kill).
        HANDLE probe = OpenProcess(SYNCHRONIZE, FALSE, pid);
        CHECK(probe != nullptr);
        if (probe) {
            CHECK(WaitForSingleObject(probe, 0) == WAIT_TIMEOUT);
            CloseHandle(probe);
        }
        killPid(pid);
    }

    // ---- attach path: relaunch a child, attach by pid ----
    {
        dc::Win32OpenParams lp;
        lp.exePath = exe;
        lp.cmdArgs = {"--win32-dbg-child",
                      std::to_string(GetCurrentProcessId())};
        // Launch WITHOUT the debugger first? open() always debugs.
        // Instead: launch via backend, detach, then re-attach.
        dc::Win32ImageInfo info;
        auto opened = dc::Win32DebuggerBackend::open(lp, info);
        CHECK(opened);
        if (opened) {
            const uint32_t pid = info.pid;
            opened.value.reset();  // detach; child keeps waiting
            dc::Win32ImageInfo ainfo;
            dc::Win32OpenParams ap;
            ap.pid = pid;
            auto attached = dc::Win32DebuggerBackend::open(ap, ainfo);
            CHECK(attached);
            if (!attached) {
                std::fprintf(stderr, "attach failed: %s\n",
                             attached.error.c_str());
            }
            if (attached) {
                dc::IDebuggerBackend& dbg = *attached.value;
                CHECK(dbg.archName() == "x86-64");
                CHECK(dbg.pc() != 0);
                uint64_t v = 0;
                CHECK(dbg.readMem(dbg.pc(), 8, v));
                // One real step on the attached process (the backend
                // swallows the phantom breakin int3 DebugBreakProcess
                // can leave queued).
                dc::DebugRunResult r = dbg.stepN(1);
                if (r.rc != 0) {
                    std::fprintf(stderr, "attach step rc=%d pc=0x%llx\n",
                                 r.rc,
                                 (unsigned long long)r.pc);
                }
                CHECK(r.rc == 0);
                attached.value.reset();
            }
            killPid(pid);
        }
    }
#else
    std::printf("win32_debugger_tests: skipped (not Windows)\n");
#endif

    if (failures == 0) {
        std::printf("win32_debugger_tests: OK\n");
        return 0;
    }
    std::fprintf(stderr, "win32_debugger_tests: %d failure(s)\n",
                 failures);
    return 1;
}
