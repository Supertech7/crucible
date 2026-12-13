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
#include <tlhelp32.h>
#endif

namespace {

int failures = 0;

#define CHECK(cond, ...)                                                        \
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

// ---- multithreaded child ("--win32-dbg-threads") -------------------------
// Spawns a spinning writer thread and an event-parked thread, then the
// main thread parks on the parent handle like runChild. The spin
// thread's constant writes to g_thFlag give the parent a deterministic
// DR-watchpoint stop with all three threads alive and frozen — the
// state threads()/stackTrace() are exercised in. thSpinProc is
// dllexported so the PE export lane gives stackTrace() a known symbol
// to resolve frame names against.
static volatile uint64_t g_thFlag = 0;
static HANDLE g_thEvt = nullptr;

extern "C" __declspec(dllexport) DWORD WINAPI thSpinProc(LPVOID) {
    for (;;) {
        g_thFlag += 1;
        Sleep(0);
    }
    return 0;
}

extern "C" __declspec(dllexport) DWORD WINAPI thWaitProc(LPVOID) {
    if (g_thEvt) WaitForSingleObject(g_thEvt, INFINITE);
    return 0;
}

int runThreadsChild(uint32_t parentPid) {
    g_thEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE t1 = CreateThread(nullptr, 0, thSpinProc, nullptr, 0,
                             nullptr);
    HANDLE t2 = CreateThread(nullptr, 0, thWaitProc, nullptr, 0,
                             nullptr);
    (void)t1;
    (void)t2;
    HANDLE parent = OpenProcess(SYNCHRONIZE, FALSE, parentPid);
    if (parent) {
        WaitForSingleObject(parent, INFINITE);
        CloseHandle(parent);
    } else {
        for (;;) Sleep(1000);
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

// ---- debuggee payload -----------------------------------------------------
// The launched child sits in runChild() (WaitForSingleObject on the
// parent) until the test hijacks its thread with setPc() into
// dbgSequence. dbgSequence performs a real `call` (stepOver target),
// writes a watched global (DR watchpoint target), and spawns one
// thread that writes it in a tight loop (per-thread DR arming) plus
// one short-lived thread that exits while watchpoints may be armed.
// Addresses are computed parent-side as imageBase + RVA so no symbols
// or shared memory are needed.

static volatile uint64_t g_dbgWatched = 0;
static volatile uint64_t g_dbgCalleeRan = 0;
static volatile uint64_t g_dbgExitThreadRan = 0;
static volatile uint64_t g_dbgSpinRan = 0;

// The hijacked thread never ran main(), so the parent pid argument was
// never stored — recover it from the process snapshot instead (the
// debuggee's parent is the test process that launched it).
void dbgWaitForParent() {
    DWORD parentPid = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32 pe{};
        pe.dwSize = sizeof(pe);
        if (Process32First(snap, &pe)) {
            do {
                if (pe.th32ProcessID == GetCurrentProcessId()) {
                    parentPid = pe.th32ParentProcessID;
                    break;
                }
            } while (Process32Next(snap, &pe));
        }
        CloseHandle(snap);
    }
    HANDLE p = parentPid
                   ? OpenProcess(SYNCHRONIZE, FALSE, parentPid)
                   : nullptr;
    if (p) {
        WaitForSingleObject(p, INFINITE);
        CloseHandle(p);
    } else {
        for (;;) Sleep(1000);  // fallback: still self-limiting via kill
    }
}

static void __declspec(noinline) dbgCallee() {
    g_dbgCalleeRan = 1;
    g_dbgWatched += 3;
}

static DWORD WINAPI dbgSpinThread(LPVOID) {
    g_dbgSpinRan = 1;
    for (;;) g_dbgWatched += 1;  // pure spin: a write every few insns
    return 0;
}

static DWORD WINAPI dbgExitThread(LPVOID) {
    Sleep(1500);  // exits mid-test while DRs may be armed
    g_dbgExitThreadRan = 1;
    return 0;
}

static void __declspec(noinline) dbgSequence() {
    // Threads created up-front exercise the CREATE_THREAD DR-arm path;
    // in this pre-CRT-hijacked process they may stall in loader init,
    // so the deterministic watched writes below come from the MAIN
    // thread (which stays in user mode and keeps producing hits).
    HANDLE t1 = CreateThread(nullptr, 0, dbgSpinThread, nullptr, 0,
                             nullptr);
    if (t1) CloseHandle(t1);
    dbgCallee();                 // <- the E8 call site stepOver uses
    g_dbgWatched = 0x1234;       // <- first watched write
    HANDLE t2 = CreateThread(nullptr, 0, dbgExitThread, nullptr, 0,
                             nullptr);
    if (t2) CloseHandle(t2);
    // ~30s of main-thread watched writes: bursts of 2000 stores between
    // yields so a watchpoint hits every few instructions (stepN finds
    // one fast) while run() hits instantly. GetTickCount64 keeps the
    // loop bounded; afterwards dbgWaitForParent parks the process.
    const ULONGLONG deadline = GetTickCount64() + 30000;
    while (GetTickCount64() < deadline) {
        for (int j = 0; j < 2000; ++j) g_dbgWatched += 1;
        Sleep(0);
    }
    dbgWaitForParent();          // park until the test process dies
}

// True for bytes that can precede an opcode (legacy prefixes, 66/67,
// REX) — mirrors the backend's stepOver scan.
bool isPrefixByte(uint8_t b) {
    switch (b) {
        case 0xF0: case 0xF2: case 0xF3:
        case 0x66: case 0x67:
        case 0x2E: case 0x36: case 0x3E:
        case 0x26: case 0x64: case 0x65:
            return true;
        default:
            return b >= 0x40 && b <= 0x4F;
    }
}

#endif  // _WIN32

}  // namespace

#ifdef _WIN32
// Exported so the PE export-table symbol lane has a deterministic
// symbol to find: this test exe is built without /Zi (Release), so
// there is no PDB — the dbghelp PDB lane legitimately finds nothing
// and the export lane is what symbols() must surface.
__declspec(dllexport) void win32DbgSymbolsProbe() {}
#endif

int main(int argc, char** argv) {
    // ---- pure-helper tests: ARM64 frame-pointer chain unwind ------
    // dc::win32dbg::arm64FpChain (include/dc/debugger.hpp) is the
    // separable core of Win32DebuggerBackend::stackTrace()'s ARM64
    // path — exercised here on synthetic memory, no debug session.
    {
        // Frame record at x29: [fp+0]=caller fp, [fp+8]=saved LR.
        std::vector<std::pair<uint64_t,
                              std::pair<uint64_t, uint64_t>>> mem;
        auto rd = [&](uint64_t addr, void* buf, size_t n) -> bool {
            if (n != 16) return false;
            uint64_t* o = static_cast<uint64_t*>(buf);
            for (const auto& e : mem) {
                if (e.first == addr) {
                    o[0] = e.second.first;
                    o[1] = e.second.second;
                    return true;
                }
            }
            return false;
        };
        // 3-deep chain: leaf fp=0x1000 -> 0x2000 -> 0x3000 -> terminator.
        mem = {{0x1000, {0x2000, 0x4010}},
               {0x2000, {0x3000, 0x4020}},
               {0x3000, {0, 0x4030}}};
        auto fr = dc::win32dbg::arm64FpChain(0x5000, 0x0FF0, 0x1000, 0,
                                           rd);
        CHECK(fr.size() == 4);
        CHECK(fr[0].pc == 0x5000 && fr[0].sp == 0x0FF0 &&
              fr[0].fp == 0x1000);
        CHECK(fr[1].pc == 0x4010 && fr[1].fp == 0x2000 &&
              fr[1].sp == 0x1010);
        CHECK(fr[2].pc == 0x4020 && fr[2].fp == 0x3000 &&
              fr[2].sp == 0x2010);
        // nextFp==0 terminates the chain but still yields the outermost
        // frame's pc (saved LR of the top record).
        CHECK(fr[3].pc == 0x4030 && fr[3].fp == 0 && fr[3].sp == 0x3010);
        // fp==0: leaf-only frame.
        fr = dc::win32dbg::arm64FpChain(0x5000, 0x0FF0, 0, 0, rd);
        CHECK(fr.size() == 1 && fr[0].pc == 0x5000);
        // Corrupt chain: caller fp not increasing -> walk stops.
        mem = {{0x1000, {0x0800, 0x4010}}};
        fr = dc::win32dbg::arm64FpChain(0x5000, 0, 0x1000, 0, rd);
        CHECK(fr.size() == 1);
        // Zero saved LR -> no caller frame.
        mem = {{0x1000, {0x2000, 0}}};
        fr = dc::win32dbg::arm64FpChain(0x5000, 0, 0x1000, 0, rd);
        CHECK(fr.size() == 1);
        // Misaligned saved LR (not a plausible insn addr) -> stop.
        mem = {{0x1000, {0x2000, 0x4011}}};
        fr = dc::win32dbg::arm64FpChain(0x5000, 0, 0x1000, 0, rd);
        CHECK(fr.size() == 1);
        // Unreadable frame record -> leaf only.
        mem.clear();
        fr = dc::win32dbg::arm64FpChain(0x5000, 0, 0x1000, 0, rd);
        CHECK(fr.size() == 1);
        // maxFrames caps the walk.
        mem = {{0x1000, {0x2000, 0x4010}},
               {0x2000, {0x3000, 0x4020}},
               {0x3000, {0, 0x4030}}};
        fr = dc::win32dbg::arm64FpChain(0x5000, 0, 0x1000, 2, rd);
        CHECK(fr.size() == 2);
        // pc==0 -> empty.
        fr = dc::win32dbg::arm64FpChain(0, 0, 0x1000, 0, rd);
        CHECK(fr.empty());
    }

    // ---- pure-helper tests: ARM64 .pdata/.xdata unwind ----
    // dc::win32dbg's ARM64 packed-unwind decoder + UNWIND_INFO code
    // interpreter (include/dc/debugger.hpp), exercised on synthetic
    // records and a synthetic address space — no debug session, and
    // no ARM64 hardware required (the logic is pure byte/memory math).
    {
        namespace wd = dc::win32dbg;
        // Record-kind decoding: low 2 bits of the second word.
        CHECK(wd::arm64PdataKind(0x2000) == wd::Arm64PdataKind::kXdata);
        CHECK(wd::arm64PdataKind(0x416101ed) ==
              wd::Arm64PdataKind::kPacked);
        CHECK(wd::arm64PdataKind(0x2002) ==
              wd::Arm64PdataKind::kPackedFragment);
        CHECK(wd::arm64PdataKind(0x3003) == wd::Arm64PdataKind::kLink);
        CHECK(wd::arm64PdataAuxRva(0x416101ed) == 0x416101ec);

        // Packed decode — the MS doc's worked example 0x416101ed:
        // "functionLength[492] RegF[0] RegI[1] H[0]
        //  frameChainReturn[Chained] frameSize[2080]".
        {
            const auto p = wd::arm64DecodePackedUnwind(0x416101ed);
            CHECK(p.funcLenBytes == 492);
            CHECK(p.frameSizeBytes == 2080);
            CHECK(p.cr == 3);
            CHECK(p.regI == 1);
            CHECK(p.regF == 0);
            CHECK(!p.homesParams);
            // Canonical prolog: 1 int save + chained alloc (locsz
            // 2064 -> 3 insns).
            CHECK(p.prologInstrs == 4);
        }

        // Entry lookup + link resolution.
        {
            std::vector<wd::Arm64PdataRec> ents = {
                {0x1000, 0x2000, 0x3000},
                {0x2000, 0x2001, 0x3008},
                {0x4000, 0x2002, 0x3010},
            };
            CHECK(wd::arm64FindEntry(ents, 0x0fff) == -1);
            CHECK(wd::arm64FindEntry(ents, 0x1000) == 0);
            CHECK(wd::arm64FindEntry(ents, 0x1fff) == 0);
            CHECK(wd::arm64FindEntry(ents, 0x2000) == 1);
            CHECK(wd::arm64FindEntry(ents, 0x5000) == 2);
            // Link: record0's unwindData = parent record RVA | 3.
            // .pdata at RVA 0x3000; record1 sits at 0x3008.
            ents[0].unwindData = 0x3008 | 3u;
            wd::Arm64PdataRec out{};
            CHECK(wd::arm64ResolveLink(ents, 0x3000, 0x100, ents[0],
                                       out));
            CHECK(out.beginRva == 0x2000);
            // Out-of-range link target -> fail.
            ents[0].unwindData = 0x3f00 | 3u;
            CHECK(!wd::arm64ResolveLink(ents, 0x3000, 0x100, ents[0],
                                        out));
            // Non-link input passes through.
            CHECK(wd::arm64ResolveLink(ents, 0x3000, 0x100, ents[1],
                                       out));
            CHECK(out.beginRva == 0x2000 &&
                  out.unwindData == 0x2001);
        }

        // ---- packed unwind steps -----------------------------------
        // Chained packed frame (doc example word): fp -> saved pair.
        {
            const uint64_t base = 0x180000000ull;
            wd::Arm64PdataRec rec{0x1000, 0x416101ed, 0x3000};
            // Memory: saved <x29,lr> at fp=0xE800.
            std::vector<std::pair<uint64_t, uint64_t>> mem = {
                {0xE800, 0x000000000000E000},
                {0xE808, 0x0000000180001234},
            };
            auto rd = [&](uint64_t a, void* b, size_t n) -> bool {
                uint64_t* o = static_cast<uint64_t*>(b);
                if (n == 16) {  // <x29,x30> pair read
                    bool f0 = false, f1 = false;
                    for (const auto& e : mem) {
                        if (e.first == a) { o[0] = e.second; f0 = true; }
                        if (e.first == a + 8) { o[1] = e.second; f1 = true; }
                    }
                    return f0 && f1;
                }
                for (const auto& e : mem)
                    if (e.first == a) { *o = e.second; return true; }
                return false;
            };
            const uint64_t pc = base + 0x1000 + 0x40;  // body (instr 16)
            auto st = wd::arm64UnwindPacked(base, rec, pc, 0xF000, 0xE800,
                                            rd);
            CHECK(st.ok);
            CHECK(st.chained);
            CHECK(st.haveCallerPc);
            CHECK(st.callerPc == 0x180001234);
            CHECK(st.callerFp == 0xE000);
            CHECK(st.callerSp == 0xE800 + 2080);
            // pc inside the canonical prolog -> honest bail.
            st = wd::arm64UnwindPacked(base, rec, base + 0x1004, 0xF000,
                                       0xE800, rd);
            CHECK(!st.ok);
            CHECK(st.note != nullptr);
        }

        // Unchained packed frame with saved lr (CR==1).
        {
            const uint64_t base = 0x180000000ull;
            // ud: flag=1, funcLen field 0x20 (128B), RegI=2, CR=1,
            // FrameSize field 8 (128B).
            const uint32_t ud = 1u | (0x20u << 2) | (2u << 16) |
                                (1u << 21) | (8u << 23);
            wd::Arm64PdataRec rec{0x1000, ud, 0x3000};
            // lr slot at sp + locsz + RegI*8 = sp + 96 + 16 = sp+112.
            std::vector<std::pair<uint64_t, uint64_t>> mem = {
                {0xF070, 0x0000000180005678},
            };
            auto rd = [&](uint64_t a, void* b, size_t n) -> bool {
                (void)n;
                uint64_t* o = static_cast<uint64_t*>(b);
                for (const auto& e : mem)
                    if (e.first == a) { *o = e.second; return true; }
                return false;
            };
            const uint64_t pc = base + 0x1000 + 0x10;  // instr 4 >= 3
            auto st = wd::arm64UnwindPacked(base, rec, pc, 0xF000, 0xE000,
                                            rd);
            CHECK(st.ok);
            CHECK(!st.chained);
            CHECK(st.haveCallerPc);
            CHECK(st.callerPc == 0x180005678);
            CHECK(st.callerSp == 0xF000 + 128);
            CHECK(st.callerFp == 0xE000);  // unchained: fp unchanged
        }

        // ---- .xdata record: parse + decode + unwind ---------------
        // Synthetic record mirroring the doc's Bar example:
        //   prolog: stp x19,x20,[sp,#-16]! ; stp fp,lr,[sp,#-144]! ;
        //           mov fp,sp
        //   codes (undo order): set_fp, save_fplr_x(Z=17),
        //           save_regp_x(Z=1), end  -> e1 91 cc 01 e4
        //   epilog codes (same 5 bytes at code-array offset 5),
        //   scope {startInstr=10, codeIdx=5}.
        {
            std::vector<uint8_t> xd(20, 0);
            const uint32_t w0 = 0x40u | (1u << 22) | (3u << 27);
            const uint32_t es = (5u << 22) | 10u;
            const uint8_t codes[12] = {
                0xe1, 0x91, 0xcc, 0x01, 0xe4,
                0xe1, 0x91, 0xcc, 0x01, 0xe4, 0x00, 0x00,
            };
            std::memcpy(xd.data(), &w0, 4);
            std::memcpy(xd.data() + 4, &es, 4);
            std::memcpy(xd.data() + 8, codes, 12);
            CHECK(wd::arm64XdataSize(xd.data()) == 20);
            wd::Arm64XdataInfo xi;
            CHECK(wd::arm64ParseXdata(xd.data(), xd.size(), xi));
            CHECK(xi.ok);
            CHECK(xi.funcLenBytes == 256);
            CHECK(xi.headerWords == 1);
            CHECK(xi.epilogCount == 1);
            CHECK(xi.codeWords == 3);
            CHECK(xi.codesOff == 8);
            CHECK(xi.codesLen == 12);
            CHECK(xi.epiStartInstr.size() == 1);
            CHECK(xi.epiStartInstr[0] == 10);
            CHECK(xi.epiCodeIdx[0] == 5);
            // Decode the op stream.
            const auto stream =
                wd::arm64DecodeOps(xd.data() + xi.codesOff, xi.codesLen);
            CHECK(!stream.truncated && !stream.unknown);
            CHECK(stream.ops.size() >= 9);
            CHECK(stream.ops[0].op == wd::A64Op::SetFp);
            CHECK(stream.ops[1].op == wd::A64Op::SaveFplrX);
            CHECK(stream.ops[1].u0 == 17);
            CHECK(stream.ops[2].op == wd::A64Op::SpUndo);
            CHECK(stream.ops[2].u0 == 16);
            CHECK(stream.ops[3].op == wd::A64Op::End);

            // Synthetic address space: xdata at 0x180002000, saved
            // pair at sp_body=0xF000.
            const uint64_t base = 0x180000000ull;
            const uint64_t xdVa = base + 0x2000;
            const uint64_t spBody = 0xF000;
            std::vector<std::pair<uint64_t, std::vector<uint8_t>>>
                regions = {
                    {xdVa, xd},
                    {spBody, {0x00, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                              0x34, 0x12, 0x00, 0x80, 0x01, 0x00, 0x00, 0x00}},
                };
            // saved fp=0xE000, lr=0x180001234 (LE bytes above)
            auto rd = [&](uint64_t a, void* b, size_t n) -> bool {
                for (const auto& r : regions) {
                    if (a >= r.first && a + n <= r.first + r.second.size()) {
                        std::memcpy(b, r.second.data() + (a - r.first), n);
                        return true;
                    }
                }
                return false;
            };
            wd::Arm64PdataRec rec{0x1000, 0x2000, 0x3000};  // kind 0
            // Body unwind (instr 5): full prolog undo.
            auto st = wd::arm64UnwindXdata(base, rec,
                                           base + 0x1000 + 0x14, spBody,
                                           0xE800, -1, rd);
            CHECK(st.ok);
            CHECK(!st.partial);
            CHECK(st.haveCallerPc);
            CHECK(st.callerPc == 0x180001234);
            CHECK(st.callerFp == 0xE000);
            CHECK(st.callerSp == spBody + 160);
            CHECK(st.chained);
            // Mid-prolog (instr 1): only the first stp executed ->
            // undo just the 16-byte alloc; lr/fp not yet saved.
            st = wd::arm64UnwindXdata(base, rec, base + 0x1004, spBody,
                                      0xE800, -1, rd);
            CHECK(st.ok);
            CHECK(st.partial);
            CHECK(!st.haveCallerPc);
            CHECK(st.callerSp == spBody + 16);
            // Epilog start (instr 10): full epilog-code unwind.
            st = wd::arm64UnwindXdata(base, rec, base + 0x1000 + 0x28,
                                      spBody, 0xE800, -1, rd);
            CHECK(st.ok);
            CHECK(st.partial);
            CHECK(st.haveCallerPc);
            CHECK(st.callerPc == 0x180001234);
            CHECK(st.callerSp == spBody + 160);
            // Two epilog instructions executed (instr 12): only the
            // trailing 16-byte undo remains.
            st = wd::arm64UnwindXdata(base, rec, base + 0x1000 + 0x30,
                                      spBody, 0xE800, -1, rd);
            CHECK(st.ok);
            CHECK(st.partial);
            CHECK(!st.haveCallerPc);
            CHECK(st.callerSp == spBody + 16);
        }

        // ---- unwind-code decoder edge cases -------------------------
        {
            // alloc_s imm=3 -> 48 bytes; alloc_m {0xc0,0x10} ->
            // ((0&7)<<8|0x10)*16 = 256; alloc_l; reserved opcode.
            const uint8_t codes[] = {0x03, 0xc0, 0x10, 0xe0, 0x01, 0x02,
                                     0x03, 0xe4, 0xf0};
            const auto s = wd::arm64DecodeOps(codes, sizeof(codes));
            CHECK(s.ops[0].op == wd::A64Op::Alloc && s.ops[0].u0 == 48);
            CHECK(s.ops[1].op == wd::A64Op::Alloc && s.ops[1].u0 == 256);
            CHECK(s.ops[2].op == wd::A64Op::Alloc &&
                  s.ops[2].u0 == (0x010203 * 16));
            CHECK(s.ops[3].op == wd::A64Op::End);
            CHECK(s.unknown);  // 0xf0 reserved
        }
        // save_lrpair decode: 0xd6 0x00 -> lr at [sp+0*8+8].
        {
            const uint8_t codes[] = {0xd6, 0x00, 0xe4};
            const auto s = wd::arm64DecodeOps(codes, sizeof(codes));
            CHECK(s.ops[0].op == wd::A64Op::SaveLrPair);
            CHECK(s.ops[0].u0 == 0);
            // Apply against synthetic memory: lr value at sp+8.
            wd::Arm64UnwindState st;
            st.sp = 0xF000;
            const uint64_t lrVal = 0x18000abc;
            auto rd = [&](uint64_t a, void* b, size_t n) -> bool {
                (void)n;
                if (a == 0xF008) {
                    *static_cast<uint64_t*>(b) = lrVal;
                    return true;
                }
                return false;
            };
            wd::arm64ApplyOps(s, 0, s.ops.size(), 0, st, rd);
            CHECK(!st.failed);
            CHECK(st.haveLr && st.savedLr == lrVal);
            CHECK(st.sp == 0xF000);  // no sp change for post-index save
        }
        // save_any_xreg saving x30 (lr) with positive offset.
        {
            // 0xe7, b1=0x1e (p=0,x=0,r=30), b2=0x00 (kind=xreg,o=0)
            const uint8_t codes[] = {0xe7, 0x1e, 0x00, 0xe4};
            const auto s = wd::arm64DecodeOps(codes, sizeof(codes));
            CHECK(s.ops[0].op == wd::A64Op::SaveAny);
            wd::Arm64UnwindState st;
            st.sp = 0xF000;
            const uint64_t lrVal = 0x18000def;
            auto rd = [&](uint64_t a, void* b, size_t n) -> bool {
                (void)n;
                if (a == 0xF000) {
                    *static_cast<uint64_t*>(b) = lrVal;
                    return true;
                }
                return false;
            };
            wd::arm64ApplyOps(s, 0, s.ops.size(), 0, st, rd);
            CHECK(!st.failed);
            CHECK(st.haveLr && st.savedLr == lrVal);
        }
        // alloc_z -> apply fails honestly.
        {
            const uint8_t codes[] = {0xdf, 0x10, 0xe4};
            const auto s = wd::arm64DecodeOps(codes, sizeof(codes));
            wd::Arm64UnwindState st;
            st.sp = 0xF000;
            auto rd = [](uint64_t, void*, size_t) { return false; };
            wd::arm64ApplyOps(s, 0, s.ops.size(), 0, st, rd);
            CHECK(st.failed);
        }
    }

#ifdef _WIN32
    // Child mode: argv[1] == "--win32-dbg-child", argv[2] = parent pid.
    if (argc >= 3 && std::strcmp(argv[1], "--win32-dbg-child") == 0) {
        return runChild(static_cast<uint32_t>(std::strtoul(argv[2],
                                                         nullptr, 10)));
    }
    if (argc >= 3 &&
        std::strcmp(argv[1], "--win32-dbg-threads") == 0) {
        return runThreadsChild(static_cast<uint32_t>(
            std::strtoul(argv[2], nullptr, 10)));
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
        CHECK(dbg.supportsWatchpoints());  // DR registers, max 4 slots
        CHECK(!dbg.supportsReverse());
        CHECK(dbg.supportsStepOver());     // call detect + ret-addr bp
        CHECK(dbg.supportsStepOut());   // [rsp] heuristic
        CHECK(dbg.supportsBreakpoints());
        CHECK(!dbg.tracing());

        // ---- symbols: PE export-table lane (always on) + dbghelp
        // PDB lane (main module; this exe has no PDB — Release build
        // without /Zi — so PDB publics legitimately contribute
        // nothing). The dllexport probe must appear at
        // imageBase + its RVA; system-DLL exports should also be
        // present (kernel32/ntdll are always loaded). ----
        {
            const dc::Addr probeRva =
                reinterpret_cast<dc::Addr>(&win32DbgSymbolsProbe) -
                reinterpret_cast<dc::Addr>(GetModuleHandleA(nullptr));
            const dc::Addr probeVa = info.imageBase + probeRva;
            const auto& syms = dbg.symbols();
            CHECK(!syms.empty());
            bool foundProbe = false, foundK32 = false;
            for (const auto& s : syms) {
                if (s.first == "win32DbgSymbolsProbe") {
                    foundProbe = true;
                    CHECK(s.second == probeVa);
                }
                if (s.first == "CreateFileW") foundK32 = true;
            }
            CHECK(foundProbe);
            CHECK(foundK32);  // kernel32/kernelbase export via PE lane
            // dbghelp.dll is a Windows system DLL and SymInitialize on
            // a valid debuggee handle succeeds — the note stays clean
            // even though this exe has no PDB (no symbols != error).
            CHECK(static_cast<dc::Win32DebuggerBackend*>(
                      opened.value.get())->symbolNote().empty());
        }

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

        // ---- stepOver + DR watchpoints -------------------------------
        // Hijack the child (parked in runChild's WaitForSingleObject)
        // into dbgSequence via setPc. Child addresses = imageBase +
        // RVA (same exe, per-process ASLR base).
        auto selfRva = [](const void* p) -> dc::Addr {
            return reinterpret_cast<dc::Addr>(p) -
                   reinterpret_cast<dc::Addr>(GetModuleHandleA(nullptr));
        };
        const dc::Addr seqAddr =
            info.imageBase + selfRva((const void*)&dbgSequence);
        const dc::Addr calleeAddr =
            info.imageBase + selfRva((const void*)&dbgCallee);
        const dc::Addr watchedAddr =
            info.imageBase + selfRva((const void*)&g_dbgWatched);
        const dc::Addr calleeRanAddr =
            info.imageBase + selfRva((const void*)&g_dbgCalleeRan);

        // Find the `call dbgCallee` inside dbgSequence: scan for an
        // E8 rel32 whose target is calleeAddr.
        uint8_t code[512];
        size_t got = 0;
        for (size_t off = 0; off < sizeof(code); off += 8) {
            uint64_t v = 0;
            if (!dbg.readMem(seqAddr + off, 8, v)) break;
            std::memcpy(code + off, &v, 8);
            got = off + 8;
        }
        dc::Addr callSite = 0, retSite = 0;
        for (size_t j = 0; j + 5 <= got; ++j) {
            if (code[j] != 0xE8) continue;
            int32_t rel = 0;
            std::memcpy(&rel, code + j + 1, 4);
            const dc::Addr tgt =
                seqAddr + j + 5 + static_cast<int64_t>(rel);
            if (tgt == calleeAddr) {
                size_t s = j;
                while (s > 0 && isPrefixByte(code[s - 1])) --s;
                callSite = seqAddr + s;
                retSite = seqAddr + j + 5;
                break;
            }
        }
        CHECK(callSite != 0);
        CHECK(retSite != 0);

        if (callSite != 0) {
            // Run to the call instruction via a bp, then stepOver.
            // First realign rsp for a normal function entry
            // (rsp % 16 == 8): the hijacked thread's rsp is arbitrary
            // and a misaligned frame crashes on aligned SSE spills.
            // Move it UP (already-touched stack) by <24 bytes.
            {
                uint64_t sp = dbg.regValue(rspIdx);
                sp = ((sp + 8) & ~0xFull) + 8;
                uint8_t spb[8];
                for (int b = 0; b < 8; ++b)
                    spb[b] = static_cast<uint8_t>(sp >> (8 * b));
                CHECK(dbg.regWrite(rspIdx, spb, 8));
            }
            dbg.setPc(seqAddr);
            CHECK(dbg.addBreakpoint(callSite));
            // A user bp INSIDE the stepped-over call: stepOver must
            // step over it (emu parity) and leave it armed.
            CHECK(dbg.addBreakpoint(calleeAddr));
            dc::DebugRunResult rr = dbg.run(0);
            CHECK(rr.rc == -6);
            CHECK(dbg.pc() == callSite);
            rr = dbg.stepOver();
            CHECK(rr.rc == 0);
            CHECK(dbg.pc() == retSite);
            // The call actually executed (callee set its flag).
            uint64_t ran = 0;
            CHECK(dbg.readMem(calleeRanAddr, 8, ran) && ran == 1);
            // Both breakpoints survived and re-armed.
            CHECK(dbg.breakpoints().size() == 2);
            dbg.removeBreakpoint(callSite);
            dbg.removeBreakpoint(calleeAddr);

            // ---- watchpoints: validation, arming, hits ---------------
            CHECK(dbg.supportsWatchpoints());
            CHECK(dbg.addWatchpoint(watchedAddr, 8,
                                    dc::WatchKind::Write));
            CHECK(!dbg.addWatchpoint(watchedAddr, 3,
                                     dc::WatchKind::Write));  // bad size
            CHECK(!dbg.addWatchpoint(watchedAddr, 8,
                                     dc::WatchKind::Read));   // no r/o DR
            // Fill the remaining 3 DR slots (unmapped addrs never hit).
            CHECK(dbg.addWatchpoint(0x10000, 8, dc::WatchKind::Write));
            CHECK(dbg.addWatchpoint(0x10008, 4,
                                    dc::WatchKind::ReadWrite));
            CHECK(dbg.addWatchpoint(0x10010, 2, dc::WatchKind::Write));
            CHECK(!dbg.addWatchpoint(0x10018, 8,
                                     dc::WatchKind::Write));  // 5th slot
            dbg.clearWatchpoints();
            CHECK(dbg.addWatchpoint(watchedAddr, 8,
                                    dc::WatchKind::Write));

            // Next insn after retSite stores 0x1234 to g_dbgWatched.
            rr = dbg.run(0);
            if (rr.rc != -5) {
                std::fprintf(stderr,
                             "watch run rc=%d pc=0x%llx err=%s\n",
                             rr.rc, (unsigned long long)rr.pc,
                             dbg.lastError().c_str());
            }
            CHECK(rr.rc == -5);
            CHECK(!dbg.watchHits().empty());
            CHECK(dbg.watchHits().back().watchAddr == watchedAddr);
            CHECK(dbg.watchHits().back().size == 8);
            // The main thread keeps writing the watched global in a
            // bounded spin: further hits must keep arriving (and on
            // the per-thread DR arming path for other threads).
            rr = dbg.run(0);
            CHECK(rr.rc == -5);

            // A watchpoint firing while single-stepping the hitting
            // thread: EXCEPTION_SINGLE_STEP + Dr6 -> rc -5 (and the
            // step still counts).
            bool sawStepHit = false;
            for (int i = 0; i < 400 && !sawStepHit; ++i) {
                rr = dbg.stepN(1);
                if (rr.rc == -5) {
                    sawStepHit = true;
                } else {
                    CHECK(rr.rc == 0);
                }
            }
            CHECK(sawStepHit);

            // clearWatchpoints disarms every thread (spin thread keeps
            // writing but no DR is armed -> no more hits).
            dbg.clearWatchpoints();
            dbg.clearWatchHits();
            rr = dbg.stepN(1);
            CHECK(rr.rc == 0);
            CHECK(dbg.watchHits().empty());

            // Leave one watchpoint armed into the destructor to
            // exercise the detach-time DR disarm.
            CHECK(dbg.addWatchpoint(watchedAddr, 8,
                                    dc::WatchKind::Write));
        }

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

    // ---- thread enumeration + stack unwind (win32 native) -----------
    // Launch the multithreaded child, drive it to a DR-watchpoint stop
    // (the spin thread writes g_thFlag constantly, so run() halts fast
    // with every thread frozen), then check threads() and stackTrace().
    {
        dc::Win32OpenParams p;
        p.exePath = exe;
        p.cmdArgs = {"--win32-dbg-threads",
                     std::to_string(GetCurrentProcessId())};
        dc::Win32ImageInfo info;
        auto opened = dc::Win32DebuggerBackend::open(p, info);
        CHECK(opened);
        if (!opened) {
            std::fprintf(stderr, "threads launch failed: %s\n",
                         opened.error.c_str());
        }
        if (opened) {
            dc::Win32DebuggerBackend& wdbg =
                static_cast<dc::Win32DebuggerBackend&>(*opened.value);
            const uint32_t pid = info.pid;
            // At the initial system breakpoint only the main thread
            // exists; threads() must still report it sanely.
            {
                const auto th0 = wdbg.threads();
                CHECK(!th0.empty());
                bool sawCurrent = false;
                for (const auto& t : th0) {
                    CHECK(t.tid != 0);
                    if (t.isCurrent) sawCurrent = true;
                }
                CHECK(sawCurrent);
            }
            // Arm a write watchpoint on the spin thread's flag, then
            // run: the hit freezes main + spin + wait threads.
            const dc::Addr flagAddr =
                info.imageBase +
                reinterpret_cast<dc::Addr>(&g_thFlag) -
                reinterpret_cast<dc::Addr>(GetModuleHandleA(nullptr));
            CHECK(wdbg.addWatchpoint(flagAddr, 8, dc::WatchKind::Write));
            dc::DebugRunResult rr = wdbg.run(0);
            if (rr.rc != -5) {
                std::fprintf(stderr,
                             "threads watch run rc=%d pc=0x%llx "
                             "err=%s note=%s\n",
                             rr.rc, (unsigned long long)rr.pc,
                             wdbg.lastError().c_str(),
                             wdbg.unwindNote().c_str());
            }
            CHECK(rr.rc == -5);
            wdbg.clearWatchpoints();

            const auto th = wdbg.threads();
            if (th.size() < 3) {
                std::fprintf(stderr,
                             "threads(): expected >=3, got %zu "
                             "(note=%s)\n",
                             th.size(), wdbg.unwindNote().c_str());
            }
            CHECK(th.size() >= 3);  // main + spin + wait
            uint32_t currentTid = 0;
            bool anyCtx = false;
            for (const auto& t : th) {
                if (t.isCurrent) currentTid = t.tid;
                if (t.contextOk && t.pc != 0) anyCtx = true;
            }
            CHECK(currentTid != 0);
            CHECK(anyCtx);

            // stackTrace(0) unwinds the reporting (watch-hit) thread.
            const auto frames0 = wdbg.stackTrace(0, 32);
            if (frames0.empty()) {
                std::fprintf(stderr,
                             "stackTrace(0) empty (note=%s)\n",
                             wdbg.unwindNote().c_str());
            }
            CHECK(!frames0.empty());
            CHECK(frames0[0].pc != 0);

            // Walk every thread: at least one must show a frame whose
            // pc resolves to the exported thSpinProc symbol, every
            // frame should name its containing module, and at least
            // one thread must unwind past the leaf frame (real call
            // chain: thSpinProc -> BaseThreadInitThunk -> ...).
            bool sawSpinFrame = false, sawModule = false;
            size_t maxFramesSeen = 0;
            for (const auto& t : th) {
                const auto frames = wdbg.stackTrace(t.tid, 32);
                if (frames.size() > maxFramesSeen)
                    maxFramesSeen = frames.size();
                for (const auto& f : frames) {
                    if (!f.module.empty()) sawModule = true;
                    if (f.function == "thSpinProc") sawSpinFrame = true;
                }
            }
            CHECK(sawModule);
            CHECK(sawSpinFrame);
            if (maxFramesSeen < 2) {
                std::fprintf(stderr,
                             "stackTrace shallow: maxFrames=%zu "
                             "note=%s\n",
                             maxFramesSeen, wdbg.unwindNote().c_str());
            }
            CHECK(maxFramesSeen >= 2);
            opened.value.reset();  // detach; child keeps waiting
            killPid(pid);
        }
    }

    // ---- WOW64 (32-bit x86) launch: a SysWOW64 system binary ----
    // whoami.exe/ping.exe are PE32 i386 images that run under WOW64 on
    // any x64 Windows; at the initial debug stop they are suspended
    // before entry, so the session can exercise arch detection, the
    // i386 register table, WOW64 contexts, int3 breakpoints and
    // DR-watchpoint capability reporting before the target exits.
    {
        const char* wow64Candidates[] = {
            "C:\\Windows\\SysWOW64\\whoami.exe",
            "C:\\Windows\\SysWOW64\\ping.exe",
        };
        // Try each candidate: a system binary can occasionally exit
        // during WOW64 debug startup, so fall through to the next.
        for (const char* wowExe : wow64Candidates) {
            FILE* f = std::fopen(wowExe, "rb");
            if (!f) continue;
            std::fclose(f);
            dc::Win32OpenParams p;
            p.exePath = wowExe;
            dc::Win32ImageInfo info;
            auto opened = dc::Win32DebuggerBackend::open(p, info);
            if (!opened) {
                std::fprintf(stderr, "wow64 launch %s failed: %s\n",
                             wowExe, opened.error.c_str());
                continue;
            }
            {
                dc::IDebuggerBackend& dbg = *opened.value;
                CHECK(dbg.archName() == "x86-32");
                CHECK(dbg.regDesc().size() == 40);  // i386 table
                const int eipIdx = regIndex(dbg, "eip");
                const int eaxIdx = regIndex(dbg, "eax");
                const int espIdx = regIndex(dbg, "esp");
                CHECK(eipIdx >= 0 && eaxIdx >= 0 && espIdx >= 0);
                CHECK(dbg.pc() != 0);
                CHECK(dbg.regValue(eipIdx) == dbg.pc());
                CHECK(dbg.regValue(espIdx) != 0);
                // WOW64 guests still get DR0-3 watchpoints (the
                // WOW64_CONTEXT carries 32-bit Dr0-7).
                CHECK(dbg.supportsWatchpoints());
                CHECK(dbg.supportsStepOver());
                uint64_t insn = 0;
                CHECK(dbg.readMem(dbg.pc(), 4, insn));
                // The WOW64 initial stop can be transitional: the
                // thread may still be in 64-bit loader code and the
                // WOW64_CONTEXT view not yet reflect the real 32-bit
                // EIP. Single-step a few instructions into steady-state
                // 32-bit execution before breakpoint testing.
                for (int i = 0; i < 8; ++i) {
                    dc::DebugRunResult w = dbg.stepN(1);
                    if (w.rc != 0) break;
                }
                // int3 breakpoint + single-step through WOW64 context.
                const dc::Addr pc0 = dbg.pc();
                CHECK(dbg.addBreakpoint(pc0));
                {
                    uint64_t patchByte = 0;
                    CHECK(dbg.readMem(pc0, 1, patchByte));
                    (void)patchByte;
                }
                dc::DebugRunResult r = dbg.stepN(1);
                if (r.rc != -6) {
                    std::fprintf(stderr,
                                 "wow64 bp step rc=%d pc=0x%llx err=%s\n",
                                 r.rc, (unsigned long long)r.pc,
                                 dbg.lastError().c_str());
                }
                CHECK(r.rc == -6);
                CHECK(dbg.pc() == pc0);
                CHECK(dbg.lastBreakpointHit() == pc0);
                r = dbg.stepN(1);
                if (r.rc != 0) {
                    std::fprintf(stderr,
                                 "wow64 post-bp step rc=%d pc=0x%llx "
                                 "err=%s\n",
                                 r.rc, (unsigned long long)r.pc,
                                 dbg.lastError().c_str());
                }
                CHECK(r.rc == 0);
                CHECK(dbg.pc() != pc0);
                dbg.removeBreakpoint(pc0);
                // EAX round-trip through the WOW64 context.
                const uint8_t eaxBytes[8] = {0x78, 0x56, 0, 0, 0, 0, 0, 0};
                CHECK(dbg.regWrite(eaxIdx, eaxBytes, 8));
                CHECK(dbg.regValue(eaxIdx) == 0x5678);
                // Detach: the target resumes and exits on its own.
                opened.value.reset();
                break;  // one successful WOW64 session is enough
            }
        }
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
                // Attach resolves the same symbol lanes (module
                // snapshot + dbghelp) — the child exe's dllexport
                // probe must be found here too.
                {
                    bool foundProbe = false;
                    for (const auto& s : dbg.symbols()) {
                        if (s.first == "win32DbgSymbolsProbe") {
                            foundProbe = true;
                            break;
                        }
                    }
                    CHECK(foundProbe);
                }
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
