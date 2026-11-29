// Win32DebuggerBackend — native (real-process) implementation of
// IDebuggerBackend over the Win32 Debug API. See include/dc/debugger.hpp
// for the contract and the class-level honesty notes; the short version:
//
//   * attach via DebugActiveProcess + DebugBreakProcess, or launch via
//     CreateProcess(DEBUG_ONLY_THIS_PROCESS); the debuggee is always
//     left stopped at a pending debug event when a public method
//     returns (invariant: methods never run while threads are live).
//   * x86-64 only: CONTEXT_AMD64 register file exposed through the same
//     56-entry GdbRegDesc table the X64GdbEmu emulation adapter uses,
//     so emuRegWrite/emuRegs callers see identical register names.
//   * breakpoints are real int3 (0xCC) patches with restore-on-hit and
//     re-arm after the restored instruction single-steps.
//   * single-step = EFlags.TF; stepOut = [rsp] return-address
//     heuristic; stepOver/watchpoints/rewind honestly unsupported.
//
// This file is _WIN32-guarded: on other platforms open() fails with a
// clean error and every method is a safe no-op/failure.

// peEntryRva reads the on-disk PE header with plain stdio (same
// pattern as the rest of the tree; the warning is noise here).
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "dc/debugger.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>
#endif

namespace dc {

namespace {

#ifdef _WIN32

// CONTEXT flags for x86-64: control + integer + segments + the XMM
// register file (CONTEXT_FLOATING_POINT) so xmm0..15/mxcsr are real.
constexpr DWORD kCtxFlags = CONTEXT_AMD64 | CONTEXT_CONTROL |
                            CONTEXT_INTEGER | CONTEXT_SEGMENTS |
                            CONTEXT_FLOATING_POINT;

// EFlags.TF — the per-instruction single-step trap.
constexpr DWORD64 kTrapFlag = 0x100;

// Stop classification returned by the internal event pump.
enum class StopKind {
    StepDone,       // EXCEPTION_SINGLE_STEP for a stepped insn
    BpHit,          // our int3 fired (byte already restored, rip rewound)
    Exception,      // exception we chose to surface (2nd chance / step)
    ForeignBp,      // int3 that is not one of ours
    ProcessExit,    // EXIT_PROCESS_DEBUG_EVENT
};

// One committed memory region for regionCount/Base/Size/Writable.
struct MemRegion {
    Addr base = 0;
    uint64_t size = 0;
    bool writable = false;
};

std::string win32Err(const char* what, DWORD code) {
    char buf[160];
    std::snprintf(buf, sizeof(buf), "%s failed (error %lu)", what,
                  static_cast<unsigned long>(code));
    return buf;
}

// Reads the PE AddressOfEntryPoint RVA + machine type straight from the
// file on disk (no dc image dependency — this file must stay usable
// from lib dc without pulling the image pipeline).
bool peEntryRva(const std::string& path, uint32_t& entryRva,
                uint16_t& machine) {
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (!fp) return false;
    auto rd = [&](long off, void* out, size_t n) -> bool {
        return std::fseek(fp, off, SEEK_SET) == 0 &&
               std::fread(out, 1, n, fp) == n;
    };
    uint8_t dos[64];
    bool ok = rd(0, dos, sizeof(dos));
    uint32_t peOff = 0;
    if (ok && dos[0] == 'M' && dos[1] == 'Z') {
        std::memcpy(&peOff, dos + 0x3c, 4);
    } else {
        ok = false;
    }
    uint8_t sig[6];
    if (ok) ok = rd(static_cast<long>(peOff), sig, 6) &&
                 sig[0] == 'P' && sig[1] == 'E' && sig[2] == 0 &&
                 sig[3] == 0;
    uint16_t optMagic = 0;
    if (ok) {
        // COFF header: machine(2) + sections(2) + ... + sizeOpt(2) + chars(2)
        uint8_t coff[20];
        ok = rd(static_cast<long>(peOff) + 4, coff, sizeof(coff));
        if (ok) {
            std::memcpy(&machine, coff, 2);
            uint16_t sizeOpt = 0;
            std::memcpy(&sizeOpt, coff + 16, 2);
            uint8_t opt[24];
            // AddressOfEntryPoint sits at optional-header offset 16
            // (needs sizeOpt >= 20).
            ok = rd(static_cast<long>(peOff) + 24, opt, sizeof(opt)) &&
                 sizeOpt >= 20;
            if (ok) {
                std::memcpy(&optMagic, opt, 2);
                std::memcpy(&entryRva, opt + 16, 4);
            }
        }
    }
    std::fclose(fp);
    return ok && (optMagic == 0x10b || optMagic == 0x20b);
}

#endif  // _WIN32

}  // namespace

struct Win32DebuggerBackend::Impl {
#ifdef _WIN32
    HANDLE hProcess = nullptr;    // our own handle (VM/RPM/WPM/QUERY)
    DWORD pid = 0;
    bool alive = false;           // process has not exited
    bool running = false;         // threads resumed (transient, inside pumps)
    Addr entry = 0;
    std::vector<uint64_t> args;
    std::vector<std::pair<std::string, Addr>> symbols;  // always empty (no PDB lane)
    std::string lastError;
    uint64_t steps = 0;

    // Thread bookkeeping: tid -> open handle (GET/SET_CONTEXT etc).
    std::unordered_map<DWORD, HANDLE> threads;
    DWORD curTid = 0;             // thread that produced the pending stop

    // Cached architectural state of curTid (refreshed at every stop).
    CONTEXT ctx{};
    bool ctxValid = false;

    // The pending debug event: while `pending` is true the debuggee is
    // frozen and this event still owes a ContinueDebugEvent.
    bool pending = false;
    DWORD pendingTid = 0;
    DWORD pendingStatus = DBG_CONTINUE;

    // int3 breakpoint state. bpOrig holds every known breakpoint's
    // original byte; bpArmed = currently patched with 0xCC;
    // bpPendingRearm = hit, byte restored, rip rewound — the next
    // resume must single-step the restored insn before re-arming.
    std::unordered_map<Addr, uint8_t> bpOrig;
    std::unordered_map<Addr, DWORD> bpProtect;  // protect to restore
    std::vector<Addr> bpArmed;
    std::vector<Addr> bpPendingRearm;
    Addr lastBpHit = 0;
    // DebugBreakProcess's remote-breakin can leave ONE phantom
    // EXCEPTION_BREAKPOINT queued at the same address after attach;
    // waitForStop swallows a single matching foreign int3 inline.
    Addr consumedForeignBp = 0;

    // Lazily-enumerated committed regions (refreshed on each stop and
    // whenever memory-map-affecting events arrive).
    bool regionsValid = false;
    std::vector<MemRegion> regions;

    // Event pump + context helpers (defined below).
    StopKind waitForStop(bool stepping, EXCEPTION_DEBUG_INFO* excOut);
    bool refreshCtx();
    bool applyCtx();
    HANDLE threadHandle(DWORD tid);
    void noteThreadEvent(const DEBUG_EVENT& ev);

    ~Impl() {
        for (auto& [tid, h] : threads)
            if (h) CloseHandle(h);
        threads.clear();
        if (hProcess) CloseHandle(hProcess);
        hProcess = nullptr;
    }
#endif
};

Win32DebuggerBackend::Win32DebuggerBackend() : impl_(new Impl) {}
// ~Win32DebuggerBackend is defined at the bottom of this file, after
// the Win32 helpers it calls (disarmBp et al.).

#ifdef _WIN32

namespace {

// ---- small Win32 helpers -------------------------------------------------

// VirtualQueryEx enumeration -> committed regions. Caller holds no
// locks; the debuggee is frozen while we run.
void enumerateRegions(HANDLE hProcess, std::vector<MemRegion>& out) {
    out.clear();
    MEMORY_BASIC_INFORMATION mbi{};
    for (uintptr_t addr = 0;;) {
        if (VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(addr),
                           &mbi, sizeof(mbi)) == 0)
            break;
        const uintptr_t next =
            reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (mbi.State == MEM_COMMIT && mbi.RegionSize != 0) {
            const DWORD p = mbi.Protect;
            const bool guard = (p & PAGE_GUARD) != 0;
            const bool writable =
                !guard &&
                (p & (PAGE_READWRITE | PAGE_WRITECOPY |
                      PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
            out.push_back({static_cast<Addr>(
                               reinterpret_cast<uintptr_t>(mbi.BaseAddress)),
                           static_cast<uint64_t>(mbi.RegionSize), writable});
        }
        if (next <= addr) break;  // wrap guard
        addr = next;
    }
}

// Writes `len` bytes at `addr` in the debuggee via WPM (bypasses our
// read/writeMem granularity — used for int3 patching).
bool writeBytes(HANDLE hProcess, Addr addr, const void* data, size_t len) {
    SIZE_T n = 0;
    return WriteProcessMemory(hProcess, reinterpret_cast<LPVOID>(
                                             static_cast<uintptr_t>(addr)),
                              data, len, &n) &&
           n == len;
}

// Patches `addr` with 0xCC. On success stores the original byte in
// `origOut` and the page's previous protection in `protOut`.
bool armBp(HANDLE hProcess, Addr addr, uint8_t& origOut, DWORD& protOut) {
    DWORD old = 0;
    if (!VirtualProtectEx(hProcess,
                          reinterpret_cast<LPVOID>(
                              static_cast<uintptr_t>(addr)),
                          1, PAGE_EXECUTE_READWRITE, &old))
        return false;
    uint8_t orig = 0;
    SIZE_T n = 0;
    if (!ReadProcessMemory(hProcess,
                           reinterpret_cast<LPCVOID>(
                               static_cast<uintptr_t>(addr)),
                           &orig, 1, &n) ||
        n != 1) {
        DWORD tmp;
        VirtualProtectEx(hProcess,
                         reinterpret_cast<LPVOID>(
                             static_cast<uintptr_t>(addr)),
                         1, old, &tmp);
        return false;
    }
    const uint8_t cc = 0xCC;
    SIZE_T wn = 0;
    const bool ok =
        WriteProcessMemory(hProcess,
                           reinterpret_cast<LPVOID>(
                               static_cast<uintptr_t>(addr)),
                           &cc, 1, &wn) &&
        wn == 1;
    // Restore the page's original protection immediately — the byte
    // stays patched but the page goes back to its prior ACL.
    DWORD tmp;
    VirtualProtectEx(hProcess,
                     reinterpret_cast<LPVOID>(
                         static_cast<uintptr_t>(addr)),
                     1, old, &tmp);
    if (!ok) return false;
    origOut = orig;
    protOut = old;
    return true;
}

// Restores the original byte at `addr` and its recorded protection.
bool disarmBp(HANDLE hProcess, Addr addr, uint8_t orig, DWORD prot) {
    DWORD old = 0;
    VirtualProtectEx(hProcess,
                     reinterpret_cast<LPVOID>(
                         static_cast<uintptr_t>(addr)),
                     1, PAGE_EXECUTE_READWRITE, &old);
    const bool ok = writeBytes(hProcess, addr, &orig, 1);
    DWORD tmp;
    VirtualProtectEx(hProcess,
                     reinterpret_cast<LPVOID>(
                         static_cast<uintptr_t>(addr)),
                     1, prot, &tmp);
    return ok;
}

bool addrIn(const std::vector<Addr>& v, Addr a) {
    for (Addr x : v)
        if (x == a) return true;
    return false;
}

void vecErase(std::vector<Addr>& v, Addr a) {
    for (size_t i = 0; i < v.size(); ++i) {
        if (v[i] == a) {
            v.erase(v.begin() + static_cast<long>(i));
            return;
        }
    }
}

}  // namespace

// ---- Impl event pump ------------------------------------------------------
//
// waitForStop() blocks in WaitForDebugEvent until a "reportable" stop:
// a completed single-step, one of our breakpoints, a surface-worthy
// exception, a foreign int3, or process exit. Bookkeeping events
// (thread/DLL create+exit, output debug strings, RIP events) are
// continued inline; first-chance exceptions are passed to the debuggee
// with DBG_EXCEPTION_NOT_HANDLED while running, but surface immediately
// while stepping (the stepped instruction faulted — the caller must
// see it). When a reportable stop is reached the event is LEFT pending:
// the caller decides the continue status, and `pending*` records it.
// The debuggee is therefore always suspended whenever control returns
// to a public method.

StopKind Win32DebuggerBackend::Impl::waitForStop(bool stepping,
                                               EXCEPTION_DEBUG_INFO* excOut) {
    for (;;) {
        DEBUG_EVENT ev{};
        if (!WaitForDebugEvent(&ev, INFINITE)) {
            lastError = win32Err("WaitForDebugEvent", GetLastError());
            alive = false;
            return StopKind::ProcessExit;
        }
        const DWORD tid = ev.dwThreadId;
        curTid = tid;
        noteThreadEvent(ev);
        DWORD contStatus = DBG_CONTINUE;
        StopKind kind = StopKind::ProcessExit;
        bool report = false;

        switch (ev.dwDebugEventCode) {
            case CREATE_PROCESS_DEBUG_EVENT: {
                // lpBaseOfImage is the main module base (useful on
                // attach, where no prior event carried it).
                regionsValid = false;
                if (ev.u.CreateProcessInfo.hFile)
                    CloseHandle(ev.u.CreateProcessInfo.hFile);
                break;
            }
            case CREATE_THREAD_DEBUG_EVENT:
            case EXIT_THREAD_DEBUG_EVENT:
                regionsValid = false;  // thread count may have changed
                break;
            case LOAD_DLL_DEBUG_EVENT:
            case UNLOAD_DLL_DEBUG_EVENT:
                regionsValid = false;
                break;
            case EXIT_PROCESS_DEBUG_EVENT:
                alive = false;
                // The exit event still owes a ContinueDebugEvent —
                // record it pending so the destructor (or a later op)
                // answers it cleanly.
                kind = StopKind::ProcessExit;
                report = true;
                break;
            case EXCEPTION_DEBUG_EVENT: {
                const DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
                if (excOut) *excOut = ev.u.Exception;
                if (code == EXCEPTION_BREAKPOINT) {  // 0x80000003
                    // Ours? rip sits one past the int3; ExceptionAddress
                    // is the trap byte itself.
                    refreshCtx();
                    const Addr rip = ctx.Rip;
                    Addr bpAddr = rip ? rip - 1 : 0;
                    const Addr excAddr =
                        reinterpret_cast<Addr>(
                            ev.u.Exception.ExceptionRecord
                                .ExceptionAddress);
                    if (excAddr != 0 && excAddr == consumedForeignBp) {
                        // Phantom breakin int3 left by the attach-time
                        // DebugBreakProcess — swallow it once and keep
                        // waiting (never reaches the debuggee).
                        consumedForeignBp = 0;
                        contStatus = DBG_CONTINUE;
                        break;
                    }
                    if (bpAddr == 0 ||
                        std::find(bpArmed.begin(), bpArmed.end(), bpAddr) ==
                            bpArmed.end()) {
                        // Not ours (initial system breakpoint,
                        // DebugBreakProcess, app int3).
                        if (stepping) {
                            kind = StopKind::ForeignBp;
                            contStatus = DBG_EXCEPTION_NOT_HANDLED;
                            report = true;
                        } else {
                            contStatus = DBG_EXCEPTION_NOT_HANDLED;
                        }
                    } else {
                        // int3 hit: restore the original byte, rewind
                        // rip, park the bp in pendingRearm.
                        auto it = bpOrig.find(bpAddr);
                        const uint8_t orig = it != bpOrig.end() ? it->second : 0;
                        auto pt = bpProtect.find(bpAddr);
                        const DWORD prot =
                            pt != bpProtect.end() ? pt->second : PAGE_EXECUTE_READ;
                        disarmBp(hProcess, bpAddr, orig, prot);
                        vecErase(bpArmed, bpAddr);
                        if (!addrIn(bpPendingRearm, bpAddr))
                            bpPendingRearm.push_back(bpAddr);
                        ctx.Rip = bpAddr;
                        ctxValid = true;
                        applyCtx();
                        lastBpHit = bpAddr;
                        kind = StopKind::BpHit;
                        report = true;
                    }
                } else if (code == EXCEPTION_SINGLE_STEP) {  // 0x80000004
                    if (stepping) {
                        // Completed instruction: clear TF so a stray
                        // user-set trap flag cannot turn run() into an
                        // accidental single-step storm.
                        refreshCtx();
                        if (ctx.EFlags & kTrapFlag) {
                            ctx.EFlags &= ~kTrapFlag;
                            applyCtx();
                        }
                        kind = StopKind::StepDone;
                        report = true;
                    } else {
                        // DR/watchpoint or user TF during a free run:
                        // surface Dr6 hits as watchpoint stops is a
                        // future lane; for now clear TF and continue.
                        refreshCtx();
                        if (ctx.EFlags & kTrapFlag) {
                            ctx.EFlags &= ~kTrapFlag;
                            applyCtx();
                        }
                        contStatus = DBG_CONTINUE;
                    }
                } else {
                    // Any other exception. Second-chance (or any
                    // exception while stepping) surfaces to the caller;
                    // first-chance during run() goes to the debuggee.
                    const bool second = ev.u.Exception.dwFirstChance == 0;
                    if (stepping || second) {
                        kind = StopKind::Exception;
                        contStatus = DBG_EXCEPTION_NOT_HANDLED;
                        report = true;
                    } else {
                        contStatus = DBG_EXCEPTION_NOT_HANDLED;
                    }
                }
                break;
            }
            default:
                break;  // OUTPUT_DEBUG_STRING, RIP_EVENT, ...
        }

        if (report) {
            pending = true;
            pendingTid = tid;
            pendingStatus = contStatus;
            // BpHit already refreshed + rewound ctx.Rip and wrote it
            // back via applyCtx(); refetching would be redundant (and
            // would mask an applyCtx failure).
            if (kind != StopKind::BpHit) refreshCtx();
            regionsValid = false;
            return kind;
        }
        // Continue the event inline and keep waiting.
        ContinueDebugEvent(ev.dwProcessId, tid, contStatus);
    }
}

// Fetches (or refetches) the CONTEXT of curTid.
bool Win32DebuggerBackend::Impl::refreshCtx() {
    if (!alive || curTid == 0) {
        ctxValid = false;
        return false;
    }
    HANDLE h = threadHandle(curTid);
    if (!h) {
        ctxValid = false;
        return false;
    }
    ctx.ContextFlags = kCtxFlags;
    if (!GetThreadContext(h, &ctx)) {
        ctxValid = false;
        lastError = win32Err("GetThreadContext", GetLastError());
        return false;
    }
    ctxValid = true;
    return true;
}

// Writes ctx back to curTid (call only while the debuggee is stopped).
bool Win32DebuggerBackend::Impl::applyCtx() {
    if (!ctxValid || curTid == 0) return false;
    HANDLE h = threadHandle(curTid);
    if (!h) return false;
    return SetThreadContext(h, &ctx) != 0;
}

HANDLE Win32DebuggerBackend::Impl::threadHandle(DWORD tid) {
    auto it = threads.find(tid);
    if (it != threads.end()) return it->second;
    HANDLE h = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                              THREAD_QUERY_INFORMATION,
                          FALSE, tid);
    if (h) threads.emplace(tid, h);
    return h;
}

void Win32DebuggerBackend::Impl::noteThreadEvent(const DEBUG_EVENT& ev) {
    // Keep the handle map honest: cache the event's thread handle when
    // the API hands us one, drop it on thread exit.
    switch (ev.dwDebugEventCode) {
        case CREATE_THREAD_DEBUG_EVENT:
            if (ev.u.CreateThread.hThread) {
                CloseHandle(ev.u.CreateThread.hThread);  // dup; we OpenThread
            }
            break;
        case EXIT_THREAD_DEBUG_EVENT: {
            auto it = threads.find(ev.dwThreadId);
            if (it != threads.end()) {
                CloseHandle(it->second);
                threads.erase(it);
            }
            break;
        }
        default:
            break;
    }
}

#endif  // _WIN32

// ---- public API -----------------------------------------------------------

Result<std::unique_ptr<IDebuggerBackend>> Win32DebuggerBackend::open(
    const Win32OpenParams& params, Win32ImageInfo& info) {
#ifdef _WIN32
    using Out = Result<std::unique_ptr<IDebuggerBackend>>;
    if (params.pid != 0 && !params.exePath.empty()) {
        return Out::failure(
            "win32 open: give either pid (attach) or exePath (launch), "
            "not both");
    }
    if (params.pid == 0 && params.exePath.empty()) {
        return Out::failure("win32 open: neither pid nor exePath given");
    }

    // Private ctor — open() is a member so direct new is fine
    // (make_unique can't see the private constructor).
    std::unique_ptr<Win32DebuggerBackend> dbg(new Win32DebuggerBackend());
    Impl& im = *dbg->impl_;
    im.pid = params.pid;

    if (params.pid != 0) {
        // ---- attach ----
        if (!DebugActiveProcess(params.pid)) {
            return Out::failure(
                "win32 attach: DebugActiveProcess(" +
                std::to_string(params.pid) + ") failed: " +
                win32Err("DebugActiveProcess", GetLastError()));
        }
        im.alive = true;
        // Open our own process handle up front — DebugBreakProcess
        // demands PROCESS_ALL_ACCESS (error 5 with lesser rights),
        // which also covers everything the backend uses.
        im.hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, params.pid);
        if (!im.hProcess) {
            // Fall back to the limited set (skips DebugBreakProcess —
            // attach would stall, so fail honestly instead).
            DebugActiveProcessStop(params.pid);
            im.alive = false;
            im.pid = 0;
            return Out::failure(
                "win32 attach: OpenProcess(PROCESS_ALL_ACCESS) failed: " +
                win32Err("OpenProcess", GetLastError()));
        }
        // Reach a known stopped state: inject a breakpoint and wait
        // for it (the process is running free after attach).
        if (!DebugBreakProcess(im.hProcess)) {
            DebugActiveProcessStop(params.pid);
            im.alive = false;
            im.pid = 0;
            return Out::failure(
                "win32 attach: DebugBreakProcess failed: " +
                win32Err("DebugBreakProcess", GetLastError()));
        }
        // Pump until the injected breakpoint (or exit). Other events
        // are continued inline by waitForStop; the breakpoint itself
        // is foreign (not an armed int3) so it surfaces as ForeignBp —
        // but stepping=false would pass it to the debuggee instead.
        // Use a dedicated drain: treat ANY breakpoint as the stop.
        for (;;) {
            DEBUG_EVENT ev{};
            if (!WaitForDebugEvent(&ev, INFINITE)) {
                DebugActiveProcessStop(params.pid);
                im.alive = false;
                im.pid = 0;
                return Out::failure(
                    "win32 attach: WaitForDebugEvent failed: " +
                    win32Err("WaitForDebugEvent", GetLastError()));
            }
            im.curTid = ev.dwThreadId;
            bool done = false;
            DWORD status = DBG_CONTINUE;
            switch (ev.dwDebugEventCode) {
                case EXCEPTION_DEBUG_EVENT:
                    if (ev.u.Exception.ExceptionRecord.ExceptionCode ==
                        EXCEPTION_BREAKPOINT) {
                        done = true;
                    } else {
                        status = DBG_EXCEPTION_NOT_HANDLED;
                    }
                    break;
                case EXIT_PROCESS_DEBUG_EVENT:
                    done = true;
                    status = DBG_CONTINUE;
                    break;
                default:
                    break;
            }
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                DebugActiveProcessStop(params.pid);
                im.alive = false;
                im.pid = 0;
                return Out::failure(
                    "win32 attach: process exited during attach");
            }
            if (done) {
                if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                    im.pending = true;
                    im.pendingTid = ev.dwThreadId;
                    im.pendingStatus = DBG_CONTINUE;
                    // Record the breakin int3's address so waitForStop
                    // can swallow the one phantom re-raise Windows
                    // sometimes delivers after DebugBreakProcess.
                    im.consumedForeignBp = reinterpret_cast<Addr>(
                        ev.u.Exception.ExceptionRecord.ExceptionAddress);
                    im.refreshCtx();
                    im.regionsValid = false;
                    // Grab the image path + base via toolhelp modules.
                    HANDLE snap = CreateToolhelp32Snapshot(
                        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                        params.pid);
                    if (snap != INVALID_HANDLE_VALUE) {
                        MODULEENTRY32W me{};
                        me.dwSize = sizeof(me);
                        if (Module32FirstW(snap, &me)) {
                            char path[MAX_PATH * 2] = {};
                            WideCharToMultiByte(CP_UTF8, 0, me.szExePath,
                                                -1, path, sizeof(path),
                                                nullptr, nullptr);
                            info.exePath = path;
                            info.imageBase =
                                reinterpret_cast<uint64_t>(me.modBaseAddr);
                        }
                        CloseHandle(snap);
                    }
                    // 32-bit (WOW64) guests are unsupported — the
                    // amd64 CONTEXT layout does not apply.
                    BOOL wow = FALSE;
                    if (IsWow64Process(im.hProcess, &wow) && wow) {
                        DebugActiveProcessStop(params.pid);
                        im.alive = false;
                        im.pid = 0;
                        return Out::failure(
                            "win32 attach: 32-bit (WOW64) targets are not "
                            "supported (x86-64 only)");
                    }
                }
                break;
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status);
        }
        im.alive = true;
        im.entry = 0;  // unknown on attach
        info.pid = params.pid;
        info.entry = 0;
        if (info.exePath.empty()) info.exePath = "<attached>";
    } else {
        // ---- launch ----
        const std::string& exe = params.exePath;
        // Quote each argument for the CreateProcess command line.
        std::string cmd = "\"" + exe + "\"";
        for (const std::string& a : params.cmdArgs) {
            cmd += " \"";
            for (char c : a) {
                if (c == '"') cmd += "\\\"";
                else cmd += c;
            }
            cmd += "\"";
        }
        // Refuse obvious non-x64 guests up front.
        uint32_t entryRva = 0;
        uint16_t machine = 0;
        if (!peEntryRva(exe, entryRva, machine)) {
            return Out::failure(
                "win32 launch: cannot parse PE headers of '" + exe + "'");
        }
        if (machine != 0x8664) {  // IMAGE_FILE_MACHINE_AMD64
            return Out::failure(
                "win32 launch: '" + exe + "' is not an x86-64 PE "
                "(machine 0x" +
                ([&] {
                    char b[8];
                    std::snprintf(b, sizeof(b), "%04x", machine);
                    return std::string(b);
                })() +
                ")");
        }

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        std::vector<wchar_t> wcmd(cmd.size() + 1);
        MultiByteToWideChar(CP_UTF8, 0, cmd.c_str(), -1, wcmd.data(),
                            static_cast<int>(wcmd.size()));
        std::vector<wchar_t> wexe(exe.size() + 1);
        MultiByteToWideChar(CP_UTF8, 0, exe.c_str(), -1, wexe.data(),
                            static_cast<int>(wexe.size()));
        if (!CreateProcessW(wexe.data(), wcmd.data(), nullptr, nullptr,
                            FALSE, DEBUG_ONLY_THIS_PROCESS, nullptr,
                            nullptr, &si, &pi)) {
            return Out::failure(
                "win32 launch: CreateProcess('" + exe + "') failed: " +
                win32Err("CreateProcess", GetLastError()));
        }
        CloseHandle(pi.hThread);
        im.pid = pi.dwProcessId;
        im.hProcess = pi.hProcess;  // adopt the create handle
        im.alive = true;
        info.pid = pi.dwProcessId;
        info.exePath = exe;

        // Pump events until the initial system breakpoint — the
        // debuggee is suspended there, before AddressOfEntryPoint.
        uint64_t imageBase = 0;
        bool gotBp = false;
        for (;;) {
            DEBUG_EVENT ev{};
            if (!WaitForDebugEvent(&ev, INFINITE)) {
                TerminateProcess(pi.hProcess, 1);
                im.alive = false;
                return Out::failure(
                    "win32 launch: WaitForDebugEvent failed: " +
                    win32Err("WaitForDebugEvent", GetLastError()));
            }
            im.curTid = ev.dwThreadId;
            DWORD status = DBG_CONTINUE;
            bool done = false;
            switch (ev.dwDebugEventCode) {
                case CREATE_PROCESS_DEBUG_EVENT:
                    imageBase = reinterpret_cast<uint64_t>(
                        ev.u.CreateProcessInfo.lpBaseOfImage);
                    if (ev.u.CreateProcessInfo.hFile)
                        CloseHandle(ev.u.CreateProcessInfo.hFile);
                    break;
                case EXCEPTION_DEBUG_EVENT:
                    if (ev.u.Exception.ExceptionRecord.ExceptionCode ==
                        EXCEPTION_BREAKPOINT) {
                        done = true;
                    } else {
                        status = DBG_EXCEPTION_NOT_HANDLED;
                    }
                    break;
                case EXIT_PROCESS_DEBUG_EVENT:
                    done = true;
                    break;
                default:
                    break;
            }
            if (done) {
                if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                    im.alive = false;
                    return Out::failure(
                        "win32 launch: process exited during startup");
                }
                im.pending = true;
                im.pendingTid = ev.dwThreadId;
                im.pendingStatus = DBG_CONTINUE;
                im.refreshCtx();
                im.regionsValid = false;
                gotBp = true;
                break;
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status);
        }
        (void)gotBp;
        im.entry = imageBase + entryRva;
        im.args = {};
        info.imageBase = imageBase;
        info.entry = im.entry;
    }

    if (!im.hProcess) {
        im.hProcess = OpenProcess(
            PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE |
                PROCESS_QUERY_INFORMATION,
            FALSE, im.pid);
    }
    if (!im.hProcess) {
        DebugActiveProcessStop(im.pid);
        im.alive = false;
        im.pid = 0;
        return Out::failure(
            "win32 open: OpenProcess failed: " +
            win32Err("OpenProcess", GetLastError()));
    }
    // Populate thread map for the initial thread.
    im.threadHandle(im.curTid);
    return Out::success(std::move(dbg));
#else
    (void)params;
    (void)info;
    return Result<std::unique_ptr<IDebuggerBackend>>::failure(
        "win32 debugger backend requires Windows (_WIN32)");
#endif
}

// ---- registers / machine state --------------------------------------------

const std::vector<GdbRegDesc>& Win32DebuggerBackend::regDesc() const {
    // Same 56-entry amd64 layout as X64GdbEmu (gdbemu_adapters.cpp) so
    // emuRegs/emuRegWrite callers see identical names/order.
    static const std::vector<GdbRegDesc> kRegs = [] {
        std::vector<GdbRegDesc> v;
        v.reserve(56);
        static const char* kGprNames[16] = {
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        };
        for (const char* n : kGprNames)
            v.push_back({n, 64, "int", "org.gnu.gdb.i386.core"});
        v.push_back({"rip", 64, "code_ptr", "org.gnu.gdb.i386.core"});
        v.push_back({"eflags", 32, "int", "org.gnu.gdb.i386.core"});
        for (const char* n : {"cs", "ss", "ds", "es", "fs", "gs"})
            v.push_back({n, 32, "int", "org.gnu.gdb.i386.core"});
        for (int i = 0; i < 8; ++i) {
            static char stNames[8][8];
            std::snprintf(stNames[i], sizeof(stNames[i]), "st%d", i);
            v.push_back({stNames[i], 80, "i387_ext",
                         "org.gnu.gdb.i386.i387"});
        }
        for (const char* n :
             {"fctrl", "fstat", "ftag", "fiseg", "fioff", "foseg",
              "fooff"})
            v.push_back({n, 32, "int", "org.gnu.gdb.i386.i387"});
        for (int i = 0; i < 16; ++i) {
            static char xmmNames[16][8];
            std::snprintf(xmmNames[i], sizeof(xmmNames[i]), "xmm%d", i);
            v.push_back({xmmNames[i], 128, "vec128",
                         "org.gnu.gdb.i386.sse"});
        }
        v.push_back({"mxcsr", 32, "int", "org.gnu.gdb.i386.sse"});
        return v;
    }();
    return kRegs;
}

namespace {

#ifdef _WIN32
// GdbRegDesc index -> CONTEXT storage. Returns false for indices with
// no backing store (x87 st regs — reported as zero like the emu).

enum class RegLoc {
    Gpr, Rip, EFlags, Seg, St, Fpu, xmm, MxCsr, None,
};

struct RegMap {
    RegLoc loc;
    int aux;  // gpr index / seg index / xmm index / fpu field index
};

RegMap regMap(int idx) {
    if (idx >= 0 && idx <= 15) return {RegLoc::Gpr, idx};
    if (idx == 16) return {RegLoc::Rip, 0};
    if (idx == 17) return {RegLoc::EFlags, 0};
    if (idx >= 18 && idx <= 23) return {RegLoc::Seg, idx - 18};
    if (idx >= 24 && idx <= 31) return {RegLoc::St, idx - 24};
    if (idx >= 32 && idx <= 38) return {RegLoc::Fpu, idx - 32};
    if (idx >= 39 && idx <= 54) return {RegLoc::xmm, idx - 39};
    if (idx == 55) return {RegLoc::MxCsr, 0};
    return {RegLoc::None, 0};
}

DWORD64* gprField(CONTEXT& c, int i) {
    switch (i) {
        case 0: return &c.Rax;
        case 1: return &c.Rbx;
        case 2: return &c.Rcx;
        case 3: return &c.Rdx;
        case 4: return &c.Rsi;
        case 5: return &c.Rdi;
        case 6: return &c.Rbp;
        case 7: return &c.Rsp;
        case 8: return &c.R8;
        case 9: return &c.R9;
        case 10: return &c.R10;
        case 11: return &c.R11;
        case 12: return &c.R12;
        case 13: return &c.R13;
        case 14: return &c.R14;
        default: return &c.R15;
    }
}

DWORD segField(CONTEXT& c, int i) {
    switch (i) {
        case 0: return c.SegCs;
        case 1: return c.SegSs;
        case 2: return c.SegDs;
        case 3: return c.SegEs;
        case 4: return c.SegFs;
        default: return c.SegGs;
    }
}

void setSegField(CONTEXT& c, int i, DWORD v) {
    switch (i) {
        case 0: c.SegCs = static_cast<WORD>(v); break;
        case 1: c.SegSs = static_cast<WORD>(v); break;
        case 2: c.SegDs = static_cast<WORD>(v); break;
        case 3: c.SegEs = static_cast<WORD>(v); break;
        case 4: c.SegFs = static_cast<WORD>(v); break;
        default: c.SegGs = static_cast<WORD>(v); break;
    }
}

// fctrl block order in regDesc: fctrl fstat ftag fiseg fioff foseg fooff
uint32_t fpuField(const CONTEXT& c, int i) {
    const auto& f = c.FltSave;
    switch (i) {
        case 0: return f.ControlWord;
        case 1: return f.StatusWord;
        case 2: return f.TagWord;
        case 3: return f.ErrorSelector;
        case 4: return f.ErrorOffset;
        case 5: return f.DataSelector;
        default: return f.DataOffset;
    }
}

void setFpuField(CONTEXT& c, int i, uint32_t v) {
    auto& f = c.FltSave;
    switch (i) {
        case 0: f.ControlWord = static_cast<WORD>(v); break;
        case 1: f.StatusWord = static_cast<WORD>(v); break;
        case 2: f.TagWord = static_cast<BYTE>(v); break;
        case 3: f.ErrorSelector = static_cast<WORD>(v); break;
        case 4: f.ErrorOffset = v; break;
        case 5: f.DataSelector = static_cast<WORD>(v); break;
        default: f.DataOffset = v; break;
    }
}

const M128A* xmmField(const CONTEXT& c, int i) {
    switch (i) {
        case 0: return &c.Xmm0; case 1: return &c.Xmm1;
        case 2: return &c.Xmm2; case 3: return &c.Xmm3;
        case 4: return &c.Xmm4; case 5: return &c.Xmm5;
        case 6: return &c.Xmm6; case 7: return &c.Xmm7;
        case 8: return &c.Xmm8; case 9: return &c.Xmm9;
        case 10: return &c.Xmm10; case 11: return &c.Xmm11;
        case 12: return &c.Xmm12; case 13: return &c.Xmm13;
        case 14: return &c.Xmm14; default: return &c.Xmm15;
    }
}

M128A* xmmFieldW(CONTEXT& c, int i) {
    switch (i) {
        case 0: return &c.Xmm0; case 1: return &c.Xmm1;
        case 2: return &c.Xmm2; case 3: return &c.Xmm3;
        case 4: return &c.Xmm4; case 5: return &c.Xmm5;
        case 6: return &c.Xmm6; case 7: return &c.Xmm7;
        case 8: return &c.Xmm8; case 9: return &c.Xmm9;
        case 10: return &c.Xmm10; case 11: return &c.Xmm11;
        case 12: return &c.Xmm12; case 13: return &c.Xmm13;
        case 14: return &c.Xmm14; default: return &c.Xmm15;
    }
}
#endif

}  // namespace

bool Win32DebuggerBackend::regRead(int idx, uint8_t* out,
                                   size_t nbytes) const {
#ifdef _WIN32
    if (idx < 0 || idx > 55 || nbytes > 16 || !out) return false;
    Impl& im = *impl_;  // unique_ptr propagates mutability through const
    if (!im.alive) return false;
    if (!im.ctxValid) im.refreshCtx();
    if (!im.ctxValid) return false;
    const RegMap m = regMap(idx);
    const CONTEXT& c = im.ctx;
    std::memset(out, 0, nbytes);
    auto put64 = [&](uint64_t v, size_t w) {
        for (size_t i = 0; i < w && i < nbytes; ++i)
            out[i] = static_cast<uint8_t>(v >> (8 * i));
    };
    switch (m.loc) {
        case RegLoc::Gpr: put64(*gprField(const_cast<CONTEXT&>(c), m.aux), nbytes); break;
        case RegLoc::Rip: put64(c.Rip, nbytes); break;
        case RegLoc::EFlags: put64(c.EFlags, nbytes); break;
        case RegLoc::Seg: put64(segField(const_cast<CONTEXT&>(c), m.aux), nbytes); break;
        case RegLoc::St: break;  // unmodeled -> zeros (same as emu)
        case RegLoc::Fpu: put64(fpuField(c, m.aux), nbytes); break;
        case RegLoc::xmm: {
            const M128A* x = xmmField(c, m.aux);
            const uint8_t* b = reinterpret_cast<const uint8_t*>(x);
            for (size_t i = 0; i < nbytes; ++i) out[i] = b[i];
            break;
        }
        case RegLoc::MxCsr: put64(c.MxCsr, nbytes); break;
        case RegLoc::None: return false;
    }
    return true;
#else
    (void)idx; (void)out; (void)nbytes;
    return false;
#endif
}

bool Win32DebuggerBackend::regWrite(int idx, const uint8_t* in,
                                    size_t nbytes) {
#ifdef _WIN32
    if (idx < 0 || idx > 55 || nbytes > 16 || !in) return false;
    Impl& im = *impl_;
    if (!im.alive || !im.ctxValid) return false;
    const RegMap m = regMap(idx);
    auto get64 = [&]() -> uint64_t {
        uint64_t v = 0;
        for (size_t i = 0; i < nbytes && i < 8; ++i)
            v |= static_cast<uint64_t>(in[i]) << (8 * i);
        return v;
    };
    CONTEXT& c = im.ctx;
    switch (m.loc) {
        case RegLoc::Gpr: *gprField(c, m.aux) = get64(); break;
        case RegLoc::Rip: c.Rip = get64(); break;
        case RegLoc::EFlags: c.EFlags = static_cast<DWORD>(get64()); break;
        case RegLoc::Seg: setSegField(c, m.aux, static_cast<DWORD>(get64())); break;
        case RegLoc::St: break;  // unmodeled: accept-and-discard (emu parity)
        case RegLoc::Fpu: setFpuField(c, m.aux, static_cast<uint32_t>(get64())); break;
        case RegLoc::xmm: {
            M128A* x = xmmFieldW(c, m.aux);
            uint8_t* b = reinterpret_cast<uint8_t*>(x);
            for (size_t i = 0; i < 16; ++i) b[i] = i < nbytes ? in[i] : 0;
            break;
        }
        case RegLoc::MxCsr: c.MxCsr = static_cast<DWORD>(get64()); break;
        case RegLoc::None: return false;
    }
    return im.applyCtx();
#else
    (void)idx; (void)in; (void)nbytes;
    return false;
#endif
}

Addr Win32DebuggerBackend::pc() const {
#ifdef _WIN32
    return impl_->ctxValid ? impl_->ctx.Rip : 0;
#else
    return 0;
#endif
}

void Win32DebuggerBackend::setPc(Addr pc) {
#ifdef _WIN32
    Impl& im = *impl_;
    if (!im.alive || !im.ctxValid) return;
    im.ctx.Rip = pc;
    im.applyCtx();
#endif
}

uint64_t Win32DebuggerBackend::steps() const {
#ifdef _WIN32
    return impl_->steps;
#else
    return 0;
#endif
}

// ---- memory ---------------------------------------------------------------

bool Win32DebuggerBackend::readMem(Addr addr, uint32_t size,
                                   uint64_t& out) const {
#ifdef _WIN32
    if (size == 0 || size > 8 || !impl_->alive || !impl_->hProcess)
        return false;
    uint8_t buf[8] = {};
    SIZE_T n = 0;
    if (!ReadProcessMemory(impl_->hProcess,
                           reinterpret_cast<LPCVOID>(
                               static_cast<uintptr_t>(addr)),
                           buf, size, &n) ||
        n != size)
        return false;
    out = 0;
    for (uint32_t i = 0; i < size; ++i)
        out |= static_cast<uint64_t>(buf[i]) << (8 * i);
    return true;
#else
    (void)addr; (void)size; (void)out;
    return false;
#endif
}

bool Win32DebuggerBackend::writeMem(Addr addr, uint32_t size,
                                    uint64_t val) {
#ifdef _WIN32
    if (size == 0 || size > 8 || !impl_->alive || !impl_->hProcess)
        return false;
    uint8_t buf[8];
    for (uint32_t i = 0; i < size; ++i)
        buf[i] = static_cast<uint8_t>(val >> (8 * i));
    return writeBytes(impl_->hProcess, addr, buf, size);
#else
    (void)addr; (void)size; (void)val;
    return false;
#endif
}

size_t Win32DebuggerBackend::regionCount() const {
#ifdef _WIN32
    Impl& im = *impl_;  // cache mutation is logically const
    if (!im.regionsValid && im.alive && im.hProcess) {
        enumerateRegions(im.hProcess, im.regions);
        im.regionsValid = true;
    }
    return im.regions.size();
#else
    return 0;
#endif
}

Addr Win32DebuggerBackend::regionBase(size_t i) const {
#ifdef _WIN32
    const Impl& im = *impl_;
    return i < im.regions.size() ? im.regions[i].base : 0;
#else
    (void)i;
    return 0;
#endif
}

uint64_t Win32DebuggerBackend::regionSize(size_t i) const {
#ifdef _WIN32
    const Impl& im = *impl_;
    return i < im.regions.size() ? im.regions[i].size : 0;
#else
    (void)i;
    return 0;
#endif
}

bool Win32DebuggerBackend::regionWritable(size_t i) const {
#ifdef _WIN32
    const Impl& im = *impl_;
    return i < im.regions.size() && im.regions[i].writable;
#else
    (void)i;
    return false;
#endif
}

// ---- lifecycle ------------------------------------------------------------

void Win32DebuggerBackend::reset(Addr entry,
                                 const std::vector<uint64_t>& args) {
#ifdef _WIN32
    Impl& im = *impl_;
    im.entry = entry;
    im.args = args;
    clearBreakpoints();
    if (!im.alive || !im.ctxValid) return;
    // Best-effort re-prime: rip=entry plus the Win64 arg registers
    // (rcx, rdx, r8, r9) when args are supplied.
    if (entry != 0) im.ctx.Rip = entry;
    static const int kArgGpr[4] = {2, 3, 8, 9};  // rcx rdx r8 r9
    for (size_t i = 0; i < args.size() && i < 4; ++i)
        *gprField(im.ctx, kArgGpr[i]) = args[i];
    im.applyCtx();
#endif
}

// ---- execution ------------------------------------------------------------

namespace {

#ifdef _WIN32
int stopRc(StopKind k) {
    switch (k) {
        case StopKind::StepDone: return 0;
        case StopKind::BpHit: return -6;
        case StopKind::Exception: return -1;
        case StopKind::ForeignBp: return -3;  // exception/syscall bucket
        case StopKind::ProcessExit: return 1;
    }
    return -1;
}
#endif

}  // namespace

DebugRunResult Win32DebuggerBackend::stepN(uint64_t n) {
    DebugRunResult res;
#ifdef _WIN32
    Impl& im = *impl_;
    res.pc = pc();
    res.steps = im.steps;
    if (!im.alive) {
        res.rc = 1;
        return res;
    }
    // Per-instruction loop: set TF, continue the pending event, wait
    // for the single-step (or an earlier stop).
    for (uint64_t i = 0; i < n; ++i) {
        if (!im.pending) {
            // Dead process or never-opened: nothing to continue.
            res.rc = im.alive ? -1 : 1;
            break;
        }
        // The step needs a writable context (TF lives in EFlags).
        if (!im.ctxValid && !im.refreshCtx()) {
            im.lastError = "stepN: cannot read thread context";
            res.rc = -1;
            break;
        }
        // Re-arm dance: if the last stop was a bp hit, the insn at the
        // bp has NOT run yet — this step executes it with TF, then
        // re-arms the int3 before reporting the step done.
        im.ctx.EFlags |= kTrapFlag;
        if (!im.applyCtx()) {
            im.lastError = win32Err("stepN: SetThreadContext",
                                    GetLastError());
            res.rc = -1;
            break;
        }
        // Continue the pending event with ITS recorded status (an
        // exception stop owes the debuggee DBG_EXCEPTION_NOT_HANDLED).
        const bool ok = ContinueDebugEvent(im.pid, im.pendingTid,
                                           im.pendingStatus);
        im.pending = false;
        im.running = true;
        if (!ok) {
            im.lastError = win32Err("ContinueDebugEvent", GetLastError());
            res.rc = -1;
            break;
        }
        EXCEPTION_DEBUG_INFO exc{};
        const StopKind k = im.waitForStop(true, &exc);
        im.running = false;
        if (k == StopKind::StepDone) {
            ++im.steps;
            // The stepped insn has executed: safe to re-arm any bps
            // parked by a hit.
            for (Addr a : im.bpPendingRearm) {
                uint8_t tmpOrig = 0;
                DWORD tmpProt = 0;
                if (armBp(im.hProcess, a, tmpOrig, tmpProt)) {
                    im.bpArmed.push_back(a);
                } else {
                    // Re-arm failed: drop the record so the bp does
                    // not linger half-registered.
                    im.bpOrig.erase(a);
                    im.bpProtect.erase(a);
                }
            }
            im.bpPendingRearm.clear();
            res.rc = 0;
            continue;
        }
        res.rc = stopRc(k);
        break;
    }
    res.pc = pc();
    res.steps = im.steps;
    return res;
#else
    (void)n;
    return res;
#endif
}

DebugRunResult Win32DebuggerBackend::run(uint64_t maxSteps) {
    DebugRunResult res;
#ifdef _WIN32
    Impl& im = *impl_;
    res.pc = pc();
    res.steps = im.steps;
    // maxSteps is accepted for contract compatibility but NOT
    // enforceable: the Debug API does not count executed instructions.
    // Documented in debugger.hpp.
    (void)maxSteps;
    if (!im.alive) {
        res.rc = 1;
        return res;
    }
    if (!im.pending) {
        res.rc = -1;
        return res;
    }
    // If the pending stop is a bp hit, the restored insn must execute
    // once (single-stepped) before the bp re-arms — same dance as
    // stepN. Reuse one step for that, then continue freely.
    if (!im.bpPendingRearm.empty()) {
        DebugRunResult s = stepN(1);
        if (s.rc != 0) return s;
        if (!im.pending) {
            res.rc = im.alive ? -1 : 1;
            res.pc = pc();
            res.steps = im.steps;
            return res;
        }
    }
    if (!ContinueDebugEvent(im.pid, im.pendingTid, im.pendingStatus)) {
        im.lastError = win32Err("ContinueDebugEvent", GetLastError());
        res.rc = -1;
        res.pc = pc();
        res.steps = im.steps;
        return res;
    }
    im.pending = false;
    im.running = true;
    EXCEPTION_DEBUG_INFO exc{};
    const StopKind k = im.waitForStop(false, &exc);
    im.running = false;
    res.rc = stopRc(k);
    res.pc = pc();
    res.steps = im.steps;
    return res;
#else
    (void)maxSteps;
    return res;
#endif
}

DebugRunResult Win32DebuggerBackend::stepOver() {
    DebugRunResult res;
    res.rc = -4;  // unsupported — no decoder for call detection
    res.pc = pc();
    res.steps = steps();
    return res;
}

DebugRunResult Win32DebuggerBackend::stepOut() {
    DebugRunResult res;
#ifdef _WIN32
    Impl& im = *impl_;
    res.pc = pc();
    res.steps = im.steps;
    if (!im.alive || !im.ctxValid) {
        res.rc = -1;
        return res;
    }
    // [rsp] return-address heuristic: read the qword at rsp — for a
    // frame reached via `call` it is the return address. Step until
    // pc reaches it (bounded so a lost frame cannot spin forever).
    uint64_t retAddr = 0;
    if (!readMem(im.ctx.Rsp, 8, retAddr) || retAddr == 0) {
        im.lastError = "stepOut: cannot read return address at rsp";
        res.rc = -1;
        return res;
    }
    // Already there (e.g. stopped right at the return site)?
    if (im.ctx.Rip == retAddr) {
        res.rc = 0;
        return res;
    }
    constexpr uint64_t kStepOutBudget = 262144;
    for (uint64_t i = 0; i < kStepOutBudget; ++i) {
        DebugRunResult s = stepN(1);
        if (s.rc != 0) {
            res.rc = s.rc;
            res.pc = s.pc;
            res.steps = s.steps;
            return res;
        }
        if (pc() == retAddr) {
            res.rc = 0;
            res.pc = pc();
            res.steps = im.steps;
            return res;
        }
    }
    im.lastError = "stepOut: step budget exhausted before return address";
    res.rc = -2;
    res.pc = pc();
    res.steps = im.steps;
    return res;
#else
    res.rc = -4;
    return res;
#endif
}

// ---- breakpoints ----------------------------------------------------------

bool Win32DebuggerBackend::addBreakpoint(Addr addr) {
#ifdef _WIN32
    Impl& im = *impl_;
    if (!im.alive || !im.hProcess) return false;
    if (im.bpOrig.count(addr)) return false;  // already known
    uint8_t orig = 0;
    DWORD prot = 0;
    if (!armBp(im.hProcess, addr, orig, prot)) {
        im.lastError = win32Err("addBreakpoint: VirtualProtectEx/WriteProcessMemory", GetLastError());
        return false;
    }
    im.bpOrig[addr] = orig;
    im.bpProtect[addr] = prot;
    im.bpArmed.push_back(addr);
    im.regionsValid = false;
    return true;
#else
    (void)addr;
    return false;
#endif
}

bool Win32DebuggerBackend::removeBreakpoint(Addr addr) {
#ifdef _WIN32
    Impl& im = *impl_;
    auto oi = im.bpOrig.find(addr);
    if (oi == im.bpOrig.end()) {
        im.lastBpHit = 0;  // contract: any removal clears last hit
        return false;
    }
    // Restore the byte only when still armed; a pendingRearm bp is
    // already restored (its insn simply never ran — leaving it
    // disarmed is correct since the bp is gone).
    if (addrIn(im.bpArmed, addr)) {
        auto pi = im.bpProtect.find(addr);
        disarmBp(im.hProcess, addr, oi->second,
                 pi != im.bpProtect.end() ? pi->second
                                          : PAGE_EXECUTE_READ);
        vecErase(im.bpArmed, addr);
    }
    vecErase(im.bpPendingRearm, addr);
    im.bpOrig.erase(oi);
    im.bpProtect.erase(addr);
    im.lastBpHit = 0;
    return true;
#else
    (void)addr;
    return false;
#endif
}

void Win32DebuggerBackend::clearBreakpoints() {
#ifdef _WIN32
    Impl& im = *impl_;
    for (Addr a : im.bpArmed) {
        auto oi = im.bpOrig.find(a);
        auto pi = im.bpProtect.find(a);
        if (oi != im.bpOrig.end() && im.alive && im.hProcess) {
            disarmBp(im.hProcess, a, oi->second,
                     pi != im.bpProtect.end() ? pi->second
                                              : PAGE_EXECUTE_READ);
        }
    }
    im.bpArmed.clear();
    im.bpPendingRearm.clear();
    im.bpOrig.clear();
    im.bpProtect.clear();
    im.lastBpHit = 0;
#endif
}

std::vector<Addr> Win32DebuggerBackend::breakpoints() const {
#ifdef _WIN32
    // bpOrig keys = every known breakpoint (armed + hit-pending-rearm).
    std::vector<Addr> out;
    out.reserve(impl_->bpOrig.size());
    for (const auto& [a, b] : impl_->bpOrig) {
        (void)b;
        out.push_back(a);
    }
    return out;
#else
    return {};
#endif
}

Addr Win32DebuggerBackend::lastBreakpointHit() const {
#ifdef _WIN32
    return impl_->lastBpHit;
#else
    return 0;
#endif
}

// ---- watchpoints / reverse (honestly unsupported) -------------------------

bool Win32DebuggerBackend::addWatchpoint(Addr addr, uint32_t size,
                                         WatchKind kind) {
    (void)addr; (void)size; (void)kind;
    return false;  // DR-register watchpoints: future lane
}
void Win32DebuggerBackend::clearWatchpoints() {}
void Win32DebuggerBackend::clearWatchHits() {}

const std::deque<WatchHit>& Win32DebuggerBackend::watchHits() const {
    static const std::deque<WatchHit> kEmpty;
    return kEmpty;
}

bool Win32DebuggerBackend::rewind(uint64_t) { return false; }
bool Win32DebuggerBackend::rewindTo(Addr) { return false; }
bool Win32DebuggerBackend::enableReverse(uint64_t) { return false; }

// ---- session metadata -----------------------------------------------------

const std::vector<std::pair<std::string, Addr>>&
Win32DebuggerBackend::symbols() const {
    // No PDB/symbol lane yet — always empty (documented).
    static const std::vector<std::pair<std::string, Addr>> kEmpty;
    return kEmpty;
}

Addr Win32DebuggerBackend::entry() const {
#ifdef _WIN32
    return impl_->entry;
#else
    return 0;
#endif
}

const std::vector<uint64_t>& Win32DebuggerBackend::args() const {
#ifdef _WIN32
    return impl_->args;
#else
    static const std::vector<uint64_t> kEmpty;
    return kEmpty;
#endif
}

std::string Win32DebuggerBackend::lastError() const {
#ifdef _WIN32
    return impl_->lastError;
#else
    return "";
#endif
}

// ---- misc Impl methods used above ------------------------------------------

#ifdef _WIN32
uint32_t Win32DebuggerBackend::threadCount() const {
    Impl& im = *impl_;
    if (!im.alive || im.pid == 0) return 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    uint32_t count = 0;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == im.pid) ++count;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return count;
}
#else
uint32_t Win32DebuggerBackend::threadCount() const { return 0; }
#endif

Win32DebuggerBackend::~Win32DebuggerBackend() {
#ifdef _WIN32
    // Detach WITHOUT killing the debuggee. The public API always
    // returns with the debuggee suspended at a pending debug event, so
    // the normal path is: restore every armed int3 byte, answer the
    // pending event, DebugActiveProcessStop. If somehow no event is
    // pending (defensive — e.g. open() failed mid-pump), inject a break
    // first so restoration happens while threads are frozen.
    Impl& im = *impl_;
    // Answer a pending event even when the process already exited —
    // the EXIT_PROCESS event still owes a ContinueDebugEvent.
    if (im.pending && !im.alive) {
        ContinueDebugEvent(im.pid, im.pendingTid, im.pendingStatus);
        im.pending = false;
    }
    if (!im.alive) return;
    if (!im.pending) {
        if (im.hProcess) DebugBreakProcess(im.hProcess);
        DEBUG_EVENT ev{};
        if (WaitForDebugEvent(&ev, 5000)) {
            im.pending = true;
            im.pendingTid = ev.dwThreadId;
            im.pendingStatus =
                ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
                        ev.u.Exception.ExceptionRecord.ExceptionCode !=
                            EXCEPTION_BREAKPOINT
                    ? DBG_EXCEPTION_NOT_HANDLED
                    : DBG_CONTINUE;
            im.curTid = ev.dwThreadId;
            im.refreshCtx();
        }
    }
    if (im.pending) {
        for (Addr a : im.bpArmed) {
            auto oi = im.bpOrig.find(a);
            auto pi = im.bpProtect.find(a);
            if (oi != im.bpOrig.end() && im.hProcess) {
                disarmBp(im.hProcess, a, oi->second,
                         pi != im.bpProtect.end() ? pi->second
                                                  : PAGE_EXECUTE_READ);
            }
        }
        im.bpArmed.clear();
        im.bpPendingRearm.clear();
        im.bpOrig.clear();
        im.bpProtect.clear();
        ContinueDebugEvent(im.pid, im.pendingTid, im.pendingStatus);
        im.pending = false;
    }
    DebugActiveProcessStop(im.pid);
    im.alive = false;
#endif
}

}  // namespace dc
