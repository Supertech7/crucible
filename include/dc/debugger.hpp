#pragma once

// IDebuggerBackend — the unified debugger-session contract (BUILD_PLAN
// Phase 5/7 consolidation lane). One interface captures everything the
// scattered debugger/emulation surfaces need: lifecycle, execution
// control, breakpoints, watchpoints, registers, memory, and reverse
// execution. The concrete EmuDebuggerBackend (src/debugger_backend.cpp,
// lib dc_gdbemu) implements it over the existing GdbEmu machine
// adapters — the same engines --image --emulate and the --gdb RSP stub
// already drive — so the --rpc emu* methods and any future host share
// one session model instead of re-implementing step loops per surface.
//
// Deliberate scope limits (documented, not bugs):
//   * Single-threaded: every engine models exactly one hardware thread.
//     threadCount() reports 1; there is no thread model to fake.
//   * stepOut() uses the ABI link register (ra on RISC-V, x30 on
//     AArch64): it snapshots the link register, then steps until pc
//     reaches that address — the same fallback debuggers use when no
//     frame info exists. It is heuristic (a callee that never returns
//     to the link value ends at the step budget; x86-64 has no link
//     register and stays unsupported, rc -4).
//   * stepOver() is supported only where the engine has real
//     call-step-over semantics (RV32 Emulator::stepOver today); other
//     arches report supportsStepOver() == false and stepOver() returns
//     rc -4 rather than silently degrading to a plain step.
//   * Disassembly at pc is NOT part of this contract: the engines hold
//     no decode context (decoding lives in the arch backends /
//     ProgramView layer). A future lane can add a disassemble() hook
//     backed by IArchBackend without changing the rest of the surface.
//   * Breakpoints are server-side pc-match checks evaluated after
//     every step inside stepN()/run() — the same boundary rule the
//     --gdb server and the old --rpc emuStepUntil used (stop BEFORE the
//     instruction at the breakpoint executes). They are NOT checked
//     inside a single stepOver() call (the engine runs the whole
//     step-over internally).
//   * Watchpoints exist only where the engine has memory-access hooks
//     (RV32 today); supportsWatchpoints() reports the capability
//     honestly and addWatchpoint() fails on engines without them.
//   * Host-side register/pc writes and writeMem pokes are not trace
//     records — rewinding across them restores traced state only
//     (inherited engine limitation, same as the GDB server).
//   * Native (Win32/DbgEng, ptrace) backends and call-stack unwinding
//     are future lanes; nothing here precludes them.
//
// Stop-code convention (shared with the engines' step() return codes):
//   0 running, 1 halt, -1 fault, -2 step budget, -3 syscall/exception,
//   -4 unsupported, -5 watchpoint hit, -6 breakpoint hit.

#include "dc/arch.hpp"     // Addr, ArchId
#include "dc/gdbrsp.hpp"   // GdbRegDesc (the flat register wire table)
#include "dc/interp.hpp"   // WatchKind, WatchHit, TraceMode
#include "dc/result.hpp"   // Result<T>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace dc {

class ElfFile;        // dc/elf.hpp — open() input for the RV32 path
class BinaryImage;    // dc/image.hpp — open() input for 64-bit paths

// Outcome of one execution-control call. `rc` uses the engine step()
// convention above; `pc`/`steps` snapshot the machine at return.
struct DebugRunResult {
    int rc = 0;
    Addr pc = 0;
    uint64_t steps = 0;
};

class IDebuggerBackend {
public:
    virtual ~IDebuggerBackend() = default;

    // ---- identity & capability queries ----

    // Backend kind tag (e.g. "emu" for the emulation backend).
    virtual const char* name() const = 0;
    // Architectural name for diagnostics: "rv32" | "rv64" |
    // "aarch64" | "x86-64".
    virtual std::string archName() const = 0;
    // The engines are single-threaded; this is always 1. Kept on the
    // contract so hosts can report thread state honestly instead of
    // assuming it.
    virtual uint32_t threadCount() const { return 1; }
    // Memory watchpoints need engine access hooks (RV32 only today).
    virtual bool supportsWatchpoints() const = 0;
    // Rewind-capable execution trace (all four engines today).
    virtual bool supportsReverse() const = 0;
    // Real call-step-over (RV32 only today — see header notes).
    virtual bool supportsStepOver() const = 0;
    // Call-step-out via the ABI link register (ra/x30) — heuristic,
    // see the header notes. False only where no link register exists
    // (x86-64 today).
    virtual bool supportsStepOut() const { return false; }
    // pc-match breakpoints are a backend-level feature, always on for
    // the emulation backend; kept as a query for future backends that
    // cannot honor them.
    virtual bool supportsBreakpoints() const { return true; }

    // ---- registers ----

    // Flat, ordered register table — index i is the debugger regnum.
    // The same table drives g/G/p/P in the GDB server and the emuRegs
    // RPC dump, so there is one source of truth per arch.
    virtual const std::vector<GdbRegDesc>& regDesc() const = 0;
    // Byte-granular little-endian access; nbytes == desc.bits/8.
    virtual bool regRead(int idx, uint8_t* out, size_t nbytes) const = 0;
    // Writes the low `nbytes` of the register's LE value; bytes beyond
    // nbytes (up to the register width) are zeroed. Widths >64 bits are
    // handled through the byte-array form — there is no u128 scalar.
    virtual bool regWrite(int idx, const uint8_t* in, size_t nbytes) = 0;
    // Low <=8 bytes of a register as a LE integer (convenience; the
    // byte-array accessors above are the full-width path).
    uint64_t regValue(int idx) const {
        const size_t n = regDesc()[idx].bits / 8;
        const size_t w = n < 8 ? n : 8;
        uint8_t b[8] = {};
        regRead(idx, b, w);
        uint64_t v = 0;
        for (size_t i = 0; i < w; ++i)
            v |= static_cast<uint64_t>(b[i]) << (8 * i);
        return v;
    }
    virtual Addr pc() const = 0;
    virtual void setPc(Addr pc) = 0;
    virtual uint64_t steps() const = 0;  // cumulative since reset

    // ---- memory ----

    // Byte-granular little-endian access; sizes 1..8 per call (callers
    // chunk larger regions). writeMem may refuse unwritable regions
    // (RV32 honors SHF_WRITE; the image emus treat all mapped bytes as
    // writable).
    virtual bool readMem(Addr addr, uint32_t size,
                         uint64_t& out) const = 0;
    virtual bool writeMem(Addr addr, uint32_t size, uint64_t val) = 0;
    // Mapped-region extents in creation order (for memory-map views).
    virtual size_t regionCount() const = 0;
    virtual Addr regionBase(size_t i) const = 0;
    virtual uint64_t regionSize(size_t i) const = 0;
    virtual bool regionWritable(size_t i) const = 0;

    // ---- execution ----

    // (Re)primes the machine at `entry` with ABI args; clears the
    // backend's breakpoints and any rewind trace (same rule the RPC
    // emuReset applied: breakpoints die with the run they were set for).
    virtual void reset(Addr entry,
                       const std::vector<uint64_t>& args) = 0;

    // Step INTO `n` instructions. Stops early on any terminal rc
    // (halt/fault/budget/syscall/unsupported), a watchpoint hit (-5),
    // or landing pc on a breakpoint (-6 — the insn there has NOT run).
    virtual DebugRunResult stepN(uint64_t n) = 0;
    // Convenience: exactly one step-into.
    DebugRunResult step() { return stepN(1); }
    // Continue until a terminal stop, a watchpoint hit, a breakpoint,
    // or the cumulative step counter reaches `maxSteps` (absolute
    // since-reset budget — the same convention the --rpc emuRun
    // maxSteps param always used).
    virtual DebugRunResult run(uint64_t maxSteps) = 0;
    // Step OVER a call. Returns rc -4 when !supportsStepOver(); the
    // engine runs the whole step-over internally so breakpoints and
    // watchpoints are only checked once, after it returns.
    virtual DebugRunResult stepOver() = 0;
    // Step OUT of the current call frame: steps until pc reaches the
    // value the ABI link register (ra on RISC-V, x30 on AArch64) held
    // when stepOut() was called — i.e. until the current call returns.
    // Heuristic: no frame info is consulted, so a non-ABI callee can
    // run to the step budget (-2). rc -4 when !supportsStepOut()
    // (x86-64: ret pops the stack, no link register to track).
    virtual DebugRunResult stepOut() = 0;

    // ---- breakpoints (server-side pc-match) ----

    virtual bool addBreakpoint(Addr addr) = 0;
    // Removes one breakpoint; returns false when absent. Any removal
    // clears the recorded last-hit address (matches the old RPC rule).
    virtual bool removeBreakpoint(Addr addr) = 0;
    virtual void clearBreakpoints() = 0;
    virtual std::vector<Addr> breakpoints() const = 0;
    // Breakpoint address that produced the most recent rc -6 stop;
    // 0 when none.
    virtual Addr lastBreakpointHit() const = 0;

    // ---- watchpoints (engine access hooks; RV32 only today) ----

    // Fails (returns false) when !supportsWatchpoints() or the engine
    // refuses the range/kind.
    virtual bool addWatchpoint(Addr addr, uint32_t size,
                               WatchKind kind) = 0;
    virtual void clearWatchpoints() = 0;
    virtual void clearWatchHits() = 0;
    // Newest hits live at the back (bounded FIFO inside the engine).
    virtual const std::deque<WatchHit>& watchHits() const = 0;

    // ---- reverse execution ----

    virtual bool rewind(uint64_t nSteps) = 0;
    virtual bool rewindTo(Addr pc) = 0;
    virtual bool tracing() const = 0;
    // Starts the rewind-capable WritesOnly trace when the engine
    // supports reverse execution and is not already tracing.
    // `capacity` bounds the record ring (0 disables). Returns false
    // when unsupported/already tracing/capacity 0 — callers that need
    // to distinguish may check supportsReverse()/tracing() first.
    virtual bool enableReverse(uint64_t capacity) = 0;

    // ---- session metadata ----

    // name -> address candidates collected at open (ELF symbols /
    // image symbols+exports), for func-name entry resolution.
    virtual const std::vector<std::pair<std::string, Addr>>&
    symbols() const = 0;
    // Entry/args of the most recent reset() (the session-reuse state
    // the --rpc emuReset params fall back to).
    virtual Addr entry() const = 0;
    virtual const std::vector<uint64_t>& args() const = 0;
    // Engine diagnostic for the most recent fault/stop ("" when the
    // engine exposes none — RV32 reports "").
    virtual std::string lastError() const = 0;
};

// ---- emulation backend (concrete) ----

// Options for EmuDebuggerBackend::open — the transport-neutral subset
// of the --rpc emuOpen params (JSON parsing stays in the caller).
struct EmuOpenParams {
    std::optional<Addr> rawBase;    // flat-raw load base hint
    std::optional<ArchId> archHint; // arch override for raw images
};

// What open() learned about the image, for the caller's entry
// resolution and diagnostics.
struct EmuImageInfo {
    std::string arch;                                // "rv32"|"rv64"|"aarch64"|"x86-64"
    Addr entry = 0;                                  // image entry point
    std::vector<std::pair<std::string, Addr>> symbols;
};

// The emulation-backed debugger session: wraps one GdbEmu machine
// adapter (Rv32GdbEmu/Arm64GdbEmu/X64GdbEmu/Rv64GdbEmu) plus the
// debugger-side state the engines do not own — the pc-match breakpoint
// set, the last breakpoint hit, and the open-time entry/args/symbols
// used for session reset/re-resolution.
class EmuDebuggerBackend final : public IDebuggerBackend {
public:
    // Wraps an already-constructed machine adapter. Engine ownership
    // stays with the factory below (lastError() needs the concrete
    // engines); a bare-adapter backend reports lastError() == "".
    explicit EmuDebuggerBackend(std::unique_ptr<GdbEmu> view,
                                std::string archName);
    ~EmuDebuggerBackend() override;

    EmuDebuggerBackend(const EmuDebuggerBackend&) = delete;
    EmuDebuggerBackend& operator=(const EmuDebuggerBackend&) = delete;

    // Opens `path` — ELF (any supported arch) or a flat raw image when
    // params.rawBase/archHint are set — builds the right engine +
    // GdbEmu adapter, and fills `info` (arch/entry/symbols). The
    // machine is NOT reset: the caller resolves the entry (func/addr
    // params may override info.entry) and calls reset() itself, then
    // enableReverse() if a trace is wanted. Errors are transport-
    // neutral messages; callers add their own context prefix.
    static Result<std::unique_ptr<IDebuggerBackend>> open(
        const std::string& path, const EmuOpenParams& params,
        EmuImageInfo& info);

    // ---- IDebuggerBackend ----
    const char* name() const override { return "emu"; }
    std::string archName() const override { return arch_; }
    bool supportsWatchpoints() const override;
    bool supportsReverse() const override;
    bool supportsStepOver() const override;
    // Link-register step-out: rv32/rv64 (ra) and aarch64 (x30); x86-64
    // has no link register -> unsupported.
    bool supportsStepOut() const override {
        return arch_ == "rv32" || arch_ == "rv64" || arch_ == "aarch64";
    }
    bool supportsBreakpoints() const override { return true; }

    const std::vector<GdbRegDesc>& regDesc() const override;
    bool regRead(int idx, uint8_t* out, size_t nbytes) const override;
    bool regWrite(int idx, const uint8_t* in, size_t nbytes) override;
    Addr pc() const override;
    void setPc(Addr pc) override;
    uint64_t steps() const override;
    bool readMem(Addr addr, uint32_t size, uint64_t& out) const override;
    bool writeMem(Addr addr, uint32_t size, uint64_t val) override;
    size_t regionCount() const override;
    Addr regionBase(size_t i) const override;
    uint64_t regionSize(size_t i) const override;
    bool regionWritable(size_t i) const override;

    void reset(Addr entry,
               const std::vector<uint64_t>& args) override;
    DebugRunResult stepN(uint64_t n) override;
    DebugRunResult run(uint64_t maxSteps) override;
    DebugRunResult stepOver() override;
    DebugRunResult stepOut() override;

    bool addBreakpoint(Addr addr) override;
    bool removeBreakpoint(Addr addr) override;
    void clearBreakpoints() override;
    std::vector<Addr> breakpoints() const override;
    Addr lastBreakpointHit() const override;

    bool addWatchpoint(Addr addr, uint32_t size,
                       WatchKind kind) override;
    void clearWatchpoints() override;
    void clearWatchHits() override;
    const std::deque<WatchHit>& watchHits() const override;

    bool rewind(uint64_t nSteps) override;
    bool rewindTo(Addr pc) override;
    bool tracing() const override;
    bool enableReverse(uint64_t capacity) override;

    const std::vector<std::pair<std::string, Addr>>&
    symbols() const override { return symbols_; }
    Addr entry() const override { return entry_; }
    const std::vector<uint64_t>& args() const override { return args_; }
    std::string lastError() const override;

private:
    // Shared step loop behind stepN()/run(): executes view_->step()
    // until the cumulative step counter reaches `target` or a terminal
    // rc / watchpoint growth / breakpoint arrival stops it. This is
    // the emuStepUntil loop lifted out of the RPC layer unchanged.
    DebugRunResult runToStepTarget(uint64_t target);
    DebugRunResult unsupportedResult() const;

    // open() helpers (static: they assemble the private engine members).
    static Result<std::unique_ptr<IDebuggerBackend>> openRv32(
        const std::string& path, const ElfFile& elfFile, Addr imageEntry,
        EmuImageInfo& info);
    template <typename Emu>
    static Result<std::unique_ptr<IDebuggerBackend>> openImageEmu(
        const std::string& path, const BinaryImage& img,
        EmuImageInfo& info);

    std::unique_ptr<GdbEmu> view_;
    // Concrete engines (adapter targets + lastError() source). Only
    // one is non-null, matching the arch.
    std::unique_ptr<Emulator> rv32_;
    std::unique_ptr<Arm64Emu> arm64_;
    std::unique_ptr<X64Emu> x64_;
    std::unique_ptr<Rv64Emu> rv64_;
    std::string arch_;
    // Server-side pc-match breakpoints + last hit (debugger state —
    // the engines do not own it).
    std::set<Addr> breakpoints_;
    Addr lastBpHit_ = 0;
    // Open-time entry/args/symbols for session reset + func resolution.
    Addr entry_ = 0;
    std::vector<uint64_t> args_;
    std::vector<std::pair<std::string, Addr>> symbols_;
};

// ---- native (Win32) backend ----

// Options for Win32DebuggerBackend::attach/launch — the transport-
// neutral subset a caller (e.g. the --rpc emuOpenNative method) fills
// after JSON parsing. Exactly one of pid / exePath selects the target:
// pid > 0 attaches to a running process; exePath non-empty launches a
// new process under DEBUG_ONLY_THIS_PROCESS.
struct Win32OpenParams {
    uint32_t pid = 0;                  // attach target (0 = launch)
    std::string exePath;               // launch target ("" = attach)
    std::vector<std::string> cmdArgs;  // extra command-line arguments
};

// What open learned about the debuggee, for the caller's diagnostics.
struct Win32ImageInfo {
    uint32_t pid = 0;
    std::string exePath;      // launched path or attached image path
    uint64_t imageBase = 0;   // main module base address
    Addr entry = 0;           // image entry point (launch only; 0 on attach)
};

// One debuggee thread as reported by Win32DebuggerBackend::threads().
// `pc` is the guest instruction pointer read through
// GetThreadContext/Wow64GetThreadContext; it is only meaningful while
// the debuggee is stopped at a pending debug event (the backend's
// invariant state between public calls — see the class notes), and 0
// when the context could not be read (e.g. a thread still in early
// initialization).
struct Win32ThreadInfo {
    uint32_t tid = 0;
    uint64_t pc = 0;
    uint64_t sp = 0;          // guest stack pointer; 0 when unreadable
    bool contextOk = false;   // pc/sp are real register values
    bool isCurrent = false;   // thread that produced the pending stop
};

// One stack frame from Win32DebuggerBackend::stackTrace(). `pc` is
// the frame's instruction pointer: the live pc for frame 0 (leaf),
// the return address for deeper frames (points just past the call).
// `function`/`functionAddr` name the nearest known symbol at or below
// pc inside the containing module (PE exports + dbghelp PDB publics —
// the same table symbols() exposes); both are empty/0 when no symbol
// covers the address — `moduleBase`+pc offset still identifies it.
struct Win32StackFrame {
    uint64_t pc = 0;
    uint64_t sp = 0;
    uint64_t fp = 0;           // frame pointer/chain value; 0 when unknown
    uint64_t moduleBase = 0;   // containing module base; 0 when unknown
    std::string module;        // containing module filename; "" unknown
    std::string function;      // nearest known symbol name; "" unknown
    uint64_t functionAddr = 0; // VA `function` resolves to
    uint64_t offset = 0;       // pc - functionAddr (or - moduleBase
                               // when unnamed): the module-relative
                               // displacement callers can add to a
                               // rebased image
};

// Win32DebuggerBackend — debugs REAL processes through the Win32 Debug
// API (DebugActiveProcess / CreateProcess DEBUG_ONLY_THIS_PROCESS,
// WaitForDebugEvent, ContinueDebugEvent, Get/SetThreadContext,
// Read/WriteProcessMemory). Guests: x86-64 native, WOW64 32-bit x86
// (Wow64Get/SetThreadContext + i386 register table), and ARM64 on
// ARM64 hosts (brk #0 breakpoints, PSTATE.SS stepping — compile-verified
// only, NOT yet exercised on ARM64 hardware). ARM64EC and x64-emulated
// (Prism) guests are refused honestly at open(). Implemented in
// src/win32_debugger.cpp (lib dc, _WIN32-guarded; open() fails cleanly
// elsewhere).
//
// Contract mapping & honest limits (see debugger.hpp notes):
//   * Single-threaded VIEW: the machine state exposed is the thread
//     that produced the most recent debug event (all debuggee threads
//     are frozen while an event is pending). threadCount() reports the
//     real thread count; there is no per-thread register selection.
//   * Breakpoints are REAL int3 (0xCC) patches: addBreakpoint writes
//     the trap byte over the target, the hit restores the original
//     byte and rewinds rip, and the byte is re-armed after the
//     instruction executes (single-step over the restored insn). This
//     is stronger than the emu backend's pc-match — it fires on ANY
//     thread executing the address — but removal/exit always restores
//     original bytes first.
//   * stepN() is a real single-step per instruction: EFlags.TF on x86
//     guests (native and WOW64), PSTATE.SS on ARM64; steps() counts
//     completed steps. run() continues until a breakpoint hit, a
//     second-chance exception, or process exit — instruction counting
//     is not observable through the Debug API, so maxSteps is accepted
//     but NOT enforceable (documented).
//   * stepOver() detects call instructions with a minimal decode (no
//     full decoder, no Zydis dependency): x86 guests use a prefix scan
//     (E8 rel32 and FF /2 r/m — the 32-bit scan correctly excludes the
//     0x40-0x4F "REX" range, which is INC/DEC in i386 code) and ARM64
//     uses a two-pattern A64 decode (BL imm26, BLR Xn). It then plants
//     a one-shot breakpoint at the return address ([rsp]/[esp] on x86,
//     pc+4 on ARM64 — BL/BLR write LR=pc+4) and free-runs until the
//     CALLING thread reaches it. Like the emu backends the whole
//     step-over runs internally: user breakpoints inside the call are
//     stepped over, not surfaced; a watchpoint hit or exception DOES
//     surface (rc -5/-1/-3) mid-call. Non-call instructions degrade to
//     a single step. A call that never returns runs until another
//     stop — same unbounded contract as the emu engines.
//   * stepOut() uses the return-address heuristic per arch: [rsp]/[esp]
//     on x86 guests, the link register x30/LR on ARM64 (the cleanest
//     form — no memory read). Steps until pc reaches it (bounded; rc
//     -2 on budget exhaustion). Same heuristic class as the emu
//     backends' link-register step-out; on ARM64 x30 is caller-saved,
//     so inside a function that has made calls it may name an INNER
//     call's return, not this frame's — documented heuristic.
//   * Watchpoints use the x86 debug registers (DR0-DR3/DR7) on both
//     x86 guests — native via CONTEXT_DEBUG_REGISTERS, WOW64 via
//     Wow64Get/SetThreadContext (watch addresses must fit 32 bits) —
//     and the ARM64 CONTEXT debug registers (Wcr/Wvr slots via
//     CONTEXT_ARM64_DEBUG_REGISTERS, Windows 11+ SDKs only) on ARM64
//     guests. Debug registers are programmed on every debuggee
//     thread: existing threads at addWatchpoint/clearWatchpoints
//     time (Toolhelp snapshot), new threads best-effort at
//     CREATE_THREAD plus a re-arm at their first subsequent debug
//     event of any kind (the kernel can discard debug registers
//     set on a not-yet-started thread — a thread that produces NO
//     debug events after creation may escape watchpoints until it
//     stops for another reason; documented, not silent). Disarmed on
//     clear/detach.
//     x86 honest limits: max 4 slots, sizes 1/2/4/8 only,
//     WatchKind::Read is refused (x86 DRs cannot do read-only data
//     breakpoints — use ReadWrite), and a ReadWrite hit cannot
//     report access direction (Dr6 records which slot, not the
//     access type) so WatchHit.write reflects the armed kind.
//     EXCEPTION_SINGLE_STEP with Dr6.B0-B3 set maps to rc -5; the
//     watched access already completed (data breakpoints are traps,
//     not faults).
//     ARM64 honest limits (compile-verified only — UNTESTED on
//     hardware): max ARM64_MAX_WATCHPOINTS=2 slots per the SDK
//     (WinDbg documents "at most two" data breakpoints; LLDB
//     deliberately enables only slot 0 and a GDB RFC patch reports
//     the second slot never firing on tested hardware — both slots
//     are programmed here but slot-1 reliability is unverified),
//     sizes 1/2/4/8 only, and a watch may not straddle two 8-byte
//     aligned blocks ((addr&7)+size <= 8) since one DBGW slot's BAS
//     mask covers bytes inside a single block. WatchKind::Read IS
//     supported (DBGWCR LSC=01). A hit arrives as
//     EXCEPTION_BREAKPOINT (NOT single-step) with
//     ExceptionInformation[1] = faulting data address and [0] =
//     access-type flag; slot identity is recovered by address
//     matching (no Dr6-equivalent status register exists), so
//     overlapping watchpoints can each record a hit and
//     WatchHit.addr carries the exact data address. The [0] flag's
//     read/write encoding is inferred (0=read, nonzero=write) and
//     only consulted for ReadWrite watchpoints — untested.
//   * Breakpoints are software traps per arch: 0xCC int3 on x86,
//     `brk #0` (0xD4200000, 4 bytes) on ARM64. The hit restores the
//     original bytes, rewinds pc to the trap instruction (Exception-
//     Address on both arches), and re-arms after the restored
//     instruction single-steps.
//   * reset(entry,args) cannot re-prime a real process: it records
//     entry/args, clears breakpoints, sets pc=entry when entry!=0,
//     and loads args per ABI — rcx/rdx/r8/r9 (x86-64), pushed stack
//     args (WOW64), x0..x3 (ARM64).
//   * Symbols come from two lanes filled at open(): PE export-table
//     parsing for EVERY loaded module (always attempted — needs only
//     readable module files), plus dbghelp.dll PDB publics enumerated
//     per module when dbghelp loads and PDBs are reachable via
//     _NT_SYMBOL_PATH/default search. The module set is the Toolhelp32
//     snapshot at open() — DLLs loaded later are not covered.
//     Duplicate symbol names across modules resolve first-wins:
//     exports precede PDB publics and earlier-loaded modules precede
//     later ones (the exe is enumerated first). dbghelp is resolved
//     dynamically: its absence degrades to exports-only, never a
//     failed open. symbols() may legitimately be empty (e.g. a
//     PDB-less exe with no exports); Impl::symbolNote records why.
//   * The destructor detaches (DebugActiveProcessStop) — it never
//     kills the debuggee — after restoring all patched breakpoint
//     bytes. Removing the backend mid-run leaves the process running.
class Win32DebuggerBackend final : public IDebuggerBackend {
public:
    ~Win32DebuggerBackend() override;

    Win32DebuggerBackend(const Win32DebuggerBackend&) = delete;
    Win32DebuggerBackend& operator=(const Win32DebuggerBackend&) = delete;

    // Attach to pid, or launch params.exePath with params.cmdArgs.
    // On success the debuggee is stopped at a pending debug event
    // (initial system breakpoint for launches; a DebugBreakProcess
    // breakpoint for attaches) with `info` filled in. On failure no
    // debug session is left behind.
    static Result<std::unique_ptr<IDebuggerBackend>> open(
        const Win32OpenParams& params, Win32ImageInfo& info);

    // ---- IDebuggerBackend ----
    const char* name() const override { return "win32"; }
    // Guest arch detected at open(): "x86-64" (native), "x86-32"
    // (WOW64 32-bit guest), or "aarch64" (ARM64 host only).
    std::string archName() const override;
    // Real OS thread count (Toolhelp32 snapshot); 0 once the process
    // has exited.
    uint32_t threadCount() const override;
    // Hardware watchpoints on _WIN32: x86 DR0-DR3/DR7 (max 4 slots)
    // on x86 guests, ARM64 DBGWVR/DBGWCR CONTEXT debug registers
    // (max ARM64_MAX_WATCHPOINTS=2 slots, Windows 11+ SDK builds
    // only) on ARM64 guests — see the class notes for the honest
    // per-arch limits. False on ARM64 guests built against SDKs
    // lacking the debug-register context fields, and off-Windows.
    bool supportsWatchpoints() const override;
    bool supportsReverse() const override { return false; }
    // Call detection via prefix scan (E8 / FF /2) + return-address
    // breakpoint — see the class notes. False off-Windows.
    bool supportsStepOver() const override;
    // Return-address heuristic ([rsp]/[esp] on x86, LR on ARM64 — see
    // the class notes).
    bool supportsStepOut() const override { return true; }
    bool supportsBreakpoints() const override { return true; }


    const std::vector<GdbRegDesc>& regDesc() const override;
    bool regRead(int idx, uint8_t* out, size_t nbytes) const override;
    bool regWrite(int idx, const uint8_t* in, size_t nbytes) override;
    Addr pc() const override;
    void setPc(Addr pc) override;
    uint64_t steps() const override;
    bool readMem(Addr addr, uint32_t size, uint64_t& out) const override;
    bool writeMem(Addr addr, uint32_t size, uint64_t val) override;
    size_t regionCount() const override;
    Addr regionBase(size_t i) const override;
    uint64_t regionSize(size_t i) const override;
    bool regionWritable(size_t i) const override;

    void reset(Addr entry,
               const std::vector<uint64_t>& args) override;
    DebugRunResult stepN(uint64_t n) override;
    DebugRunResult run(uint64_t maxSteps) override;
    DebugRunResult stepOver() override;
    DebugRunResult stepOut() override;

    bool addBreakpoint(Addr addr) override;
    bool removeBreakpoint(Addr addr) override;
    void clearBreakpoints() override;
    std::vector<Addr> breakpoints() const override;
    Addr lastBreakpointHit() const override;

    bool addWatchpoint(Addr addr, uint32_t size,
                       WatchKind kind) override;
    void clearWatchpoints() override;
    void clearWatchHits() override;
    const std::deque<WatchHit>& watchHits() const override;

    bool rewind(uint64_t nSteps) override;
    bool rewindTo(Addr pc) override;
    bool tracing() const override { return false; }
    bool enableReverse(uint64_t capacity) override;

    const std::vector<std::pair<std::string, Addr>>&
    symbols() const override;
    Addr entry() const override;
    const std::vector<uint64_t>& args() const override;
    std::string lastError() const override;
    // Open-time symbol-load diagnostic ("" when clean or fully
    // loaded): e.g. "dbghelp.dll unavailable; export-table symbols
    // only" or a SymInitialize failure. Export symbols may still be
    // present when this is non-empty. Backend-specific — not part of
    // IDebuggerBackend.
    std::string symbolNote() const;

    // ---- backend-specific thread/stack extensions ----
    // (NOT part of IDebuggerBackend — same precedent as symbolNote().
    // The emu backend is single-threaded and has no unwind surface.)
    //
    // threads(): every thread of the debuggee (Toolhelp32 snapshot)
    // with pc/sp read via GetThreadContext/Wow64GetThreadContext.
    // The backend only ever returns to the caller while the debuggee
    // is frozen at a pending debug event — and debug-event suspension
    // is process-wide — so every thread is already suspended and NO
    // SuspendThread is needed or performed (suspending a thread that
    // merely did not produce the event would corrupt the suspend
    // count). Contexts are only fetched while an event is pending;
    // otherwise entries report contextOk=false with pc/sp = 0.
    std::vector<Win32ThreadInfo> threads() const;
    //
    // stackTrace(tid, maxFrames): call-stack unwind of one thread.
    // x86-64 guests on x64 hosts use dbghelp StackWalk64 with
    // function-table access served by .pdata
    // (IMAGE_RUNTIME_FUNCTION_ENTRY) tables parsed from each loaded
    // module's PE image at first use — NO dbghelp session, PDB, or
    // symbol server is required, so unwinding works even when the
    // symbol lane degraded to exports-only (or nothing). ARM64 guests
    // on ARM64 hosts use a frame-pointer (x29/x30) chain walk — a
    // heuristic, NOT .xdata packed-unwind decoding: leaf/FPO-compiled
    // functions lose frames (see win32dbg::arm64FpChain). `tid` == 0
    // selects the thread that produced the pending stop.
    //
    // Honest limits: WOW64 i386 guests and cross-host arch
    // combinations return {} (see unwindNote()). Leaf/dynamic frames
    // without unwind info may be missing or approximate; frames whose
    // pc cannot be read simply end the walk. Only meaningful at a
    // stop (the backend's normal state between public calls).
    // `maxFrames` 0 = default 64, hard cap 256.
    std::vector<Win32StackFrame> stackTrace(uint32_t tid = 0,
                                            size_t maxFrames = 0) const;
    // Diagnostic for the most recent threads()/stackTrace() call (""
    // when clean): e.g. "stackTrace: only x86-64 guests unwind",
    // "dbghelp.dll StackWalk64 unavailable", "thread N has no
    // readable context". Cleared at the start of each call.
    std::string unwindNote() const;

private:
    Win32DebuggerBackend();  // allocates Impl; use open()
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// ---- Linux ptrace backend ----

// Options for PtraceDebuggerBackend::attach/launch — same selection
// rule as Win32OpenParams: exactly one of pid / exePath.
struct PtraceOpenParams {
    uint32_t pid = 0;                  // attach target (0 = launch)
    std::string exePath;               // launch target ("" = attach)
    std::vector<std::string> cmdArgs;  // extra command-line arguments
};

// What open learned about the debuggee (same fields as
// Win32ImageInfo).
struct PtraceImageInfo {
    uint32_t pid = 0;
    std::string exePath;      // launched path or attached image path
    uint64_t imageBase = 0;   // main executable's lowest map base
    Addr entry = 0;           // ELF entry point VA (0 on attach)
};

// One traced thread as reported by PtraceDebuggerBackend::threads().
// The backend follows clone/fork/vfork children (PTRACE_O_TRACECLONE|
// TRACEFORK|TRACEVFORK), so this list holds the leader tid plus every
// auto-attached child discovered so far — NOT every OS thread (see
// the class notes: only tids created after open() are followed).
// fork/vfork children have their own mm: they are not debuggable
// through readMem/writeMem/registers/breakpoints, but their memory
// IS readable read-only via PtraceDebuggerBackend::readMemTid.
struct PtraceThreadInfo {
    uint32_t tid = 0;
    // Thread-group id (tgid) of this tid, read from
    // /proc/<tid>/status at discovery: == the leader's pid for
    // threads of the main process, == the child's own pid for
    // fork/vfork children (separate thread groups). 0 when unknown.
    uint32_t tgid = 0;
    uint64_t pc = 0;
    uint64_t sp = 0;
    // True only when the tid was ptrace-stopped and its registers
    // could be read at call time. With the default group-stop, all
    // traced tids are normally stopped at a reported stop
    // (contextOk=true); running tids (mid-resume, or missed by the
    // bounded halt) report contextOk=false with pc/sp=0 — the
    // backend never blocks in waitpid from threads().
    bool contextOk = false;
    // True for the leader tid — the thread that stepN/run/stepOver/
    // stepOut/breakpoints/watchpoints act on.
    bool isCurrent = true;
};

// One stack frame from PtraceDebuggerBackend::stackTrace(). Same
// field layout as Win32StackFrame; produced by a frame-pointer chain
// walk (x86-64 rbp / aarch64 x29), not a full unwinder — frames whose
// function omits the frame pointer simply end the walk.
struct PtraceStackFrame {
    uint64_t pc = 0;
    uint64_t sp = 0;
    uint64_t fp = 0;
    uint64_t moduleBase = 0;
    std::string module;
    std::string function;
    uint64_t functionAddr = 0;
    uint64_t offset = 0;
};

// Symbol/bias state tracked for ONE traced process image — the
// result of PtraceDebuggerBackend::procImage(). The leader's thread
// group reports the same table symbols()/entry()/symbolNote() expose;
// each fork/vfork child's own thread group reports the image loaded
// for ITS /proc/<tid>/exe at its last PTRACE_EVENT_EXEC (or the
// image it inherited from its forker when it has not exec'd).
struct PtraceProcImage {
    uint32_t tgid = 0;        // thread-group id this state belongs to
    bool isLeader = false;    // true for the leader's thread group
    uint64_t imageBase = 0;   // lowest exe map start (0 unknown)
    uint64_t loadBias = 0;    // VA bias applied to ELF symbol values
    Addr entry = 0;           // ELF entry VA of the current image
    std::vector<std::pair<std::string, Addr>> symbols;
    std::string symbolNote;   // same degrade policy as symbolNote()
    // True when the reported state was INHERITED from another traced
    // process (a fork/vfork child that has not exec'd, or whose
    // forker's image it still shares). inherited + stale generation
    // yields empty symbols + an explanatory symbolNote — the pre-exec
    // image's symbols are gone once the leader re-execs.
    bool inherited = false;
};

// PtraceDebuggerBackend — debugs REAL Linux processes through
// ptrace(2)/process_vm_readv/writev (PTRACE_TRACEME launch or
// PTRACE_ATTACH, PTRACE_SINGLESTEP/CONT, PTRACE_GETREGS/SETREGS +
// NT_PRSTATUS regsets, PTRACE_PEEK/POKEDATA for breakpoint patching,
// /proc/<pid>/maps for regions and /proc/<pid>/task for thread count).
// Implemented in src/ptrace_debugger.cpp (__linux__-guarded; open()
// fails cleanly elsewhere). Guests: same-arch ELF64 only — x86-64 on
// x86-64 hosts, aarch64 on aarch64 hosts. ELF32 guests, cross-arch
// guests, and non-ELF attach targets are refused honestly at open().
//
// Contract mapping & honest limits:
//   * Bounded multi-tracee scope: the backend sets
//     PTRACE_O_TRACEEXEC|PTRACE_O_TRACECLONE|PTRACE_O_TRACEFORK|
//     PTRACE_O_TRACEVFORK|PTRACE_O_EXITKILL, so clone/fork/vfork
//     children are auto-attached and tracked (Impl::tids, surfaced
//     via threads()). GROUP-STOP is the DEFAULT event handling:
//     whenever the LEADER produces a reportable stop (breakpoint
//     hit, surfaced signal, completed step, foreign SIGTRAP — NOT
//     process exit), every other traced tid is SIGSTOPped via tkill
//     and its pending stop parked for lazy classification, so at a
//     reported stop ALL traced tids are normally ptrace-stopped and
//     inspectable (threads() contextOk=true, readMemTid works).
//     The next run/stepN/stepOver/stepOut resumes every tid: the
//     parked stops are replayed through the normal worker-stop
//     classification (breakpoint restore/rewind/step/re-arm per
//     tid, signal forwarding — job-control stop signals on workers
//     suppressed, documented — and SIGTRAP classification:
//     breakpoint hits on clone threads are restored/rewound on that
//     tid and re-armed after a per-tid single-step, foreign SIGTRAPs
//     forwarded). tkill (not tgkill) is used so UNTRACED
//     pre-existing threads of an attached process are never
//     stranded stopped. Honest limits: the halt is best-effort and
//     bounded (adaptive quiet-drain cap with re-signals, ~sub-second
//     worst case) — tids in uninterruptible
//     sleep may keep running and report contextOk=false; parked
//     stops are classified lazily, so a worker tid frozen on an
//     unclassified breakpoint hit is rewound at detach; and
//     single-tracee sessions skip the halt entirely (identical to
//     the old run-free behavior). haltAll() exposes the same group
//     stop explicitly. Only the LEADER tid (the launching/attached
//     thread) produces DebugRunResults; step/run/breakpoints/
//     watchpoints act on it. Breakpoints/memory/registers apply to
//     the leader's address space: clone threads share it (so armed
//     int3/brk patches DO fire in workers and are handled),
//     fork/vfork children do NOT (they are listed; their memory is
//     readable read-only via readMemTid(), nothing else applies —
//     they ARE group-stopped too while halted). DR watchpoints are
//     the exception: debug registers are per-thread, so the watch
//     set IS armed on every traced tid (see the watchpoint notes
//     below) — including fork children, where the watched VA can
//     alias a different mapping in the child's mm (documented).
//     threadCount() reports the leader thread group's OS count
//     (/proc/<pid>/task) and excludes fork/vfork children.
//   * Breakpoints are REAL trap patching: int3 (0xCC) on x86-64,
//     `brk #0` (0xD4200000) on aarch64, written via
//     process_vm_writev/PTRACE_POKEDATA (FOLL_FORCE-equivalent —
//     read-only text pages patch fine). Hit handling restores the
//     original bytes, rewinds pc, and re-arms after the restored
//     instruction single-steps — the same dance as the Win32 backend.
//   * stepN() is a real PTRACE_SINGLESTEP per instruction;
//     steps() counts completed steps. run() free-continues until a
//     breakpoint/watchpoint/exit/foreign-stop — instruction counting
//     is not observable, so maxSteps is accepted but NOT enforceable
//     (same documented limit as the Win32 backend).
//   * Signals: non-SIGTRAP stops are FORWARDED to the tracee inline
//     during run() (first-chance semantics — an unhandled fatal
//     signal ends in process exit, reported rc 1); during stepN()
//     they surface as rc -1 and the pending signal is delivered on
//     the next resume. SIGTRAP that is neither ours nor a ptrace
//     event surfaces as rc -3 (the exception bucket).
//   * stepOver() mirrors the Win32 backend: minimal call decode (x86
//     E8 / FF /2 prefix scan; aarch64 BL/BLR), one step of the call,
//     then a one-shot breakpoint at the return address ([rsp] on
//     x86-64, x30/LR on aarch64) and a free-run. User breakpoints
//     inside the call are stepped over, not surfaced (emu parity).
//   * stepOut() uses the return-address heuristic: [rsp] on x86-64,
//     x30 on aarch64 — same class as the Win32/emu backends.
//   * Watchpoints are x86-64 ONLY via the debug registers
//     (DR0-DR3/DR7 through PTRACE_POKEUSER u_debugreg[], DR6 hit
//     bits): max 4 slots, sizes 1/2/4/8, WatchKind::Read refused
//     (x86 DRs cannot express read-only), WatchHit.write reflects
//     the armed kind (DR6 does not record access direction). On
//     aarch64 guests supportsWatchpoints() is honestly false —
//     Linux exposes no user debug registers through ptrace there.
//     Debug registers are per-thread, so the watch set is programmed
//     into EVERY traced tid's user debug area (PTRACE_POKEUSER
//     u_debugreg[]) — at addWatchpoint/clearWatchpoints time for all
//     known tids, lazily at each tid's next stop for tids discovered
//     later or missed while running (ensureDrsArmed), and re-armed
//     after that tid's exec events (the kernel discards DRs across
//     execve). A DR hit on the LEADER surfaces as a WatchHit stop
//     (rc -5) immediately; a hit on a NON-LEADER tid cannot stop
//     the session by itself (the leader was never ptrace-stopped by
//     another tid's trap and keeps running), so it is recorded in
//     watchHits() with the hitting tid's pc and the NEXT leader
//     reportable stop returns WatchHit instead of its natural kind
//     — worker hits surface once, at the next leader stop.
//     Honest limits: watch addresses are raw VAs, so a
//     fork/vfork child's hit is address-true but mm-ambiguous (the
//     same VA may map unrelated memory in the child's mm — clone
//     threads share the leader's mm and are precise); a tid that is
//     running when addWatchpoint executes cannot be poked and is
//     armed at its next stop, so accesses in that window are missed;
//     and hits on tids whose SIGTRAP is consumed by breakpoint
//     re-arm bookkeeping still record into watchHits() but surface
//     only after the bookkeeping completes.
//   * reset(entry,args) cannot re-prime a real process image: it
//     records entry/args, clears breakpoints, sets pc=entry when
//     entry!=0, and loads args per the host ABI — SysV rdi/rsi/rdx/
//     rcx/r8/r9 on x86-64, x0..x7 on aarch64.
//   * Symbols come from the main executable's ELF at open()
//     (BinaryImage::loadElf64: .symtab/.dynsym -> symbols+exports),
//     rebased by the /proc/<pid>/maps load bias so PIE executables
//     resolve correctly. Stripped/unloadable images degrade to empty
//     symbols + symbolNote(), never a failed open. On ANY traced
//     tid's PTRACE_EVENT_EXEC the image is re-identified via
//     /proc/<tid>/exe and symbols/loadBias/entry are reloaded for
//     the NEW image — the leader's exec updates the state
//     symbols()/entry() report, while a fork/vfork child's exec
//     updates ITS OWN per-process image state (see procImage()
//     below); the leader's table is never touched by a child's
//     exec. A fork/vfork child that has not exec'd reports the
//     image it inherited from its forker. Shared-library
//     symbols are NOT loaded (documented).
//   * stackTrace() is a frame-pointer chain walk only (x86-64 rbp,
//     aarch64 x29) with module/symbol naming from the exe's ELF —
//     no DWARF CFI unwinder; leaf frames compiled -fomit-frame-pointer
//     end the walk. threads()/stackTrace() are backend-specific
//     extensions, not part of IDebuggerBackend (same precedent as
//     Win32DebuggerBackend::threads/stackTrace).
//   * The destructor restores all patched breakpoint bytes and
//     PTRACE_DETACHes — it never kills the tracee (PTRACE_O_EXITKILL
//     covers debugger death). Removing the backend mid-run leaves
//     the process running.
class PtraceDebuggerBackend final : public IDebuggerBackend {
public:
    ~PtraceDebuggerBackend() override;

    PtraceDebuggerBackend(const PtraceDebuggerBackend&) = delete;
    PtraceDebuggerBackend& operator=(const PtraceDebuggerBackend&) = delete;

    // Attach to params.pid, or launch params.exePath with
    // params.cmdArgs. On success the tracee is stopped (initial
    // exec SIGTRAP for launches; the attach SIGSTOP for attaches)
    // with `info` filled in. On failure no trace session is left
    // behind (launched children are killed).
    static Result<std::unique_ptr<IDebuggerBackend>> open(
        const PtraceOpenParams& params, PtraceImageInfo& info);

    // ---- IDebuggerBackend ----
    const char* name() const override { return "ptrace"; }
    // Guest arch = host arch: "x86-64" or "aarch64".
    std::string archName() const override;
    // Real OS thread count of the leader's thread group via
    // /proc/<pid>/task; 0 once dead. NOTE: counts threads, not
    // traced tids — fork/vfork children (also traced, listed by
    // threads()) are excluded. See the class notes.
    uint32_t threadCount() const override;
    // x86-64 debug registers only; false on aarch64/off-Linux.
    bool supportsWatchpoints() const override;
    bool supportsReverse() const override { return false; }
    bool supportsStepOver() const override;
    // [rsp] (x86-64) / x30 (aarch64) return-address heuristic.
    bool supportsStepOut() const override { return true; }
    bool supportsBreakpoints() const override { return true; }

    const std::vector<GdbRegDesc>& regDesc() const override;
    bool regRead(int idx, uint8_t* out, size_t nbytes) const override;
    bool regWrite(int idx, const uint8_t* in, size_t nbytes) override;
    Addr pc() const override;
    void setPc(Addr pc) override;
    uint64_t steps() const override;
    bool readMem(Addr addr, uint32_t size, uint64_t& out) const override;
    bool writeMem(Addr addr, uint32_t size, uint64_t val) override;
    size_t regionCount() const override;
    Addr regionBase(size_t i) const override;
    uint64_t regionSize(size_t i) const override;
    bool regionWritable(size_t i) const override;

    void reset(Addr entry,
               const std::vector<uint64_t>& args) override;
    DebugRunResult stepN(uint64_t n) override;
    DebugRunResult run(uint64_t maxSteps) override;
    DebugRunResult stepOver() override;
    DebugRunResult stepOut() override;

    bool addBreakpoint(Addr addr) override;
    bool removeBreakpoint(Addr addr) override;
    void clearBreakpoints() override;
    std::vector<Addr> breakpoints() const override;
    Addr lastBreakpointHit() const override;

    bool addWatchpoint(Addr addr, uint32_t size,
                       WatchKind kind) override;
    void clearWatchpoints() override;
    void clearWatchHits() override;
    const std::deque<WatchHit>& watchHits() const override;

    bool rewind(uint64_t nSteps) override;
    bool rewindTo(Addr pc) override;
    bool tracing() const override { return false; }
    bool enableReverse(uint64_t capacity) override;

    const std::vector<std::pair<std::string, Addr>>&
    symbols() const override;
    Addr entry() const override;
    const std::vector<uint64_t>& args() const override;
    std::string lastError() const override;
    // Open-time symbol-load diagnostic ("" when clean or fully
    // loaded) — same precedent as Win32DebuggerBackend::symbolNote.
    std::string symbolNote() const;

    // ---- backend-specific thread/stack extensions ----
    // (NOT part of IDebuggerBackend — Win32DebuggerBackend precedent.)
    // threads(): every KNOWN traced tid — the leader (isCurrent,
    // tid == the attached/launched tid) plus clone/fork/vfork
    // children discovered since open(), leader first. pc/sp are
    // read via PTRACE_GETREGS/GETREGSET only for tids that are
    // ptrace-stopped at call time — with the default group-stop
    // that is normally ALL of them at a reported stop; running
    // tids report contextOk=false. Only tids created AFTER open()
    // are followed: pre-existing threads of an attached process
    // are not traced and not listed.
    std::vector<PtraceThreadInfo> threads() const;
    // stackTrace(tid, maxFrames): frame-pointer walk of the LEADER
    // thread (`tid` is accepted for RPC compatibility; only the
    // leader's register file/memory is used — worker tids are
    // ignored). Only meaningful at a stop, which is the backend's
    // normal state between calls.
    std::vector<PtraceStackFrame> stackTrace(uint32_t tid = 0,
                                             size_t maxFrames = 0) const;
    // Diagnostic for the most recent stackTrace() call ("" when
    // clean) — same precedent as Win32DebuggerBackend::unwindNote.
    std::string unwindNote() const;

    // readMemTid(tid, addr, size, out): READ-ONLY guest-memory read
    // of a SPECIFIC traced tid's address space — the only accessor
    // that reaches fork/vfork children (separate mm; the leader's
    // readMem/writeMem do NOT apply to them). `tid` must be a known
    // traced tid (threads()): the leader works too (same result as
    // readMem), clone threads share the leader's mm. `size` is
    // 1..8 bytes, little-endian into `out` — same encoding as
    // readMem. Writes to non-leader tracees are UNSUPPORTED:
    // writeMem always targets the leader. Returns false for
    // unknown/dead tids, bad sizes, or unreadable addresses.
    bool readMemTid(uint32_t tid, Addr addr, uint32_t size,
                    uint64_t& out) const;

    // procImage(tid, out): fills `out` with the symbol/bias state of
    // the process (thread group) that owns `tid` — the only accessor
    // that exposes a fork/vfork child's OWN image. The leader tid (or
    // any clone thread, same tgid) reports the same table symbols()
    // exposes (isLeader=true). A fork/vfork child reports the image
    // loaded for its /proc/<tid>/exe at its last PTRACE_EVENT_EXEC —
    // previously child execs left the backend with no symbol state
    // at all. Before the child's first exec it reports the image
    // INHERITED from its forker (inherited=true; while that image
    // still matches the leader's, `symbols` is the leader's table —
    // a fork copies the mm so the addresses are identical). Once the
    // leader re-execs after the fork, an un-exec'd child's real image
    // is the OLD one whose symbols are gone: inherited=true with
    // empty symbols + an explanatory symbolNote (honest, never a
    // crash). Returns false for unknown/dead tids or unreadable
    // /proc state — check lastError()/symbolNote for detail.
    // Backend-specific extension, same precedent as readMemTid().
    bool procImage(uint32_t tid, PtraceProcImage& out) const;

    // haltAll(): explicit group stop — SIGSTOPs every non-leader
    // traced tid (tkill, per-thread) and parks their pending stops
    // for lazy classification on the next run/step call, leaving
    // them ptrace-stopped and inspectable via threads()/readMemTid.
    // This is normally unnecessary: waitForStop already invokes the
    // same halt automatically on every reportable leader stop when
    // the session has more than one traced tid (the default
    // group-stop mode documented in the class notes). No-op for
    // single-tracee sessions and off-Linux. Bounded (adaptive
    // quiet-drain cap with re-signals): tids that cannot stop in
    // time keep running and honestly report contextOk=false.
    void haltAll();

private:
    PtraceDebuggerBackend();  // allocates Impl; use open()
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// ---- win32dbg: pure helpers exposed for unit tests -----------------------
// Platform-free pieces of src/win32_debugger.cpp's unwind support,
// factored out so tests can exercise them on synthetic data without a
// debug session. Not part of IDebuggerBackend; signatures may change.
namespace win32dbg {

// One frame from arm64FpChain(). `pc` is the live Pc for frame 0 and
// the caller's return address (saved x30/LR, pointing just past the
// `bl`) for deeper frames; `sp`/`fp` are that frame's stack/frame
// pointer values (sp is exact for frame 0, fp+16 approximation for
// deeper frames).
struct Arm64FpFrame {
    uint64_t pc = 0;
    uint64_t sp = 0;
    uint64_t fp = 0;
};

// AArch64 frame-pointer-chain unwind (x29/x30 convention): each frame
// record is [x29+0] = caller x29, [x29+8] = saved x30 (return address
// into the caller). `read(addr, buf, n)` must return true only when
// all n bytes were read. The walk stops when fp is 0, a record read
// fails, the saved LR is 0/misaligned, or the chain stops growing
// upward (callers sit at higher addresses on the descending stack;
// non-increasing or misaligned values mean the chain is corrupt or
// the function kept no frame pointer). maxFrames 0 = 64, hard cap 256.
//
// Honest limits: this is the best-effort fallback, NOT a real
// unwinder — AArch64 PE images carry unwind data in .xdata packed
// UNWIND_INFO codes (different format from x64 .pdata) which this does
// not parse, so leaf functions and FPO-compiled code (common on
// ARM64, where x29 is not guaranteed) silently lose frames. Frames
// are still emitted while the chain holds.
template <typename ReadMem>
std::vector<Arm64FpFrame> arm64FpChain(uint64_t pc, uint64_t sp,
                                       uint64_t fp, size_t maxFrames,
                                       ReadMem&& read) {
    std::vector<Arm64FpFrame> out;
    if (pc == 0) return out;
    if (maxFrames == 0) maxFrames = 64;
    if (maxFrames > 256) maxFrames = 256;
    out.push_back({pc, sp, fp});
    uint64_t curFp = fp;
    while (out.size() < maxFrames && curFp != 0) {
        uint64_t rec[2] = {};
        if (!read(curFp, rec, sizeof(rec))) break;
        const uint64_t nextFp = rec[0];
        const uint64_t retPc = rec[1];
        // Saved LR must be a plausible code address (4-aligned, nonzero)
        // or there is no caller frame to emit. nextFp == 0 is the
        // legitimate chain terminator — the record still yields the
        // outermost frame's pc; a NONZERO nextFp must be higher than
        // curFp (callers sit above on the descending stack) and at
        // least 8-aligned, else the chain is corrupt.
        if (retPc == 0 || (retPc & 3) != 0) break;
        if (nextFp != 0 && (nextFp <= curFp || (nextFp & 7) != 0))
            break;
        // The caller's sp at the `bl` is the callee frame's top + 16
        // (the stp x29,x30,[sp,#-16]! prologue makes fp == sp there).
        out.push_back({retPc, curFp + 16, nextFp});
        curFp = nextFp;
    }
    return out;
}

// ---- ARM64 .pdata/.xdata packed-unwind support --------------------------
//
// Real AArch64 PE unwind, mirroring what RtlLookupFunctionEntry +
// RtlVirtualUnwind do on Windows ARM64. Unlike x64 (12-byte
// RUNTIME_FUNCTION + UNWIND_INFO with fixed 2-byte codes), ARM64 PEs
// carry 8-byte .pdata records whose second word is either an .xdata
// RVA, packed canonical-unwind data, or a link to a parent record.
// .xdata holds a variable-length header plus a byte array of 1-4 byte
// unwind codes (MSDN "Arm64 exception handling" / Windows SDK
// winnt.h). Everything below is pure header-only code operating on
// caller-supplied bytes/memory so tests can drive it with synthetic
// records — the Win32 backend feeds it ReadProcessMemory.
//
// Coverage (honest): the common MSVC/clang prologue vocabulary is
// interpreted — stack allocations (alloc_s/m/l), pre-index register
// saves (save_*_x), post-index saves, fp/lr pair saves, lr-pair
// saves, set_fp/add_fp, nop, end/end_c chaining markers, pac_sign_lr,
// and the Win11 save_any_* forms (including x29/x30 hits and their
// sp effects). SVE allocs (alloc_z) and the custom-stack opcodes
// (MSFT_OP_*) bail out; the driver then degrades to the x29/x30
// frame-pointer walk for that frame.

// One 8-byte ARM64 .pdata record: {beginRva, unwindData}.
// unwindData low 2 bits select the kind; the upper 30 bits are the
// .xdata RVA (kind 0), packed fields (kind 1/2), or parent .pdata
// record RVA (kind 3 link).
struct Arm64PdataRec {
    uint32_t beginRva = 0;
    uint32_t unwindData = 0;
    uint32_t recRva = 0;   // RVA of this record inside .pdata (links)
};

enum class Arm64PdataKind : uint8_t {
    kXdata = 0,          // unwindData & ~3 -> .xdata record RVA
    kPacked = 1,         // canonical prolog+epilog, no .xdata
    kPackedFragment = 2, // canonical, no prolog/epilog in this range
    kLink = 3,           // unwindData & ~3 -> parent .pdata record RVA
    kBad = 4,
};

inline Arm64PdataKind arm64PdataKind(uint32_t unwindData) {
    switch (unwindData & 3u) {
        case 0: return Arm64PdataKind::kXdata;
        case 1: return Arm64PdataKind::kPacked;
        case 2: return Arm64PdataKind::kPackedFragment;
        case 3: return Arm64PdataKind::kLink;
    }
    return Arm64PdataKind::kBad;
}

// .xdata RVA for kind-0 records; parent-record RVA for kind-3 links.
inline uint32_t arm64PdataAuxRva(uint32_t unwindData) {
    return unwindData & ~3u;
}

// Decoded fields of a packed-unwind second word (kind 1/2).
// Bit layout (verified against LLVM RuntimeFunctionARM64 and the MS
// doc's worked example 0x416101ed):
//   [1:0] flag, [12:2] FunctionLength/4, [20:13] RegF, [19:16] RegI,
//   [20] H, [22:21] CR, [31:23] FrameSize/16.
struct Arm64PackedUnwind {
    uint32_t funcLenBytes = 0;    // FunctionLength field * 4
    uint32_t frameSizeBytes = 0;  // FrameSize field * 16
    uint32_t cr = 0;              // 0 unchained, 1 +lr saved,
                                 // 2 chained+pacibsp, 3 chained
    uint32_t regI = 0;            // saved int regs x19..x(19+regI-1)
    uint32_t regF = 0;            // saved fp regs d8..d(8+regF)
    bool homesParams = false;     // H: x0-x7 homed in frame
    // Derived canonical-layout quantities (bytes):
    uint32_t intsz = 0, fpsz = 0, savsz = 0, locsz = 0;
    uint32_t prologInstrs = 0;    // canonical prolog instruction count
};

inline Arm64PackedUnwind arm64DecodePackedUnwind(uint32_t ud) {
    Arm64PackedUnwind p;
    p.funcLenBytes = ((ud >> 2) & 0x7ffu) << 2;
    p.frameSizeBytes = ((ud >> 23) & 0x1ffu) << 4;
    p.cr = (ud >> 21) & 3u;
    p.homesParams = ((ud >> 20) & 1u) != 0;
    p.regI = (ud >> 16) & 0xfu;
    p.regF = (ud >> 13) & 7u;
    p.intsz = p.regI * 8 + (p.cr == 1 ? 8 : 0);
    p.fpsz = p.regF != 0 ? p.regF * 8 + 8 : 0;
    p.savsz = (p.intsz + p.fpsz + (p.homesParams ? 64u : 0u) + 15u) &
              ~15u;
    p.locsz = p.frameSizeBytes > p.savsz
                  ? p.frameSizeBytes - p.savsz
                  : 0;
    // Canonical prolog instruction count (MS doc step table):
    //   pacibsp (CR==2) + int-reg saves + lr save + fp-reg saves +
    //   home params + final alloc/fp-setup sequence.
    uint32_t n = 0;
    if (p.cr == 2) n += 1;  // pacibsp
    if (p.regI != 0) n += p.regI / 2 + p.regI % 2;
    // CR==1 saves lr; when RegI is odd it merges into the last int
    // pair save (one instruction does both) -> no extra instruction.
    if (p.cr == 1 && (p.regI % 2) == 0) n += 1;
    if (p.regF != 0) n += (p.regF + 1) / 2 + (p.regF + 1) % 2;
    if (p.homesParams) n += 4;
    const bool chained = p.cr >= 2;
    if (chained) {
        if (p.locsz <= 512) n += 2;        // stp <x29,lr>! + mov fp,sp
        else if (p.locsz <= 4080) n += 3;  // sub + stp + add fp,sp
        else n += 4;                       // two subs + stp + add
    } else {
        n += p.locsz <= 4080 ? 1 : 2;      // sub sp allocations
    }
    p.prologInstrs = n;
    return p;
}

// Parsed .xdata (ExceptionDataRecord) header + epilog scopes.
// ARM64 layout (LLVM ExceptionDataRecord, isAArch64=true):
//   w0[17:0]  FunctionLength (bytes = field << 2)
//   w0[19:18] Vers (must be 0), w0[20] X, w0[21] E,
//   w0[26:22] EpilogueCount (or single-epilog code index when E=1),
//   w0[31:27] CodeWords (32-bit words of unwind codes)
//   HeaderWords = (w0 & 0xffc00000) ? 1 : 2 (extension word w1 holds
//   EpilogueCount[15:0] / CodeWords[23:16] when both small fields are 0)
//   then EpilogueCount scope words (skipped when E=1), then
//   CodeWords*4 bytes of unwind codes, then optional handler RVA.
struct Arm64XdataInfo {
    bool ok = false;
    uint32_t funcLenBytes = 0;
    bool singleEpilog = false;   // E flag
    bool hasExceptionData = false;
    uint32_t epilogCount = 0;    // scope count, or code index if E
    uint32_t codeWords = 0;
    uint32_t headerWords = 0;    // 1 or 2
    uint32_t recordBytes = 0;    // total .xdata record size estimate
    uint32_t codesOff = 0;       // byte offset of code array in record
    uint32_t codesLen = 0;       // codeWords * 4
    // Epilog scopes (only when !singleEpilog): parallel arrays.
    // startInstr = offset field (already in instruction units, /4);
    // codeIdx = byte index into the unwind-code array.
    std::vector<uint32_t> epiStartInstr;
    std::vector<uint32_t> epiCodeIdx;
};

// Total .xdata record size from its first 8 bytes (headerWords is
// 1 or 2 words; the second word is only present for extended
// headers). Returns 0 on a malformed header. Does NOT include any
// variable-length exception-handler data that may follow.
inline uint32_t arm64XdataSize(const uint8_t* hdr8) {
    if (!hdr8) return 0;
    uint32_t w0 = 0;
    std::memcpy(&w0, hdr8, 4);
    const uint32_t funcLenField = w0 & 0x3ffffu;
    const uint32_t vers = (w0 >> 18) & 3u;
    if (vers != 0) return 0;
    const bool singleEpilog = ((w0 >> 21) & 1u) != 0;
    const bool hasExc = ((w0 >> 20) & 1u) != 0;
    uint32_t headerWords, epiCount, codeWords;
    if ((w0 & 0xffc00000u) != 0) {
        headerWords = 1;
        epiCount = (w0 >> 22) & 0x1fu;
        codeWords = (w0 >> 27) & 0x1fu;
    } else {
        headerWords = 2;
        uint32_t w1 = 0;
        std::memcpy(&w1, hdr8 + 4, 4);
        epiCount = w1 & 0xffffu;
        codeWords = (w1 >> 16) & 0xffu;
    }
    // Sanity caps: epilog count and code words are small by design;
    // huge values mean a corrupt record.
    if (epiCount > 4096 || codeWords > 1024) return 0;
    uint32_t words = headerWords + (singleEpilog ? 0 : epiCount) +
                     codeWords + (hasExc ? 1 : 0);
    (void)funcLenField;
    return words * 4;
}

// Full .xdata parse. `rec` must point at recordBytes >= arm64XdataSize
// bytes (caller reads them via ReadProcessMemory or a synthetic
// buffer). Fills header fields, epilog scope arrays, and the code
// array location. Returns false on malformed input.
inline bool arm64ParseXdata(const uint8_t* rec, uint32_t recBytes,
                            Arm64XdataInfo& out) {
    out = Arm64XdataInfo{};
    if (!rec || recBytes < 4) return false;
    uint32_t w0 = 0;
    std::memcpy(&w0, rec, 4);
    const uint32_t vers = (w0 >> 18) & 3u;
    if (vers != 0) return false;
    out.funcLenBytes = (w0 & 0x3ffffu) << 2;
    out.hasExceptionData = ((w0 >> 20) & 1u) != 0;
    out.singleEpilog = ((w0 >> 21) & 1u) != 0;
    if ((w0 & 0xffc00000u) != 0) {
        out.headerWords = 1;
        out.epilogCount = (w0 >> 22) & 0x1fu;
        out.codeWords = (w0 >> 27) & 0x1fu;
    } else {
        if (recBytes < 8) return false;  // extension word required
        out.headerWords = 2;
        uint32_t w1 = 0;
        std::memcpy(&w1, rec + 4, 4);
        out.epilogCount = w1 & 0xffffu;
        out.codeWords = (w1 >> 16) & 0xffu;
    }
    if (out.epilogCount > 4096 || out.codeWords > 1024) return false;
    const uint32_t scopeBytes =
        out.singleEpilog ? 0 : out.epilogCount * 4;
    out.codesOff = out.headerWords * 4 + scopeBytes;
    if (out.codesOff > recBytes) return false;
    out.codesLen = out.codeWords * 4;
    const uint32_t avail = recBytes - out.codesOff;
    if (out.codesLen > avail) out.codesLen = avail;  // truncated tail
    out.recordBytes = out.codesOff + out.codeWords * 4 +
                      (out.hasExceptionData ? 4 : 0);
    out.epiStartInstr.reserve(out.epilogCount);
    out.epiCodeIdx.reserve(out.epilogCount);
    if (!out.singleEpilog) {
        const uint8_t* sc = rec + out.headerWords * 4;
        for (uint32_t i = 0; i < out.epilogCount; ++i) {
            if (out.headerWords * 4 + i * 4 + 4 > recBytes) break;
            uint32_t es = 0;
            std::memcpy(&es, sc + i * 4, 4);
            // ARM64 scope: [31:22] EpilogueStartIndex (10b),
            //            [21:18] Res (4b), [17:0] StartOffset/4.
            out.epiStartInstr.push_back(es & 0x3ffffu);
            out.epiCodeIdx.push_back((es & 0xffc00000u) >> 22);
        }
    }
    out.ok = true;
    return true;
}

// ---- unwind-code stream -------------------------------------------------
//
// Decoded view of the .xdata code byte array. Each code is 1-4 bytes;
// the first byte alone determines length and operation class. Codes
// are stored in UNDO order (reverse prolog order); `End`/`EndC` are
// sequence markers, not instructions.

enum class A64Op : uint8_t {
    Alloc,        // u0 = bytes to add back to sp (alloc_s/m/l undone)
    AllocZ,       // SVE vector-length alloc — unsupported
    SaveFplr,     // u0 = Z; <x29,x30> pair at [sp + Z*8]
    SaveFplrX,    // u0 = Z; pair at [sp], then sp += (Z+1)*8
    SaveLrPair,   // u0 = Z; lr at [sp + Z*8 + 8]
    SaveAny,      // u0=reg, u1=class(0=x,1=d,2=q,3=sve),
                  // u2=flags(bit0 pair, bit1 neg-preindex), u3=offset units
    SpUndo,       // u0 = bytes to add back to sp (pre-index saves)
    SetFp,        // mov x29,sp — marks fp write, no stack effect
    AddFp,        // add x29,sp,#imm*8 — marks fp write
    Nop,
    End,          // end of unwind-code sequence
    EndC,         // end of chained scope; phantom (parent) ops follow
    PacSignLr,    // pacibsp signed the return address
    Consume,      // decoded, stack-neutral, no fp/lr effect
    Unknown,      // reserved/custom opcode — unwind must bail
};

struct Arm64UnwindOp {
    A64Op op = A64Op::Unknown;
    uint32_t u0 = 0, u1 = 0, u2 = 0, u3 = 0;
    uint32_t byteOff = 0;   // offset within the code array
};

struct Arm64OpStream {
    std::vector<Arm64UnwindOp> ops;
    bool truncated = false;  // ran out of bytes mid-code
    bool unknown = false;    // hit a reserved/custom opcode
};

// Decode the whole code array (len bytes, already word-padded by the
// format). Stops at buffer end; marks truncated/unknown honestly.
inline Arm64OpStream arm64DecodeOps(const uint8_t* codes, size_t len) {
    Arm64OpStream out;
    size_t i = 0;
    while (i < len) {
        const uint8_t b0 = codes[i];
        const size_t off = i;
        Arm64UnwindOp op;
        op.byteOff = static_cast<uint32_t>(off);
        auto need = [&](size_t n) -> bool {
            if (i + n > len) { out.truncated = true; return false; }
            return true;
        };
        auto b = [&](size_t k) -> uint32_t { return codes[i + k]; };
        if (b0 <= 0x1f) {                    // alloc_s
            op.op = A64Op::Alloc; op.u0 = (b0 & 0x1f) * 16; i += 1;
        } else if (b0 <= 0x3f) {             // save_r19r20_x
            op.op = A64Op::SpUndo; op.u0 = (b0 & 0x1f) * 8; i += 1;
        } else if (b0 <= 0x7f) {             // save_fplr
            op.op = A64Op::SaveFplr; op.u0 = b0 & 0x3f; i += 1;
        } else if (b0 <= 0xbf) {             // save_fplr_x
            op.op = A64Op::SaveFplrX; op.u0 = b0 & 0x3f; i += 1;
        } else if (b0 <= 0xc7) {             // alloc_m
            if (!need(2)) break;
            op.op = A64Op::Alloc;
            op.u0 = (((b0 & 7) << 8) | b(1)) * 16; i += 2;
        } else if (b0 <= 0xcb) {             // save_regp (post-index)
            if (!need(2)) break;
            op.op = A64Op::Consume; i += 2;
        } else if (b0 <= 0xcf) {             // save_regp_x
            if (!need(2)) break;
            op.op = A64Op::SpUndo; op.u0 = (b(1) & 0x3f) * 8 + 8; i += 2;
        } else if (b0 <= 0xd3) {             // save_reg
            if (!need(2)) break;
            op.op = A64Op::Consume; i += 2;
        } else if (b0 <= 0xd5) {             // save_reg_x
            if (!need(2)) break;
            op.op = A64Op::SpUndo; op.u0 = (b(1) & 0x1f) * 8 + 8; i += 2;
        } else if (b0 <= 0xd7) {             // save_lrpair
            if (!need(2)) break;
            op.op = A64Op::SaveLrPair; op.u0 = b(1) & 0x3f; i += 2;
        } else if (b0 <= 0xd9) {             // save_fregp
            if (!need(2)) break;
            op.op = A64Op::Consume; i += 2;
        } else if (b0 <= 0xdb) {             // save_fregp_x
            if (!need(2)) break;
            op.op = A64Op::SpUndo; op.u0 = (b(1) & 0x3f) * 8 + 8; i += 2;
        } else if (b0 <= 0xdd) {             // save_freg
            if (!need(2)) break;
            op.op = A64Op::Consume; i += 2;
        } else if (b0 == 0xde) {             // save_freg_x
            if (!need(2)) break;
            op.op = A64Op::SpUndo; op.u0 = (b(1) & 0x1f) * 8 + 8; i += 2;
        } else if (b0 == 0xdf) {             // alloc_z (SVE)
            if (!need(2)) break;
            op.op = A64Op::AllocZ; i += 2;
        } else if (b0 == 0xe0) {             // alloc_l
            if (!need(4)) break;
            op.op = A64Op::Alloc;
            op.u0 = ((b(1) << 16) | (b(2) << 8) | b(3)) * 16; i += 4;
        } else if (b0 == 0xe1) {             // set_fp
            op.op = A64Op::SetFp; i += 1;
        } else if (b0 == 0xe2) {             // add_fp
            if (!need(2)) break;
            op.op = A64Op::AddFp; op.u0 = b(1) * 8; i += 2;
        } else if (b0 == 0xe3) {             // nop
            op.op = A64Op::Nop; i += 1;
        } else if (b0 == 0xe4) {             // end
            op.op = A64Op::End; i += 1;
        } else if (b0 == 0xe5) {             // end_c
            op.op = A64Op::EndC; i += 1;
        } else if (b0 == 0xe6) {             // save_next
            op.op = A64Op::Consume; i += 1;
        } else if (b0 == 0xe7) {             // save_any_*
            if (!need(3)) break;
            const uint32_t b1 = b(1), b2 = b(2);
            op.op = A64Op::SaveAny;
            op.u0 = b1 & 0x1fu;                    // reg number
            op.u1 = (b2 >> 6) & 3u;                // 0=x 1=d 2=q 3=sve
            op.u2 = ((b1 >> 6) & 1u) | (((b1 >> 5) & 1u) << 1);
            op.u3 = b2 & 0x3fu;                    // offset units
            i += 3;
        } else if (b0 == 0xfc) {             // pac_sign_lr
            op.op = A64Op::PacSignLr; i += 1;
        } else {
            // 0xe8-0xef custom stack (MSFT_OP_*), 0xf0+ reserved.
            op.op = A64Op::Unknown; i += 1;
            out.unknown = true;
        }
        out.ops.push_back(op);
        if (out.unknown) break;
    }
    return out;
}

// Mutable state threaded through arm64ApplyOps. `sp` starts at the
// frame's current sp and ends at the caller's sp after all processed
// ops are undone.
struct Arm64UnwindState {
    uint64_t sp = 0;
    uint64_t savedLr = 0;
    uint64_t savedFp = 0;
    bool haveLr = false;
    bool haveFp = false;
    bool chained = false;      // an fp/lr pair save was seen
    bool fpWritten = false;    // set_fp/add_fp seen
    bool pacSigned = false;
    bool failed = false;
};

// Execute unwind ops in `ops[begin, end)` (op indices, undo order)
// against `st`. `skipInstrs` skips that many leading instruction
// ops (non-marker) — used for partially-executed epilogs/prologs.
// `read(addr, buf, n)` must return true only on a full read.
// End/EndC markers are skipped without counting as instructions.
template <typename ReadMem>
void arm64ApplyOps(const Arm64OpStream& stream, size_t begin, size_t end,
                   size_t skipInstrs, Arm64UnwindState& st,
                   ReadMem&& read) {
    const auto& ops = stream.ops;
    if (end > ops.size()) end = ops.size();
    size_t skipped = 0;
    auto isMarker = [](A64Op o) {
        return o == A64Op::End || o == A64Op::EndC;
    };
    for (size_t i = begin; i < end && !st.failed; ++i) {
        const Arm64UnwindOp& op = ops[i];
        if (isMarker(op.op)) continue;
        if (skipped < skipInstrs) { ++skipped; continue; }
        switch (op.op) {
            case A64Op::Alloc:
                st.sp += op.u0;
                break;
            case A64Op::AllocZ:
                st.failed = true;  // SVE VL unknown — honest bail
                break;
            case A64Op::SaveFplr: {
                const uint64_t a = st.sp + op.u0 * 8;
                uint64_t v[2] = {};
                if (!read(a, v, sizeof(v))) { st.failed = true; break; }
                st.savedFp = v[0]; st.haveFp = true;
                st.savedLr = v[1]; st.haveLr = true;
                st.chained = true;
                break;
            }
            case A64Op::SaveFplrX: {
                uint64_t v[2] = {};
                if (!read(st.sp, v, sizeof(v))) { st.failed = true; break; }
                st.savedFp = v[0]; st.haveFp = true;
                st.savedLr = v[1]; st.haveLr = true;
                st.chained = true;
                st.sp += (op.u0 + 1) * 8;
                break;
            }
            case A64Op::SaveLrPair: {
                const uint64_t a = st.sp + op.u0 * 8 + 8;
                uint64_t v = 0;
                if (!read(a, &v, 8)) { st.failed = true; break; }
                st.savedLr = v; st.haveLr = true;
                break;
            }
            case A64Op::SaveAny: {
                const uint32_t cls = op.u1;
                if (cls == 3) break;  // SVE/P-reg saves: no sp/fp/lr use
                const bool pair = (op.u2 & 1u) != 0;
                const bool negPre = (op.u2 & 2u) != 0;
                const uint32_t regs = pair ? 2 : 1;
                // offset scale: x=1 or p=1 -> *16 else *8 (qreg *16)
                const uint32_t scale =
                    (cls == 2 || negPre || pair) ? 16u : 8u;
                const uint64_t off =
                    static_cast<uint64_t>(op.u3) * scale;
                const uint64_t base = negPre ? st.sp : st.sp + off;
                if (cls == 0) {  // xreg: may carry x29/x30
                    for (uint32_t j = 0; j < regs; ++j) {
                        const uint32_t ri = op.u0 + j;
                        if (ri != 29 && ri != 30) continue;
                        uint64_t v = 0;
                        if (!read(base + j * 8, &v, 8)) {
                            st.failed = true;
                            break;
                        }
                        if (ri == 30) { st.savedLr = v; st.haveLr = true; }
                        else { st.savedFp = v; st.haveFp = true; }
                    }
                }
                if (negPre) st.sp += off;
                break;
            }
            case A64Op::SpUndo:
                st.sp += op.u0;
                break;
            case A64Op::SetFp:
            case A64Op::AddFp:
                st.fpWritten = true;
                break;
            case A64Op::PacSignLr:
                st.pacSigned = true;
                break;
            case A64Op::Nop:
            case A64Op::Consume:
            case A64Op::End:
            case A64Op::EndC:
                break;
            case A64Op::Unknown:
                st.failed = true;
                break;
        }
    }
}

// Result of one ARM64 unwind step (one frame transition).
struct Arm64UnwindStep {
    bool ok = false;             // unwind info found & interpreted
    bool haveCallerPc = false;   // saved lr recovered from the frame
    uint64_t callerPc = 0;       // valid iff haveCallerPc
    uint64_t callerSp = 0;
    uint64_t callerFp = 0;       // input fp when not restored from stack
    bool chained = false;        // frame uses the x29 chain
    bool pacSigned = false;      // return address may carry PAC bits
    bool partial = false;        // pc was inside prolog/epilog
    const char* note = nullptr;  // static bail reason when !ok
};

// Index of the last entry with beginRva <= rva (entries sorted by
// beginRva), or -1. Mirrors the x64 unwindFuncTable lookup.
inline int arm64FindEntry(const std::vector<Arm64PdataRec>& entries,
                          uint32_t rva) {
    int lo = 0, hi = static_cast<int>(entries.size()) - 1, ans = -1;
    while (lo <= hi) {
        const int mid = (lo + hi) / 2;
        if (entries[mid].beginRva <= rva) { ans = mid; lo = mid + 1; }
        else hi = mid - 1;
    }
    return ans;
}

// Follow kind-3 link records to the parent .pdata record. `pdataRva`
// is the exception-directory RVA (.pdata start); links store the
// parent record's RVA, resolved to an index by (rva - pdataRva)/8.
// Bounded hop count; returns false on malformed links.
inline bool arm64ResolveLink(const std::vector<Arm64PdataRec>& entries,
                             uint32_t pdataRva, uint32_t pdataSize,
                             Arm64PdataRec rec, Arm64PdataRec& out) {
    for (unsigned hops = 0; hops < 8; ++hops) {
        if (arm64PdataKind(rec.unwindData) != Arm64PdataKind::kLink)
            break;
        const uint32_t target = arm64PdataAuxRva(rec.unwindData);
        if (target < pdataRva || target >= pdataRva + pdataSize ||
            ((target - pdataRva) & 7u) != 0)
            return false;
        const size_t idx = (target - pdataRva) / 8;
        if (idx >= entries.size()) return false;
        rec = entries[idx];
        if (hops == 7) return false;  // ran out of hops on a link chain
    }
    out = rec;
    return true;
}

// Packed-unwind (kind 1/2) frame step. `pc`/`sp`/`fp` are the frame's
// live values; `pcRva` = pc - moduleBase. Only body unwinds are
// exact — a pc inside the canonical prolog reports !ok with a note
// so the caller can degrade honestly.
template <typename ReadMem>
Arm64UnwindStep arm64UnwindPacked(uint64_t moduleBase,
                                  const Arm64PdataRec& rec, uint64_t pc,
                                  uint64_t sp, uint64_t fp,
                                  ReadMem&& read, bool island = false) {
    Arm64UnwindStep st;
    const Arm64PackedUnwind p = arm64DecodePackedUnwind(rec.unwindData);
    const uint32_t begin = rec.beginRva;
    const uint32_t pcRva = static_cast<uint32_t>(pc - moduleBase);
    // `island` marks a kind-3 link target: the pc lives in a jump
    // island sharing the parent's frame, so range checks and the
    // mid-prolog guard are skipped (always a full body unwind).
    if (!island &&
        (p.funcLenBytes == 0 || pcRva < begin ||
         pcRva - begin >= p.funcLenBytes)) {
        st.note = "packed unwind: pc outside function";
        return st;
    }
    const uint32_t instrIdx = (pcRva - begin) >> 2;
    // Packed fragments (kind 2) carry no prolog in their own range —
    // every pc is effectively body. Packed kind-1 records describe a
    // canonical prolog whose instruction count we derived above.
    const bool isFragment = (rec.unwindData & 3u) == 2u;
    if (!island && !isFragment && instrIdx < p.prologInstrs) {
        st.note = "packed unwind: pc inside canonical prolog";
        return st;
    }
    st.ok = true;
    st.callerSp = sp + p.frameSizeBytes;
    if (p.cr >= 2) {
        // Chained: x29 points at the saved <x29,lr> pair.
        if (fp == 0) {
            st.ok = false;
            st.note = "packed unwind: chained frame with null fp";
            return st;
        }
        uint64_t v[2] = {};
        if (!read(fp, v, sizeof(v))) {
            st.ok = false;
            st.note = "packed unwind: frame record read failed";
            return st;
        }
        st.callerFp = v[0];
        st.callerPc = v[1];
        st.haveCallerPc = true;
        st.chained = true;
        st.pacSigned = (p.cr == 2);
        // caller sp: fp == caller_sp - frameSize for canonical packed
        // prologs (the <x29,lr> store allocates the whole frame).
        st.callerSp = fp + p.frameSizeBytes;
    } else if (p.cr == 1) {
        // Unchained, lr saved in the int save area. The save area is
        // the top savsz bytes of the frame; int regs occupy its low
        // end and lr sits at offset RegI*8 within it.
        const uint64_t lrAddr =
            sp + p.locsz + p.regI * 8;
        uint64_t v = 0;
        if (!read(lrAddr, &v, 8)) {
            st.ok = false;
            st.note = "packed unwind: saved-lr read failed";
            return st;
        }
        st.callerPc = v;
        st.haveCallerPc = true;
        st.callerFp = fp;  // unchained: x29 untouched
    } else {
        // CR==0: leaf canonical — no lr save; caller pc is live lr
        // (the driver substitutes it). sp/fp adjustments only.
        st.callerFp = fp;
    }
    return st;
}

// .xdata (kind 0) frame step. Reads the record through `read`,
// decodes the prolog/epilog code ranges for `pc`, and applies the
// matching unwind ops. `instrIdxOverride` >= 0 forces body unwind at
// that instruction index (used for link islands, which share the
// parent's frame).
template <typename ReadMem>
Arm64UnwindStep arm64UnwindXdata(uint64_t moduleBase,
                                 const Arm64PdataRec& rec, uint64_t pc,
                                 uint64_t sp, uint64_t fp,
                                 int64_t instrIdxOverride,
                                 ReadMem&& read) {
    Arm64UnwindStep st;
    const uint64_t xdVa = moduleBase + arm64PdataAuxRva(rec.unwindData);
    uint8_t hdr[8] = {};
    if (!read(xdVa, hdr, sizeof(hdr))) {
        st.note = "xdata: header read failed";
        return st;
    }
    const uint32_t recBytes = arm64XdataSize(hdr);
    if (recBytes == 0 || recBytes > 8192) {
        st.note = "xdata: bad record size";
        return st;
    }
    std::vector<uint8_t> buf(recBytes);
    if (!read(xdVa, buf.data(), buf.size())) {
        st.note = "xdata: record read failed";
        return st;
    }
    Arm64XdataInfo xi;
    if (!arm64ParseXdata(buf.data(), recBytes, xi) || !xi.ok) {
        st.note = "xdata: parse failed";
        return st;
    }
    const uint32_t begin = rec.beginRva;
    const uint32_t pcRva = static_cast<uint32_t>(pc - moduleBase);
    int64_t instrIdx;
    if (instrIdxOverride >= 0) {
        instrIdx = instrIdxOverride;
    } else {
        if (pcRva < begin || xi.funcLenBytes == 0 ||
            pcRva - begin >= xi.funcLenBytes) {
            st.note = "xdata: pc outside function";
            return st;
        }
        instrIdx = static_cast<int64_t>((pcRva - begin) >> 2);
    }
    const Arm64OpStream stream =
        arm64DecodeOps(buf.data() + xi.codesOff, xi.codesLen);
    if (stream.truncated) {
        st.note = "xdata: truncated unwind codes";
        return st;
    }
    if (stream.unknown) {
        st.note = "xdata: reserved/custom unwind opcode";
        return st;
    }
    const auto& ops = stream.ops;
    // Locate sequence boundaries: first marker (End/EndC) ends this
    // record's own prolog ops; first End terminates the whole
    // prolog+phantom sequence used for body unwinds.
    size_t firstMark = ops.size(), firstEnd = ops.size();
    for (size_t i = 0; i < ops.size(); ++i) {
        if (firstMark == ops.size() &&
            (ops[i].op == A64Op::End || ops[i].op == A64Op::EndC))
            firstMark = i;
        if (ops[i].op == A64Op::End) { firstEnd = i; break; }
    }
    // Instruction count of the record's OWN prolog: non-marker ops
    // before the first marker. Ops after an EndC are a phantom
    // (parent-region) prolog — they still execute for the unwind but
    // are not this fragment's instructions.
    uint32_t ownInstrs = 0;
    for (size_t i = 0; i < firstMark; ++i) {
        const A64Op o = ops[i].op;
        if (o != A64Op::End && o != A64Op::EndC) ++ownInstrs;
    }
    Arm64UnwindState u;
    u.sp = sp;
    size_t applyBegin = 0, applyEnd = firstEnd;
    size_t skipInstrs = 0;
    bool partial = false;
    if (instrIdxOverride < 0 && instrIdx < static_cast<int64_t>(ownInstrs)) {
        // Mid-prolog: undo only the executed prefix. Ops are stored
        // in undo order (index 0 = last prolog instruction), so the
        // executed instructions map to the TAIL of the own-prolog
        // range; phantom ops (after EndC) always apply in full.
        applyBegin = firstMark - static_cast<size_t>(instrIdx);
        partial = true;
    } else if (instrIdxOverride < 0 && !xi.singleEpilog &&
               xi.epiStartInstr.size() == xi.epiCodeIdx.size()) {
        // Possibly inside an epilog scope: pick the scope with the
        // largest start <= instrIdx.
        int64_t best = -1;
        for (size_t s = 0; s < xi.epiStartInstr.size(); ++s) {
            if (static_cast<int64_t>(xi.epiStartInstr[s]) <= instrIdx)
                best = static_cast<int64_t>(s);
        }
        if (best >= 0) {
            const size_t s = static_cast<size_t>(best);
            const uint32_t codeByteIdx = xi.epiCodeIdx[s];
            if (codeByteIdx < xi.codesLen) {
                // Map byte index -> op index.
                size_t opIdx = ops.size();
                for (size_t i = 0; i < ops.size(); ++i) {
                    if (ops[i].byteOff >= codeByteIdx) { opIdx = i; break; }
                }
                // Epilog codes run forward until the next End.
                size_t eEnd = ops.size();
                for (size_t i = opIdx; i < ops.size(); ++i) {
                    if (ops[i].op == A64Op::End) { eEnd = i; break; }
                }
                const int64_t m = instrIdx -
                                  static_cast<int64_t>(xi.epiStartInstr[s]);
                if (m >= 0) {
                    applyBegin = opIdx;
                    applyEnd = eEnd;
                    skipInstrs = static_cast<size_t>(m);
                    partial = true;
                }
            }
        }
    }
    arm64ApplyOps(stream, applyBegin, applyEnd, skipInstrs, u, read);
    if (u.failed) {
        st.note = "xdata: unwind op failed (reserved op or bad read)";
        return st;
    }
    st.ok = true;
    st.partial = partial;
    st.callerSp = u.sp;
    st.callerFp = u.haveFp ? u.savedFp : fp;
    st.haveCallerPc = u.haveLr;
    st.callerPc = u.savedLr;
    st.chained = u.chained || u.haveFp;
    st.pacSigned = u.pacSigned;
    if (st.pacSigned && st.haveCallerPc)
        st.callerPc &= 0x0000ffffffffffffull;  // strip PAC slot
    return st;
}

}  // namespace win32dbg

}  // namespace dc
