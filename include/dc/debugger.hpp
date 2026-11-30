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
// The backend follows a single-threaded-tracee model (no
// PTRACE_O_TRACECLONE), so today this list holds exactly one entry —
// the traced thread — while the rest of the process runs untraced.
struct PtraceThreadInfo {
    uint32_t tid = 0;
    uint64_t pc = 0;
    uint64_t sp = 0;
    bool contextOk = false;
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
//   * Single-threaded TRACEE scope: the backend sets only
//     PTRACE_O_TRACEEXEC|PTRACE_O_EXITKILL — no TRACECLONE/FORK/
//     VFORK — so only the thread that launched/attached is traced.
//     Other process threads run free and untraced; threadCount()
//     reports the real OS thread count (/proc/<pid>/task) while
//     threads() reports only the traced thread. This is the same
//     "single-threaded view" class as the emu backends, documented
//     rather than faked.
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
//     Debug registers are programmed on the single traced thread at
//     addWatchpoint/clearWatchpoints time and re-armed after exec
//     events (the kernel discards DRs across execve).
//   * reset(entry,args) cannot re-prime a real process image: it
//     records entry/args, clears breakpoints, sets pc=entry when
//     entry!=0, and loads args per the host ABI — SysV rdi/rsi/rdx/
//     rcx/r8/r9 on x86-64, x0..x7 on aarch64.
//   * Symbols come from the main executable's ELF at open()
//     (BinaryImage::loadElf64: .symtab/.dynsym -> symbols+exports),
//     rebased by the /proc/<pid>/maps load bias so PIE executables
//     resolve correctly. Stripped/unloadable images degrade to empty
//     symbols + symbolNote(), never a failed open. Shared-library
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
    // Real OS thread count via /proc/<pid>/task; 0 once dead. NOTE:
    // only ONE thread is traced (see class notes) — this counts the
    // process's threads, not traced threads.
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
    // threads(): the single traced thread (tid == pid) with pc/sp
    // read via PTRACE_GETREGS/GETREGSET while stopped. Other process
    // threads are NOT traced and are not listed.
    std::vector<PtraceThreadInfo> threads() const;
    // stackTrace(tid, maxFrames): frame-pointer walk of the traced
    // thread (`tid` is accepted for RPC compatibility and ignored —
    // there is exactly one traced thread). Only meaningful at a
    // stop, which is the backend's normal state between calls.
    std::vector<PtraceStackFrame> stackTrace(uint32_t tid = 0,
                                             size_t maxFrames = 0) const;
    // Diagnostic for the most recent stackTrace() call ("" when
    // clean) — same precedent as Win32DebuggerBackend::unwindNote.
    std::string unwindNote() const;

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

}  // namespace win32dbg

}  // namespace dc
