#pragma once

// GDB Remote Serial Protocol (RSP) server for the project's execution
// engines (BUILD_PLAN Phase 5; AArch64/x86-64 added later). Library-
// first: the packet layer, command dispatch, and an abstract byte
// transport live here; a TCP listener / `--gdb PORT` CLI flag can wrap
// GdbTransport later without touching this file.
//
// Targets: any GdbEmu adapter — Rv32GdbEmu (dc::Emulator, RV32IMC),
// Rv64GdbEmu (dc::Rv64Emu, RV64IMAC+Zb*/Zicond subset),
// Arm64GdbEmu (dc::Arm64Emu), X64GdbEmu (dc::X64Emu). The register
// file layout, g/G/p/P widths, and qXfer:features target description
// are all driven by the adapter's regDesc() table, so each arch serves
// its own GDB-conventional layout (see the per-adapter comments in
// src/gdbemu_adapters.cpp and the Rv32GdbEmu block in gdbrsp.cpp).
//
// Scope of this slice (single-threaded, all-stop mode):
//   framing      $...#csum packets, +/- ACK/NAK flow control, bare
//                '?'/'!'/Ctrl-C escapes, run-length encoding decode,
//                '}' payload unescaping.
//   handshake    qSupported (incl. no-resumed+), QStartNoAckMode,
//                QDisableRandomization (no-op: no ASLR), vMustReplyEmpty,
//                qAttached, qC, qfThreadInfo/qsThreadInfo (single thread
//                "1"), Hg/Hc thread selection (thread "1" and the
//                wildcard ids 0/-1 accepted; other tids -> E01).
//   registers    g/G (x0-x31 + pc, 32-bit LE words — see note below),
//                p/P single-register access including pc (reg 32 via
//                Emulator::setPc), A argv[] setup (see below),
//                vRun re-run.
//   memory       m/M/X byte-granular little-endian access. M/X writes
//                commit in <=8-byte chunks so each Emulator::writeMem
//                is atomic across a region edge (a failing chunk
//                still leaves earlier chunks committed — same partial-
//                write semantics as before, just coarser-grained).
//                writeMem refuses bytes outside WRITABLE regions:
//                SHF_WRITE sections and the private stack accept
//                debugger pokes; read-only sections (.text/.rodata —
//                the regions the memory-map annex reports as rom)
//                answer E01. Emulated stores via Emulator::write are
//                deliberately NOT gated (the interpreter stays
//                permissive on instruction execution).
//   control      c/s continue/step (incl. address-qualified resume),
//                C/S continue/step with signal, vCont?/vCont with
//                c;C;s;S;t;r actions (r = range step; an optional
//                per-action ":<tid>" qualifier for tids 1/0/-1 is
//                accepted and ignored), k/vKill kill,
//                D detach, vCtrlC interrupt, vRun restart.
//   objects      qXfer:features:read (minimal RV32 target description
//                XML — org.gnu.gdb.riscv.cpu, x0-x31 + pc),
//                qXfer:threads:read, qXfer:libraries:read (empty),
//                qXfer:exec-file:read (path supplied via
//                setExecFile()/serve() third arg), qXfer:memory-map:read
//                (live region map from Emulator::regionCount et al —
//                SHF_WRITE-less regions are reported type="rom"),
//                qXfer:auxv:read (raw ELF32 auxv pairs laid down by
//                applyArgv; empty until argv is applied),
//                qThreadExtraInfo (tid-checked: only "1"/"0"/"-1"),
//                qRcmd monitor commands (below).
//   signals      QPassSignals -> OK (no signal injection),
//                qFatalSignals -> SIGILL/SIGTRAP/SIGSEGV list.
//                'F' fault-reply packets from the host are parsed
//                best-effort (leading sig/addr blob ignored; any
//                ';'-separated regnum=value fields applied like P
//                writes -> OK). We still EMIT T stop replies.
//   faults        Emulator rc -1 stops are classified by faultSignal()
//                into signal-specific T replies: SIGSEGV (Tb) for
//                fetch/data memory faults, SIGILL (T4) for illegal or
//                reserved encodings, SIGTRAP (T05) for breakpoints,
//                watchpoints, syscalls (ecall/ebreak, rc -3), and
//                step-budget exhaustion (rc -2). Classification is a
//                heuristic (see faultSignal in gdbrsp.cpp): the
//                emulator exposes no fault kind/address, so an
//                illegal field inside a load/store/AMO opcode still
//                reports SIGSEGV, and div-by-zero never faults
//                (RV32 sentinel semantics — SIGFPE cannot occur).
//   reverse      bs/bc backward step/continue over the Emulator
//                execution trace (time travel — see below).
//   breakpoints  Z0/z0 + Z1/z1 -> a pc-match software breakpoint set
//                (checked before every step; the interpreter cannot
//                trap, so "hardware" breakpoints are emulated the same
//                way). Z2/Z3/Z4 -> Emulator watchpoints (write/read/
//                access) mapped onto WatchKind.
//   stops        signal-specific T replies with thread:1 (T05
//                sigtrap, T04 sigill, Tb sigsegv — see faults above),
//                W00 on clean halt (kEmuHalt), watchpoint stops use
//                the standard `watch:ADDR;` / `rwatch:ADDR;` /
//                `awatch:ADDR;` stop-reply fields (key chosen from the
//                matched Z2/Z3/Z4 watchpoint kind; see GDB manual,
//                "Stop Reply Packets").
//
// Register-file layouts are per-arch (adapter regDesc() tables):
//   RV32     33 x 32-bit words — x0..x31 then pc (ILP32; f-regs/CSRs
//            stay out-of-band via qRcmd monitor commands — see below).
//   RV64     33 x 64-bit regs — the GDB RISC-V ABI names (zero ra sp
//            gp tp t0..t2 fp s1 a0..a7 s2..s11 t3..t6) then pc
//            (LP64; f-regs/CSRs are not modeled).
//   AArch64  34 regs — x0..x30, sp, pc (64-bit) then pstate (32-bit,
//            NZCV only; see Arm64GdbEmu).
//   x86-64   the standard gdb i386.core+i386.sse+i387 layout — 16 GPRs,
//            rip, eflags, 6 segment regs, 8 x87 st + fctrl block, 16
//            xmm, mxcsr (see X64GdbEmu; unmodeled regs read 0).
// `G` writes the pc/rip word through the same regWrite path as `P`;
// writes to architecturally-hardwired regs (x0, xzr) are dropped by the
// adapters.
//
// Known limitations (documented, not bugs):
//   * A pc write through P/G/c<addr>/vRun is not recorded in the
//     execution trace — rewinding across a host-set pc is undefined
//     (see Emulator::setPc note). Address-qualified continue/step is
//     honored by setting pc then running.
//   * `A` argv strings ARE applied to the emulator: per the RSP spec
//     each `A` packet sets ONE argv element (argnum = index), so
//     packets accumulate — GDB sends one per argument. Once the target
//     is started, the collected argv[] is laid out on the emulated
//     stack in the standard initial-stack form
//     ([argc][argv0..argvN-1][NULL][envp=NULL][auxv pairs][AT_NULL]
//     [16B AT_RANDOM block]) just below the stack pointer, and the
//     argument registers are set C-runtime
//     style: a0 = argc, a1 = &argv[0], a2..a7 = 0, sp moved below the
//     block. The auxv pairs are the ELF32 auxiliary vector:
//     AT_PHDR/AT_PHENT/AT_PHNUM (from the loaded ELF's program
//     headers, re-parsed from execFile_ — see ensureElfInfo),
//     AT_PAGESZ (4096),
//     AT_ENTRY (e_entry), AT_RANDOM (points at a 16-byte block written
//     on the stack), AT_NULL. The same pairs are served raw over
//     qXfer:auxv:read (see below). The layout is (re)applied lazily at the next run command
//     (and eagerly when an `A`/`vRun` packet arrives while stopped),
//     once per reset generation; `vRun` arguments are parsed the same
//     way (argv[0] = the vRun filename when present). When no `A`/`vRun`
//     string args exist, the numeric `args` of reset()/serve() keep
//     filling a0..a7 as before. argv[] strings stored for embedders
//     remain available via argv(). Stack writes go through
//     Emulator::writeMem — they bypass the access log and watchpoints
//     (and, like other host pokes, are not trace records).
//   * Breakpoints are pc-match checks, not traps: an instruction at a
//     breakpoint address executes normally when stepped over (the
//     server skips the check once at the resume pc, matching gdb's
//     step-over-breakpoint behavior). Uniform across all three archs.
//   * Watchpoints (Z2/Z3/Z4) are RV32-only (the image emus have no
//     memory-access hooks); reverse debugging (bs/bc,
//     ReverseStep+/ReverseContinue+) works on the RV32, AArch64,
//     x86-64 and RV64 engines — Arm64Emu/X64Emu/Rv64Emu keep a
//     per-step delta undo trace (see arm64_interp.hpp/x64_interp.hpp/
//     riscv64_interp.hpp). Reverse watch-hit synthesis stays RV32-only
//     since the other targets have no watchpoints.
//   * stepOver (dc::Emulator::stepOver) is available via
//     setStepOverMode() on the RV32 target for hosts that want
//     call-step-over semantics; on the 64-bit targets stepOver()
//     degrades to a plain step (the engines have no stepOver). RSP
//     `s`/`vCont;s` remain single-instruction steps either way.
//   * Watchpoints do not interrupt step mid-instruction; they are
//     detected between steps (fine-grained enough for the
//     interpreter, which is not preemptible anyway).
//
// Reverse debugging (time travel): RSP has no vCont reverse action —
// the standard mechanism (used by gdbserver/rr/QEMU record-replay and
// documented in the GDB manual's "bc"/"bs" packets) is: qSupported
// advertises `ReverseStep+;ReverseContinue+`, then GDB's
// reverse-stepi/reverse-nexti/reverse-continue send the `bs`/`bc`
// packets and expect ordinary stop replies.
//   * Negotiating qSupported (with a nonzero trace capacity) starts a
//     WritesOnly Emulator trace automatically — rewind needs the
//     per-step post-state and write old-values; Full's insn bytes are
//     not required. Set the capacity with setTraceCapacity() BEFORE
//     qSupported/reset or the first reverse command; default 64K
//     records. reset() restarts the trace, so rewind history does not
//     survive a reset (same as gdb's record-btrace bound to a run).
//   * `bs` = Emulator::rewind(1): lands on the undone instruction's pc
//     in its pre-execution state. `bc` = rewind(1) repeated until a
//     breakpoint pc, a write-watchpoint restore, or the trace base.
//     Trace-base exhaustion (or bs/bc with no usable history) replies
//     `T05replaylog:begin;thread:1;` — the standard "start of replay
//     log" stop (GDB manual, Stop Reply Packets).
//   * Watchpoints in reverse: rewind() restores each store's oldValue
//     via patchMem, bypassing noteAccess, so hits are synthesized
//     server-side from the undone record's writes. Only WRITE
//     watchpoints can fire (reads leave no undo data); the reported
//     WatchHit::value is the RESTORED old value, and WatchHit::pc is
//     the undone instruction's pc. `bs` reports a watch hit like a
//     forward `s` does; `bc` stops on it like `c`.
//   * Limitations: register/memory writes issued through G/P/M/X while
//     stopped are not trace records — rewinding past them restores
//     traced state only (they are lost). Reverse continue cannot stop
//     on fault/syscall/halt boundaries (those are not "locations" in
//     the trace); it stops at breakpoints, write-watch restores, or
//     the log begin. GDB's reverse-nexti is implemented client-side
//     via repeated bs/bc, so it works without extra packets.

#include "dc/interp.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace dc {

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

// Abstract full-duplex byte stream for RSP packets. Implementations
// must provide blocking semantics: read() fills exactly n bytes or
// returns false on EOF/error; write() pushes all n bytes or returns
// false. TCP loopback transport lives in dc/gdbtcp.hpp (GdbTcpListener
// + GdbTcpConn); GdbPipe::create() below covers tests/embedders.
class GdbTransport {
public:
    virtual ~GdbTransport() = default;
    virtual bool read(uint8_t* buf, size_t n) = 0;
    virtual bool write(const uint8_t* buf, size_t n) = 0;
};

// Connected pair of in-memory transports (each direction is a FIFO).
// Blocking like a socket: read() waits for bytes, write() never blocks
// (unbounded buffer). Useful for scripted packet exchanges in tests and
// for in-process embedding.
struct GdbPipe {
    std::unique_ptr<GdbTransport> client;  // stub/gdb side
    std::unique_ptr<GdbTransport> target;  // server side
    static GdbPipe create();
};

// ---------------------------------------------------------------------------
// Machine abstraction (GdbEmu)
// ---------------------------------------------------------------------------
//
// GdbRspServer talks to the target only through this interface, so the
// same packet engine drives any supported execution engine. Concrete
// adapters:
//   Rv32GdbEmu    — wraps dc::Emulator (RV32IMC; lives in gdbrsp.cpp)
//   Rv64GdbEmu    — wraps dc::Rv64Emu (include/dc/riscv64_interp.hpp)
//   Arm64GdbEmu   — wraps dc::Arm64Emu (include/dc/arm64_interp.hpp)
//   X64GdbEmu     — wraps dc::X64Emu   (include/dc/x64_interp.hpp)
// The 64-bit adapters live in the dc_gdbemu library (src/gdbemu_adapters.cpp)
// because dc itself cannot link dc_arm_emu/dc_x64_emu/dc_rv64_emu (they
// depend on dc through dc_arch — a static-lib cycle).
//
// Register model: each adapter publishes a flat, ordered register table
// (regDesc()) that IS the g/G/p/P wire layout and the qXfer:features:read
// target description — one source of truth, so the two can never drift.
// `bits` must be a multiple of 8. Registers the engine cannot model are
// still listed (so GDB's fixed layout stays intact) but report zero and
// accept-and-discard writes (regWrite returns true).

enum class GdbEmuArch : uint8_t { RV32 = 0, AARCH64 = 1, X64 = 2, RV64 = 3 };

// One wire register. `feature` names the qXfer:features group the reg
// belongs to (consecutive regs sharing a feature name form one <feature>
// element); `type` is the gdb-target.dtd type string ("int",
// "code_ptr", "data_ptr", "i387_ext", "vec128", ...).
struct GdbRegDesc {
    const char* name;
    uint32_t bits;
    const char* type;
    const char* feature;
};

class GdbEmu {
public:
    virtual ~GdbEmu() = default;

    virtual GdbEmuArch arch() const = 0;
    // <architecture> string for the target XML (e.g. "riscv:rv32",
    // "aarch64", "i386:x86-64").
    virtual const char* gdbArchName() const = 0;
    // Ordered register table — index i is the RSP regnum used by
    // g/G/p/P and 'F' reg writes.
    virtual const std::vector<GdbRegDesc>& regDesc() const = 0;
    // Byte-granular little-endian access; nbytes == desc.bits/8.
    // regRead fails only on adapter-internal errors (regs always read).
    virtual bool regRead(int idx, uint8_t* out, size_t nbytes) const = 0;
    // Writes the low `nbytes` of the register's little-endian value;
    // bytes beyond nbytes (up to the register width) are zeroed.
    // Returns false for an out-of-range idx; writes to unmodeled regs
    // are accepted and discarded (return true).
    virtual bool regWrite(int idx, const uint8_t* in, size_t nbytes) = 0;
    // Convenience for <=8-byte regs: little-endian value access (the
    // low 8 bytes for wider regs).
    uint64_t regValue(int idx) const {
        const size_t n = regDesc()[idx].bits / 8;
        const size_t w = n < 8 ? n : 8;
        uint8_t b[8] = {};
        regRead(idx, b, w);
        uint64_t v = 0;
        for (size_t i = 0; i < w; ++i) v |= uint64_t{b[i]} << (8 * i);
        return v;
    }
    void setRegValue(int idx, uint64_t v) {
        const size_t n = regDesc()[idx].bits / 8;
        const size_t w = n < 8 ? n : 8;
        uint8_t b[8];
        for (size_t i = 0; i < w; ++i) b[i] = static_cast<uint8_t>(v >> (8 * i));
        regWrite(idx, b, w);
    }

    virtual Addr pc() const = 0;
    virtual void setPc(Addr pc) = 0;
    virtual uint64_t steps() const = 0;

    // reset(entry, args): arch-appropriate priming (RV32: a0..a7, ra =
    // halt sentinel, sp = stack top; AArch64: x0..x7, x30 = halt, sp;
    // x86-64: SysV arg regs, [rsp] = halt sentinel).
    virtual void reset(Addr entry, const std::vector<uint64_t>& args) = 0;

    // Memory: byte-granular little-endian, sizes 1..8 (cross-region OK
    // when every byte is mapped). writeMem may refuse unwritable regions
    // (RV32 Emulator does; the image emus treat all mapped bytes as
    // writable).
    virtual bool readMem(Addr addr, uint32_t size, uint64_t& out) const = 0;
    virtual bool writeMem(Addr addr, uint32_t size, uint64_t val) = 0;

    // Mapped-region extents for qXfer:memory-map:read (creation order).
    virtual size_t regionCount() const = 0;
    virtual Addr regionBase(size_t i) const = 0;
    virtual uint64_t regionSize(size_t i) const = 0;
    // Whether debugger-side writeMem may target the region (drives the
    // memory-map annex's ram/rom classification together with ELF SHF
    // flags when available).
    virtual bool regionWritable(size_t i) const = 0;

    // One instruction. Return codes match stepInsn convention:
    // 0 continue, 1 halt, -1 fault, -2 budget, -3 syscall/exception,
    // -4 unsupported (arm64/x64 only).
    virtual int step() = 0;
    // stepOver() defaults to step(); only the RV32 adapter overrides it
    // (dc::Emulator::stepOver). RSP `s` never calls this unless the
    // host enabled setStepOverMode().
    virtual int stepOver() { return step(); }

    // RSP signal number for the stop produced by the last step() fault
    // (used only when the server classified the stop as Fault). Each
    // adapter documents its heuristic.
    virtual uint8_t faultSignal() const = 0;

    // ---- RV32 out-of-band state (qRcmd monitor commands) ----
    // The f-register file and the Zicsr CSR file are RV32 Emulator
    // state that does not fit the flat regDesc() table; only the RV32
    // adapter implements these — the image emus decline and cmdQCmd
    // reports the monitor commands unsupported.
    virtual bool fregRead(uint32_t n, uint64_t& out) const {
        (void)n; (void)out; return false;
    }
    virtual bool fregWrite(uint32_t n, uint64_t v) {
        (void)n; (void)v; return false;
    }
    virtual bool csrRead(uint32_t addr, uint32_t& out) const {
        (void)addr; (void)out; return false;
    }
    virtual bool csrWrite(uint32_t addr, uint32_t v) {
        (void)addr; (void)v; return false;
    }

    // ---- watchpoints (Z2/Z3/Z4) ----
    // Only the RV32 engine has memory-access hooks; the image emus
    // return false and the server answers E01 for Z2-Z4.
    virtual bool watchpointsSupported() const { return false; }
    virtual bool addWatchpoint(Addr addr, uint32_t size, WatchKind kind) {
        (void)addr; (void)size; (void)kind; return false;
    }
    virtual void clearWatchpoints() {}
    virtual const std::deque<WatchHit>& watchHits() const {
        static const std::deque<WatchHit> empty;
        return empty;
    }
    virtual void clearWatchHits() {}

    // ---- reverse execution (bs/bc) ----
    // All four adapters implement the trace ring: Rv32GdbEmu wraps
    // Emulator's post-step snapshots, Arm64GdbEmu/X64GdbEmu/Rv64GdbEmu
    // wrap the engines' per-step delta undo traces (both rewind-capable —
    // there is no PcOnly mode on the 64-bit engines, so a PcOnly
    // startTrace request maps to capacity 0). The server declines to
    // advertise ReverseStep+/ReverseContinue+ only if an adapter
    // reports unsupported.
    virtual bool reverseSupported() const { return false; }
    virtual void startTrace(TraceMode mode, uint64_t capacity) {
        (void)mode; (void)capacity;
    }
    virtual bool tracing() const { return false; }
    virtual TraceMode traceMode() const { return TraceMode::PcOnly; }
    virtual uint64_t traceCapacity() const { return 0; }
    virtual const std::deque<TraceRecord>& trace() const {
        static const std::deque<TraceRecord> empty;
        return empty;
    }
    virtual bool rewind(uint64_t nSteps) {
        (void)nSteps; return false;
    }
    // rewindTo(pc): targeted rewind — restores state to just before the
    // most recent recorded execution of the instruction at `pc` (pc ==
    // pc afterwards). All four engines implement it; the default
    // returns false for adapters without rewind-to-pc support.
    virtual bool rewindTo(Addr pc) {
        (void)pc; return false;
    }
};

// RV32 adapter over dc::Emulator — declared here, defined in gdbrsp.cpp
// (it needs Emulator internals that live in the dc library).
class Rv32GdbEmu final : public GdbEmu {
public:
    explicit Rv32GdbEmu(Emulator& emu) : emu_(emu) {}
    GdbEmuArch arch() const override { return GdbEmuArch::RV32; }
    const char* gdbArchName() const override { return "riscv:rv32"; }
    const std::vector<GdbRegDesc>& regDesc() const override;
    bool regRead(int idx, uint8_t* out, size_t nbytes) const override;
    bool regWrite(int idx, const uint8_t* in, size_t nbytes) override;
    Addr pc() const override { return emu_.pc(); }
    void setPc(Addr pc) override { emu_.setPc(pc); }
    uint64_t steps() const override { return emu_.steps(); }
    void reset(Addr entry, const std::vector<uint64_t>& args) override;
    bool readMem(Addr addr, uint32_t size, uint64_t& out) const override {
        return emu_.readMem(addr, size, out);
    }
    bool writeMem(Addr addr, uint32_t size, uint64_t val) override {
        return emu_.writeMem(addr, size, val);
    }
    size_t regionCount() const override { return emu_.regionCount(); }
    Addr regionBase(size_t i) const override { return emu_.regionBase(i); }
    uint64_t regionSize(size_t i) const override {
        return emu_.regionSize(i);
    }
    bool regionWritable(size_t i) const override {
        return emu_.regionWritable(i);
    }
    int step() override { return emu_.step(); }
    int stepOver() override { return emu_.stepOver(); }
    uint8_t faultSignal() const override;
    bool fregRead(uint32_t n, uint64_t& out) const override {
        out = emu_.freg(n);
        return true;
    }
    bool fregWrite(uint32_t n, uint64_t v) override {
        emu_.setFreg(n, v);
        return true;
    }
    bool csrRead(uint32_t addr, uint32_t& out) const override {
        out = emu_.csr(addr);
        return true;
    }
    bool csrWrite(uint32_t addr, uint32_t v) override {
        emu_.setCsr(addr, v);
        return true;
    }
    bool watchpointsSupported() const override { return true; }
    bool addWatchpoint(Addr addr, uint32_t size, WatchKind kind) override {
        return emu_.addWatchpoint(addr, size, kind);
    }
    void clearWatchpoints() override { emu_.clearWatchpoints(); }
    const std::deque<WatchHit>& watchHits() const override {
        return emu_.watchHits();
    }
    void clearWatchHits() override { emu_.clearWatchHits(); }
    bool reverseSupported() const override { return true; }
    void startTrace(TraceMode mode, uint64_t capacity) override {
        emu_.startTrace(mode, capacity);
    }
    bool tracing() const override { return emu_.tracing(); }
    TraceMode traceMode() const override { return emu_.traceMode(); }
    uint64_t traceCapacity() const override { return emu_.traceCapacity(); }
    const std::deque<TraceRecord>& trace() const override {
        return emu_.trace();
    }
    bool rewind(uint64_t n) override { return emu_.rewind(n); }
    bool rewindTo(Addr pc) override { return emu_.rewindTo(pc); }
private:
    Emulator& emu_;
};

// 64-bit adapters — declared here, defined in src/gdbemu_adapters.cpp
// (lib dc_gdbemu) because they wrap dc::Arm64Emu/dc::X64Emu/dc::Rv64Emu,
// which live in dc_arm_emu/dc_x64_emu/dc_rv64_emu — libraries dc itself
// cannot link (they reach back into dc through dc_arch/dc_x86, a
// static-lib cycle).
class Arm64Emu;
class X64Emu;
class Rv64Emu;

// AArch64 adapter over dc::Arm64Emu. Wire layout: the 34-register
// org.gnu.gdb.aarch64 set — x0..x30, sp, pc (64-bit) then pstate
// (32-bit; only the NZCV bits are modeled, packed into pstate bits
// 31..28). Vector registers, FPSR/FPCR, and the SVE file are not
// exposed. Watchpoints are unsupported; reverse debugging (bs/bc)
// uses Arm64Emu's delta trace (WritesOnly-equivalent — the engines
// have no PcOnly mode; a PcOnly startTrace request disables tracing).
class Arm64GdbEmu final : public GdbEmu {
public:
    explicit Arm64GdbEmu(Arm64Emu& emu) : emu_(emu) {}
    GdbEmuArch arch() const override { return GdbEmuArch::AARCH64; }
    const char* gdbArchName() const override { return "aarch64"; }
    const std::vector<GdbRegDesc>& regDesc() const override;
    bool regRead(int idx, uint8_t* out, size_t nbytes) const override;
    bool regWrite(int idx, const uint8_t* in, size_t nbytes) override;
    Addr pc() const override;
    void setPc(Addr pc) override;
    uint64_t steps() const override;
    void reset(Addr entry, const std::vector<uint64_t>& args) override;
    bool readMem(Addr addr, uint32_t size, uint64_t& out) const override;
    bool writeMem(Addr addr, uint32_t size, uint64_t val) override;
    size_t regionCount() const override;
    Addr regionBase(size_t i) const override;
    uint64_t regionSize(size_t i) const override;
    bool regionWritable(size_t i) const override;
    int step() override;
    uint8_t faultSignal() const override;
    bool reverseSupported() const override { return true; }
    void startTrace(TraceMode mode, uint64_t capacity) override;
    bool tracing() const override;
    TraceMode traceMode() const override;
    uint64_t traceCapacity() const override;
    bool rewind(uint64_t nSteps) override;
    bool rewindTo(Addr pc) override;
private:
    Arm64Emu& emu_;
    int lastRc_ = 0;  // rc of the most recent step() (fault classify)
};

// RV64 adapter over dc::Rv64Emu. Wire layout: the 33-register GDB
// RISC-V LP64 set — zero ra sp gp tp t0 t1 t2 fp s1 a0..a7 s2..s11
// t3..t6 pc, all 64-bit (feature org.gnu.gdb.riscv.cpu; the engine
// models no FPU/CSR state). Register indices match the architectural
// x numbers, so idx i < 32 is xN and idx 32 is pc. Watchpoints are
// unsupported; reverse debugging (bs/bc) uses Rv64Emu's delta trace
// (WritesOnly-equivalent — same mapping as Arm64GdbEmu/X64GdbEmu).
class Rv64GdbEmu final : public GdbEmu {
public:
    explicit Rv64GdbEmu(Rv64Emu& emu) : emu_(emu) {}
    GdbEmuArch arch() const override { return GdbEmuArch::RV64; }
    const char* gdbArchName() const override { return "riscv:rv64"; }
    const std::vector<GdbRegDesc>& regDesc() const override;
    bool regRead(int idx, uint8_t* out, size_t nbytes) const override;
    bool regWrite(int idx, const uint8_t* in, size_t nbytes) override;
    Addr pc() const override;
    void setPc(Addr pc) override;
    uint64_t steps() const override;
    void reset(Addr entry, const std::vector<uint64_t>& args) override;
    bool readMem(Addr addr, uint32_t size, uint64_t& out) const override;
    bool writeMem(Addr addr, uint32_t size, uint64_t val) override;
    size_t regionCount() const override;
    Addr regionBase(size_t i) const override;
    uint64_t regionSize(size_t i) const override;
    bool regionWritable(size_t i) const override;
    int step() override;
    uint8_t faultSignal() const override;
    bool reverseSupported() const override { return true; }
    void startTrace(TraceMode mode, uint64_t capacity) override;
    bool tracing() const override;
    TraceMode traceMode() const override;
    uint64_t traceCapacity() const override;
    bool rewind(uint64_t nSteps) override;
    bool rewindTo(Addr pc) override;
private:
    Rv64Emu& emu_;
    int lastRc_ = 0;  // rc of the most recent step() (fault classify)
};

// x86-64 adapter over dc::X64Emu. Wire layout: the standard gdb
// amd64 set — org.gnu.gdb.i386.core (16 GPRs in gdb order rax rbx rcx
// rdx rsi rdi rbp rsp r8..r15, rip, eflags, cs ss ds es fs gs),
// org.gnu.gdb.i386.i387 (st0..st7 as 80-bit slots + the 7 fctrl-block
// ints — all read 0, writes discarded; the engine does not model x87
// state), and org.gnu.gdb.i386.sse (xmm0..xmm15 128-bit + mxcsr).
// EFLAGS is composed from the six modeled flag bits (CF/ZF/SF/OF/PF/
// DF); writes update those bits and leave the rest 0. mxcsr reads 0.
// Watchpoints are unsupported; reverse debugging (bs/bc) uses
// X64Emu's delta trace (see Arm64GdbEmu).
class X64GdbEmu final : public GdbEmu {
public:
    explicit X64GdbEmu(X64Emu& emu) : emu_(emu) {}
    GdbEmuArch arch() const override { return GdbEmuArch::X64; }
    const char* gdbArchName() const override { return "i386:x86-64"; }
    const std::vector<GdbRegDesc>& regDesc() const override;
    bool regRead(int idx, uint8_t* out, size_t nbytes) const override;
    bool regWrite(int idx, const uint8_t* in, size_t nbytes) override;
    Addr pc() const override;
    void setPc(Addr pc) override;
    uint64_t steps() const override;
    void reset(Addr entry, const std::vector<uint64_t>& args) override;
    bool readMem(Addr addr, uint32_t size, uint64_t& out) const override;
    bool writeMem(Addr addr, uint32_t size, uint64_t val) override;
    size_t regionCount() const override;
    Addr regionBase(size_t i) const override;
    uint64_t regionSize(size_t i) const override;
    bool regionWritable(size_t i) const override;
    int step() override;
    uint8_t faultSignal() const override;
    bool reverseSupported() const override { return true; }
    void startTrace(TraceMode mode, uint64_t capacity) override;
    bool tracing() const override;
    TraceMode traceMode() const override;
    uint64_t traceCapacity() const override;
    bool rewind(uint64_t nSteps) override;
    bool rewindTo(Addr pc) override;
private:
    X64Emu& emu_;
    int lastRc_ = 0;
};

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

// IDebuggerBackend (dc/debugger.hpp) is forward-declared for the
// server's backend view; gdbrsp.cpp includes debugger.hpp for the
// definition. (debugger.hpp itself includes this header for
// GdbRegDesc, so the include relationship stays one-directional.)
class IDebuggerBackend;

// Why the target last reported a stop. Exposed for hosts/tests; the
// wire encoding is always a T/W stop reply (see stopReply()).
enum class GdbStopReason : uint8_t {
    None = 0,
    Entry,        // stopped at the entry pc after reset (initial ?)
    Step,         // single-step completed
    Continue,     // continued and stopped for a non-specific reason
    Breakpoint,   // pc matched a Z0/Z1 breakpoint
    Watchpoint,   // Emulator watchpoint hit during a step
    Exit,         // pc reached kEmuHalt (clean return)
    ReplayEnd,    // reverse execution hit the trace base (replaylog:begin)
    Fault,        // Emulator memory/encoding fault (rc -1)
    Syscall,      // ecall/ebreak reached (rc -3)
    Budget,       // step budget exhausted (rc -2)
};

class GdbRspServer {
public:
    // `io` carries the RSP byte stream; `emu` is the machine to debug —
    // any GdbEmu adapter (Rv32GdbEmu for the RV32 Emulator,
    // Arm64GdbEmu/X64GdbEmu for the image engines). The server does NOT
    // reset the machine — call reset() (or pass entry/args to serve())
    // before the target is expected to run.
    explicit GdbRspServer(GdbTransport& io, GdbEmu& emu);
    // Convenience overload keeping the historical Emulator& signature:
    // wraps the RV32 emulator in an owned Rv32GdbEmu (lifetime tied to
    // the server).
    GdbRspServer(GdbTransport& io, Emulator& emu);
    // Out-of-line: the dbgBackend_ member holds a unique_ptr to the
    // forward-declared IDebuggerBackend.
    ~GdbRspServer();

    // The unified debugger-session view over the same GdbEmu the
    // server drives (non-owning; see gdbrsp.cpp). The continue path
    // and the Z0/Z1 breakpoint set route through it; register/memory
    // packets and the single-step/reverse paths still use emu_
    // directly. Never null after construction.
    IDebuggerBackend& debuggerBackend();

    // Resets the machine to `entry` (args -> the arch's argument
    // registers, link register = halt sentinel, sp = stack top) and
    // clears debugger-side state (breakpoints are kept — they survive
    // resets like gdb breakpoints do; watchpoint hit history is cleared
    // by the engine's reset). After this the target is stopped at Entry
    // and `?` reports T05.
    void reset(Addr entry, const std::vector<uint64_t>& args = {});

    // Blocking serve loop: reads packets until detach (D), kill (k),
    // transport EOF, or a fatal framing error. Resets the machine
    // first (equivalent to reset() then serve()). `execFile`, when
    // non-empty, is served to GDB over qXfer:exec-file:read (same as
    // calling setExecFile() before serve()). Returns 0 on clean
    // shutdown, 1 on transport failure.
    int serve(Addr entry, const std::vector<uint64_t>& args = {},
              const std::string& execFile = {});

    // ELF path reported via qXfer:exec-file:read (e.g. opt.path in the
    // CLI). Empty -> the annex answers as unsupported. Call before
    // serve() or any time before the client queries it.
    void setExecFile(const std::string& path) { execFile_ = path; }
    const std::string& execFile() const { return execFile_; }

    // argv[] strings received via `A` packets or `vRun` arguments
    // (index = argnum; argv[0] is the program name). Once the target
    // is started they are laid out on the emulated stack and mapped to
    // a0/a1 (see the header notes); this accessor exposes the parsed
    // strings to embedders either way.
    const std::vector<std::string>& argv() const { return hostArgs_; }

    // Processes one already-framed packet payload (no $/#/checksum)
    // and returns the reply payload. An empty return means "send the
    // empty reply" ($#00), the RSP way of saying "unsupported".
    // Pure/synchronous — usable without any transport for unit tests.
    std::string dispatch(const std::string& payload);

    // When true, `s`/`vCont;s` step over calls (Emulator::stepOver)
    // instead of single-stepping. Off by default (correct RSP `s`
    // semantics is step-into).
    void setStepOverMode(bool on) { stepOverMode_ = on; }
    bool stepOverMode() const { return stepOverMode_; }

    // Reverse-debugging trace capacity (Emulator::startTrace bound, in
    // records). Negotiating qSupported starts a WritesOnly trace with
    // this capacity; 0 disables the ReverseStep/ReverseContinue
    // advertisement (a stray bs/bc then finds no trace and reports
    // replaylog:begin). Call before qSupported or
    // the first reverse command — changing it later only affects a
    // trace that has not been started yet.
    void setTraceCapacity(uint64_t capacity) { traceCap_ = capacity; }
    uint64_t traceCapacity() const { return traceCap_; }
    // True once qSupported negotiated reverse debugging (or a reverse
    // command forced it): the emulator is recording a rewind-capable
    // trace.
    bool reverseEnabled() const { return reverseOn_; }

    // Debugger-side state for hosts/tests.
    GdbStopReason lastStopReason() const { return lastStop_; }
    bool exited() const { return lastStop_ == GdbStopReason::Exit; }
    bool killed() const { return killed_; }
    bool detached() const { return detached_; }
    // Last watchpoint hit observed during the most recent run command;
    // valid only when lastStopReason() == Watchpoint.
    const WatchHit* lastWatchHit() const {
        return haveWatchHit_ ? &lastWatchHit_ : nullptr;
    }
    // Defined in gdbrsp.cpp (dbgBackend_ is an incomplete type here).
    size_t breakpointCount() const;
    bool hasBreakpoint(Addr addr) const;

private:
    // ---- framing ----
    // Reads one packet; returns false only on transport EOF/fatal error.
    // Handles +/- ACK/NAK, bare '?', '!', and Ctrl-C (0x03) escapes
    // inline (they produce immediate stop/OK replies, not payloads).
    bool readPacket(std::string& payload);
    void sendPacket(const std::string& payload);
    // Decodes RLE (`*c n` -> c repeated n+1) and `}` escapes in a raw
    // (checksum-verified) packet body.
    static std::string decodePayload(const std::string& raw);
    static uint8_t payloadChecksum(const std::string& raw);

    // ---- commands ----
    std::string cmdStop();                                  // ?
    std::string cmdRegsRead();                              // g
    std::string cmdRegsWrite(const std::string& hex);       // G...
    std::string cmdRegRead(const std::string& arg);        // pNN
    std::string cmdRegWrite(const std::string& arg);        // PNN=VV
    std::string cmdFaultReply(const std::string& arg);      // F<sig><addr>[;regs]
    std::string cmdSetArgs(const std::string& arg);         // A...
    std::string cmdMemRead(const std::string& arg);         // m..
    std::string cmdMemWrite(const std::string& arg);        // M..
    std::string cmdMemWriteBin(const std::string& arg);     // X..
    std::string cmdContinue(const std::string& arg, bool step);
    std::string cmdContinueSig(const std::string& arg, bool step);  // C/S
    std::string cmdVCont(const std::string& arg);
    std::string cmdVRun(const std::string& arg);            // vRun;...
    // qRcmd,<hex> monitor command passthrough (f-reg/CSR access etc.).
    std::string cmdQCmd(const std::string& hex);
    // Lays out hostArgs_ on the emulated stack (argc/argv/envp/auxv)
    // anchored at `anchor` (a stack address the block is built below)
    // and points a0/a1/sp at it — see the header notes. Best-effort:
    // returns false (regs untouched) when the stack cannot hold it.
    bool applyArgv(Addr anchor);
    // Applies the argv layout when needed: no-op when !started_,
    // hostArgs_ is empty, or neither the generation nor the argv
    // content changed since the last apply.
    void maybeApplyArgv();
    // Address-qualified resume: set pc then runTarget.
    std::string resumeAt(Addr addr, bool step);
    // vCont;r<start>,<end> range stepping: step until pc leaves
    // [start, end) or another stop condition fires.
    std::string cmdVContRange(uint64_t start, uint64_t end);
    // qXfer:<annex>:read:<obj>:<off>,<len> chunked object reads
    // (features/threads/libraries annexes).
    std::string cmdQXferRead(const std::string& p);
    // qXfer:memory-map:read annex payload: one <memory> element per
    // emulator region. The memory-map DTD has no permission
    // attributes (only type ram|rom|flash), so ELF SHF_WRITE maps to
    // type="rom" vs "ram"; exec permissions are not representable.
    // Region->section matching uses the lazily loaded ELF image
    // (ensureElfInfo); regions with no matching section (the private
    // stack, or an unloadable/missing exec-file) report "ram".
    std::string buildMemoryMapXml() const;
    // Lazily loads execFile_ once per path change and extracts the
    // ELF-derived annex data (auxv phdr fields, section SHF flags).
    // A missing/unloadable exec-file leaves elfInfo_.loaded == false
    // and all lookups degrade to zeros/"ram".
    void ensureElfInfo() const;
    // qXfer:auxv:read chunk: serves auxvBytes_ verbatim — raw
    // little-endian auxv pairs (8-byte pairs on RV32, 16-byte pairs on
    // the 64-bit targets).
    // Bytes that are framing-significant on the wire ($ # } *) are
    // '}'-escaped. Empty reply payload 'l' when no argv layout (and
    // hence no auxv) has been applied yet.
    std::string cmdAuxvRead(uint64_t off, uint64_t len);
    // Index of `name` in emu_.regDesc() (linear scan), or -1.
    int regIndexByName(const char* name) const;
    // Decodes a P/F register-value hex field and applies regWrite:
    // an exact width*2-char field is raw register bytes in target
    // (little-endian) order — what GDB sends; any other length is
    // parsed as an integer value (lenient host shorthand, e.g.
    // "P1=2a"). Returns false on malformed input or adapter refusal.
    bool regWriteHex(int reg, const std::string& valHex);
    // qXfer:features:read target description generated from
    // emu_.regDesc() (regs grouped into <feature> elements by the
    // GdbRegDesc::feature field).
    std::string buildTargetXml() const;
    // Sum of regDesc() register widths in bytes (g/G blob size).
    size_t regsBlobBytes() const;
    std::string cmdReverseStep();      // bs
    std::string cmdReverseContinue();  // bc
    std::string runTarget(bool singleStep);
    // Starts (or keeps) the WritesOnly rewind trace used by bs/bc.
    void ensureTrace();
    // One backward step: emu_.rewind(1) plus server-side synthesis of
    // write-watchpoint hits from the undone record's stores (rewind
    // bypasses Emulator::noteAccess). Sets lastWatchHit_/haveWatchHit_
    // on a hit. Returns false when the trace cannot go further back.
    bool reverseStepOnce();

    std::string stopReply() const;
    // RSP signal number (hex) for the current Fault stop — see the
    // faults note in the header docs for the classification rules.
    uint8_t faultSignal() const;
    bool bpHit(Addr pc) const;
    void syncWatchpoints();  // rebuild Emulator watchpoints from spec
    // WatchKind of the Z2/Z3/Z4 spec that produced `hit` (used to pick
    // the watch:/rwatch:/awatch: stop-reply field).
    WatchKind watchKindForHit(const WatchHit& hit) const;

    GdbTransport& io_;
    // Owned adapter for the Emulator& convenience ctor; null otherwise.
    // Declared BEFORE emu_ so it is constructed first.
    std::unique_ptr<GdbEmu> ownedEmu_;
    GdbEmu& emu_;
    // Unified-session view over emu_ (constructed in the ctor, after
    // emu_). Owns the Z0/Z1 breakpoint set + last-hit that the
    // continue path enforces — see gdbrsp.cpp. Declared AFTER emu_
    // so the reference is bound first.
    std::unique_ptr<IDebuggerBackend> dbgBackend_;

    // Framing state.
    std::string lastTx_;       // last packet payload sent (for NAK resend)
    bool noAckMode_ = false;   // QStartNoAckMode received

    // Machine/debug state.
    bool started_ = false;         // reset()/serve() ran at least once
    GdbStopReason lastStop_ = GdbStopReason::None;
    bool haveWatchHit_ = false;
    WatchHit lastWatchHit_{};
    // Kind of the watchpoint spec behind lastWatchHit_ — selects the
    // watch:/rwatch:/awatch: stop-reply field.
    WatchKind lastWatchKind_ = WatchKind::Write;
    bool stepOverMode_ = false;
    bool killed_ = false;
    bool detached_ = false;
    // Last reset() parameters — reused by vRun (empty filename) to
    // restart the same program.
    Addr lastEntry_ = 0;
    std::vector<uint64_t> lastArgs_;
    // qXfer:exec-file:read payload + argv[] from A packets/vRun args.
    std::string execFile_;
    std::vector<std::string> hostArgs_;
    // Raw auxv annex bytes (little-endian; ELF32 = 8-byte pairs,
    // ELF64 = 16-byte pairs) last written to the emulated stack by
    // applyArgv — the payload served by qXfer:auxv:read. Empty until
    // the first argv layout.
    std::vector<uint8_t> auxvBytes_;
    // ELF-derived annex data, extracted from execFile_ by
    // ensureElfInfo() (see above). Cached per execFile_ path.
    struct ElfAnnexInfo {
        bool loaded = false;   // execFile_ parsed successfully
        Addr entry = 0;        // e_entry (AT_ENTRY fallback: lastEntry_)
        Addr phdr = 0;         // vaddr of program header table (AT_PHDR)
        uint32_t phnum = 0;    // e_phnum (AT_PHNUM)
        uint32_t phent = 0;    // e_phentsize (AT_PHENT; sizeof Elf32_Phdr)
        // (section vaddr -> SHF_* flags) for SHF_ALLOC sections, used
        // to classify emulator regions in the memory-map annex.
        std::vector<std::pair<Addr, uint32_t>> sectionFlags;
    };
    mutable std::string elfInfoPath_;
    mutable bool elfInfoTried_ = false;
    mutable ElfAnnexInfo elfInfo_{};
    // argv layout bookkeeping: resetGen_ bumps on every reset()
    // (new invocation); argvGen_ records the generation the stack
    // argc/argv layout was last applied for. argvDirty_ is set whenever
    // hostArgs_ changes (each `A` packet sets ONE element, so several
    // packets arrive per invocation — the layout must be rebuilt for
    // every one, not just the first of a generation).
    uint64_t resetGen_ = 0;
    uint64_t argvGen_ = ~0ull;
    bool argvDirty_ = false;
    // Stack address the argv block is anchored below — the sp captured
    // at the first applyArgv of the current generation, so the
    // per-`A`-packet re-applies rewrite the same slot instead of
    // sinking sp once per packet (reg(2) is already our lowered sp by
    // then and must not feed back into the anchor).
    Addr argvAnchor_ = 0;
    // Reverse-debugging state: reverseOn_ latches once qSupported (or
    // a bs/bc packet) negotiates it; traceCap_ bounds the Emulator
    // trace started by ensureTrace() (0 = reverse disabled).
    bool reverseOn_ = false;
    uint64_t traceCap_ = 65536;

    // Z0/Z1 software breakpoints (pc match) live in dbgBackend_ —
    // IDebuggerBackend::breakpoints()/addBreakpoint()/etc. They are
    // host configuration: the server never calls dbgBackend_->reset(),
    // so they survive GdbRspServer::reset() like before.
    // Z2/Z3/Z4 watchpoint specs mirrored into Emulator::watchpoints_.
    struct WatchSpec {
        Addr addr;
        uint32_t size;
        WatchKind kind;
    };
    std::vector<WatchSpec> watchSpecs_;
};

}  // namespace dc
