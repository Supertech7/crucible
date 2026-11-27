#pragma once

// GDB Remote Serial Protocol (RSP) server for the RV32IMC Emulator
// (BUILD_PLAN Phase 5). Library-first: the packet layer, command
// dispatch, and an abstract byte transport live here; a TCP listener /
// `--gdb PORT` CLI flag can wrap GdbTransport later without touching
// this file.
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
// Register-file width assumption: the `g`/`G`/`p`/`P` packets describe
// 33 little-endian 32-bit words — x0..x31 followed by pc. This matches
// the RV32IMC ILP32 target; f-registers and CSRs are NOT included
// (qXfer:features:read serves a minimal org.gnu.gdb.riscv.cpu-only
// target description — extending g/G would break the 33-reg contract).
// FPU/CSR access is provided out-of-band via qRcmd monitor commands
// (`monitor freg N`, `monitor setfreg N V`, `monitor csr A`,
// `monitor setcsr A V`, `monitor help` — see cmdQCmd). `G` writes the
// pc word via Emulator::setPc and `P` on reg 32 (pc) does the same;
// x0 writes are silently dropped by setReg's zero-register masking.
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
//     step-over-breakpoint behavior).
//   * stepOver (Emulator::stepOver) is available via
//     setStepOverMode() for hosts that want call-step-over semantics;
//     RSP `s`/`vCont;s` remain single-instruction steps.
//   * Watchpoints do not interrupt Emulator::step mid-instruction;
//     they are detected between steps (fine-grained enough for the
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
// Server
// ---------------------------------------------------------------------------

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
    // `io` carries the RSP byte stream; `emu` is the machine to debug.
    // The server does NOT reset the emulator — call reset() (or pass
    // entry/args to serve()) before the target is expected to run.
    GdbRspServer(GdbTransport& io, Emulator& emu);

    // Resets the emulator to `entry` (args -> a0..a7, ra = kEmuHalt,
    // sp = stack top) and clears debugger-side state (breakpoints are
    // kept — they survive resets like gdb breakpoints do; watchpoint
    // hit history is cleared by Emulator::reset). After this the target
    // is stopped at Entry and `?` reports T05.
    void reset(Addr entry, const std::vector<uint32_t>& args = {});

    // Blocking serve loop: reads packets until detach (D), kill (k),
    // transport EOF, or a fatal framing error. Resets the emulator
    // first (equivalent to reset() then serve()). `execFile`, when
    // non-empty, is served to GDB over qXfer:exec-file:read (same as
    // calling setExecFile() before serve()). Returns 0 on clean
    // shutdown, 1 on transport failure.
    int serve(Addr entry, const std::vector<uint32_t>& args = {},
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
    size_t breakpointCount() const { return breakpoints_.size(); }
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
    // qXfer:auxv:read chunk: serves auxvPairs_ as RAW binary
    // little-endian u32 (type,value) pairs — the annex is NOT XML.
    // Bytes that are framing-significant on the wire ($ # } *) are
    // '}'-escaped. Empty reply payload 'l' when no argv layout (and
    // hence no auxv) has been applied yet.
    std::string cmdAuxvRead(uint64_t off, uint64_t len);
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
    Emulator& emu_;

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
    std::vector<uint32_t> lastArgs_;
    // qXfer:exec-file:read payload + argv[] from A packets/vRun args.
    std::string execFile_;
    std::vector<std::string> hostArgs_;
    // Flat ELF32 auxv pairs (a_type,a_val u32s, AT_NULL-terminated)
    // last written to the emulated stack by applyArgv — the payload
    // served by qXfer:auxv:read. Empty until the first argv layout.
    std::vector<uint32_t> auxvPairs_;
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

    // Z0/Z1 software breakpoints (pc match).
    std::vector<Addr> breakpoints_;
    // Z2/Z3/Z4 watchpoint specs mirrored into Emulator::watchpoints_.
    struct WatchSpec {
        Addr addr;
        uint32_t size;
        WatchKind kind;
    };
    std::vector<WatchSpec> watchSpecs_;
};

}  // namespace dc
