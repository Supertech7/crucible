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
//   handshake    qSupported, QStartNoAckMode, vMustReplyEmpty, qAttached,
//                qC, qfThreadInfo/qsThreadInfo (single thread "1"),
//                Hg/Hc thread selection (accepted, no-op).
//   registers    g/G (x0-x31 + pc, 32-bit LE words — see note below),
//                p/P single-register access.
//   memory       m/M/X byte-granular little-endian access.
//   control      c/s continue/step, vCont?/vCont;c;s, k kill, D detach.
//   breakpoints  Z0/z0 + Z1/z1 -> a pc-match software breakpoint set
//                (checked before every step; the interpreter cannot
//                trap, so "hardware" breakpoints are emulated the same
//                way). Z2/Z3/Z4 -> Emulator watchpoints (write/read/
//                access) mapped onto WatchKind.
//   stops        T05 sigtrap replies with thread:1, W00 on clean halt
//                (kEmuHalt), T0b on memory fault, watchpoint stop
//                details exposed via lastWatchHit().
//
// Register-file width assumption: the `g`/`G`/`p`/`P` packets describe
// 33 little-endian 32-bit words — x0..x31 followed by pc. This matches
// the RV32IMC ILP32 target; f-registers and CSRs are NOT included (a
// target description / qXfer:features:read is future work). `G`
// accepts the pc word but discards it: Emulator exposes no pc setter
// (see "Known limitations").
//
// Known limitations (documented, not bugs):
//   * No pc write: `G` ignores the trailing pc word, `P` on reg 32
//     returns E02, and address-qualified continue/step
//     (`c<addr>`, `s<addr>`, `vCont;*:addr`) return E02 because
//     Emulator has no setPc hook. Workaround available to embedders:
//     call GdbRspServer::reset(entry) — reset() is the only pc writer.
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
    // first (equivalent to reset() then serve()). Returns 0 on clean
    // shutdown, 1 on transport failure.
    int serve(Addr entry, const std::vector<uint32_t>& args = {});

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
    std::string cmdRegRead(const std::string& arg);         // pNN
    std::string cmdRegWrite(const std::string& arg);        // PNN=VV
    std::string cmdMemRead(const std::string& arg);         // m..
    std::string cmdMemWrite(const std::string& arg);        // M..
    std::string cmdMemWriteBin(const std::string& arg);     // X..
    std::string cmdContinue(const std::string& arg, bool step);
    std::string cmdVCont(const std::string& arg);
    std::string runTarget(bool singleStep);

    std::string stopReply() const;
    bool bpHit(Addr pc) const;
    void syncWatchpoints();  // rebuild Emulator watchpoints from spec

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
    bool stepOverMode_ = false;
    bool killed_ = false;
    bool detached_ = false;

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
