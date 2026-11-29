// GDB Remote Serial Protocol (RSP) server — see include/dc/gdbrsp.hpp
// for the protocol scope, register-width assumptions, and documented
// limitations. Single-threaded, all-stop mode over an abstract
// GdbTransport byte stream.
//
// Packet framing recap (implemented in readPacket/sendPacket):
//   host->stub : $<payload>#<2 hex csum>   stub->host : same, plus
//   '+'/'-' ack/nak flow control in both directions, bare '?' (status
//   request), '!' (extended mode -> OK), Ctrl-C 0x03 (interrupt ->
//   stop reply). Payloads may use `*c n` run-length encoding and `}`
//   (0x7d) escapes — both are decoded after checksum verification.
//   Our replies are always sent uncompressed; generated payloads never
//   contain '$', '#', '}', or '*'.

#include "dc/gdbrsp.hpp"
#include "dc/debugger.hpp"  // IDebuggerBackend/GdbEmuBackend view

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <deque>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <set>

namespace dc {
namespace {

// ---- small helpers ---------------------------------------------------------

bool isHex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}
int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
std::string hexLower(uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%llx",
                  static_cast<unsigned long long>(v));
    return buf;
}
// Lowercase hex encoding of raw bytes (qRcmd replies, qThreadExtraInfo).
std::string hexEncode(const std::string& bytes) {
    static const char* k = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const unsigned char c : bytes) {
        out += k[c >> 4];
        out += k[c & 15];
    }
    return out;
}
// Writes `data` little-endian-agnostic (byte order preserved) to the
// machine in <=8-byte chunks. Returns false on the first failed write.
bool putMemBytes(GdbEmu& emu, Addr addr, const void* data, size_t len) {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    size_t off = 0;
    while (off < len) {
        const uint32_t n = static_cast<uint32_t>(std::min<size_t>(len - off, 8));
        uint64_t v = 0;
        for (uint32_t i = 0; i < n; ++i)
            v |= static_cast<uint64_t>(p[off + i]) << (8 * i);
        if (!emu.writeMem(addr + off, n, v)) return false;
        off += n;
    }
    return true;
}
// Parses a hex number starting at pos; advances `end` past it.
bool parseHex(const std::string& s, size_t pos, size_t& end,
              uint64_t& out, size_t maxDigits = 16) {
    size_t i = pos;
    uint64_t v = 0;
    size_t n = 0;
    while (i < s.size() && n < maxDigits && isHex(s[i])) {
        v = (v << 4) | static_cast<uint64_t>(hexVal(s[i]));
        ++i;
        ++n;
    }
    if (n == 0) return false;
    out = v;
    end = i;
    return true;
}
// "addr,len" with addr/len in hex, both fields required, nothing after.
bool parseAddrLen(const std::string& s, Addr& addr, uint64_t& len) {
    size_t end = 0;
    if (!parseHex(s, 0, end, addr)) return false;
    if (end >= s.size() || s[end] != ',') return false;
    size_t end2 = end + 1;
    if (!parseHex(s, end + 1, end2, len)) return false;
    return end2 == s.size();
}

// ---- ELF-derived annex data (auxv phdr fields, memory-map perms) ---------
//
// The emulator exposes only region base/size, not ELF permissions or
// program-header metadata, so the server re-reads those facts from the
// exec-file image itself (ensureElfInfo). SHF_*/PT_* values match the
// ELF32 spec (program_view.hpp documents the SHF_* bit values).
constexpr uint32_t kPT_LOAD = 1;
constexpr uint32_t kSHF_WRITE = 0x1;
constexpr uint32_t kSHF_ALLOC = 0x2;

// Maps an ELF file offset to its load-time virtual address through the
// PT_LOAD segments — the inverse of ElfFile::view()'s segment fallback.
// Used to read ELF header fields (e_phoff/e_phentsize/e_phnum) that sit
// at file offsets no section names.
std::optional<Addr> fileOffsetToVaddr(const ElfFile& elf, uint64_t foff) {
    for (const auto& seg : elf.segments()) {
        if (seg.type != kPT_LOAD) continue;
        if (foff >= seg.offset && foff < seg.offset + seg.filesz)
            return seg.vaddr + static_cast<Addr>(foff - seg.offset);
    }
    return std::nullopt;
}

// Reads an ELF32 header field (u16/u32) located at file offset `foff`
// via the PT_LOAD vaddr mapping; nullopt when not covered by a loaded
// segment (e.g. header-less synthetic images).
template <typename ReadFn>
auto elfHeaderField(const ElfFile& elf, uint64_t foff, ReadFn read)
    -> decltype(read(elf, Addr{0})) {
    auto v = fileOffsetToVaddr(elf, foff);
    if (!v) return decltype(read(elf, Addr{0})){std::nullopt};
    return read(elf, *v);
}

// ---- target description -----------------------------------------------------
//
// The qXfer:features:read XML is generated per-request from the active
// adapter's regDesc() table (see GdbRspServer::buildTargetXml), so each
// arch serves its own GDB-conventional register layout. The RV32 table
// below reproduces the historical hand-written description exactly:
// org.gnu.gdb.riscv.cpu with x0..x31 + pc in g/G/p/P wire order
// (ABI names; position n < 32 is xN, pc is regnum 32). No FPU/CSR/
// vector features — the emulator does not expose them.

// Single-threaded thread list for qXfer:threads:read.
const char kThreadsXml[] =
    "<threads><thread id=\"1\"/></threads>";

// ---- in-memory pipe transport ----------------------------------------------

struct PipeState {
    std::mutex mu;
    std::condition_variable cv[2];
    std::deque<uint8_t> buf[2];
    bool closed[2] = {false, false};
};

class PipeEnd : public GdbTransport {
public:
    PipeEnd(std::shared_ptr<PipeState> st, int idx)
        : st_(std::move(st)), idx_(idx) {}
    bool read(uint8_t* buf, size_t n) override {
        std::unique_lock<std::mutex> lk(st_->mu);
        auto& q = st_->buf[idx_];
        // buf[idx_] is fed by the peer end (1-idx_); EOF is signaled by
        // the peer's closed flag.
        st_->cv[idx_].wait(lk, [&] {
            return !q.empty() || st_->closed[1 - idx_];
        });
        size_t got = 0;
        while (got < n && !q.empty()) {
            buf[got++] = q.front();
            q.pop_front();
        }
        if (got < n) return false;  // peer closed mid-read
        return true;
    }
    bool write(const uint8_t* buf, size_t n) override {
        {
            std::lock_guard<std::mutex> lk(st_->mu);
            if (st_->closed[1 - idx_]) return false;
            auto& q = st_->buf[1 - idx_];
            q.insert(q.end(), buf, buf + n);
        }
        st_->cv[1 - idx_].notify_all();
        return true;
    }
    ~PipeEnd() override {
        {
            std::lock_guard<std::mutex> lk(st_->mu);
            st_->closed[idx_] = true;
        }
        st_->cv[1 - idx_].notify_all();
    }
private:
    std::shared_ptr<PipeState> st_;
    int idx_;
};

}  // namespace

GdbPipe GdbPipe::create() {
    auto st = std::make_shared<PipeState>();
    return GdbPipe{std::make_unique<PipeEnd>(st, 0),
                   std::make_unique<PipeEnd>(st, 1)};
}

// ---------------------------------------------------------------------------
// Rv32GdbEmu — GdbEmu adapter over dc::Emulator
// ---------------------------------------------------------------------------

namespace {

// RV32ILP32 register table: 33 little-endian 32-bit words — x0..x31
// (ABI names) then pc. Reproduces the historical g/G/p/P contract and
// the org.gnu.gdb.riscv.cpu target description exactly.
const std::vector<GdbRegDesc>& rv32RegDesc() {
    static const std::vector<GdbRegDesc> kRegs = {
        {"zero", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"ra", 32, "code_ptr", "org.gnu.gdb.riscv.cpu"},
        {"sp", 32, "data_ptr", "org.gnu.gdb.riscv.cpu"},
        {"gp", 32, "data_ptr", "org.gnu.gdb.riscv.cpu"},
        {"tp", 32, "data_ptr", "org.gnu.gdb.riscv.cpu"},
        {"t0", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"t1", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"t2", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"fp", 32, "data_ptr", "org.gnu.gdb.riscv.cpu"},
        {"s1", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"a0", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"a1", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"a2", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"a3", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"a4", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"a5", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"a6", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"a7", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"s2", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"s3", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"s4", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"s5", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"s6", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"s7", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"s8", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"s9", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"s10", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"s11", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"t3", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"t4", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"t5", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"t6", 32, "int", "org.gnu.gdb.riscv.cpu"},
        {"pc", 32, "code_ptr", "org.gnu.gdb.riscv.cpu"},
    };
    return kRegs;
}

}  // namespace

// Defined with the command helpers below; used by cmdFaultReply and
// cmdSetArgs before its definition point.
static bool hexDecode(const std::string& hex, std::string& out);

const std::vector<GdbRegDesc>& Rv32GdbEmu::regDesc() const {
    return rv32RegDesc();
}

bool Rv32GdbEmu::regRead(int idx, uint8_t* out, size_t nbytes) const {
    if (idx < 0 || idx >= 33 || nbytes > 4) return false;
    uint32_t v = 0;
    if (idx < 32) {
        v = emu_.reg(static_cast<uint32_t>(idx));
    } else {
        v = static_cast<uint32_t>(emu_.pc());
    }
    for (size_t i = 0; i < nbytes; ++i)
        out[i] = static_cast<uint8_t>(v >> (8 * i));
    return true;
}

bool Rv32GdbEmu::regWrite(int idx, const uint8_t* in, size_t nbytes) {
    if (idx < 0 || idx >= 33 || nbytes > 8) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < nbytes; ++i)
        v |= static_cast<uint64_t>(in[i]) << (8 * i);
    if (idx == 32) {
        emu_.setPc(v);
    } else {
        // idx == 0 (x0): setReg masks it back to 0 — write is a no-op.
        emu_.setReg(static_cast<uint32_t>(idx), static_cast<uint32_t>(v));
    }
    return true;
}

void Rv32GdbEmu::reset(Addr entry, const std::vector<uint64_t>& args) {
    std::vector<uint32_t> a32;
    a32.reserve(args.size());
    for (uint64_t a : args) a32.push_back(static_cast<uint32_t>(a));
    emu_.reset(entry, a32);
}

// Classifies the Emulator::step() fault (rc -1) that produced the
// current Fault stop into an RSP signal number (hex field of the T
// stop reply): SIGSEGV 0xb for bad memory accesses/fetches, SIGILL
// 0x4 for illegal or reserved encodings. The emulator exposes no
// fault kind/address, so this is a heuristic built from two facts
// step() leaves behind: on a fault pc still points at the faulting
// instruction, and InsnInfo::len is 0 only when the fault happened
// before the instruction decoded (misaligned pc, fetch failure, or a
// reserved compressed halfword). For decoded instructions the raw
// encoding is re-fetched and its major opcode checked: opcodes that
// cannot touch memory (ALU/branch/jump/system/OP-FP) faulting means
// a bad encoding -> SIGILL; load/store/AMO/FP-memory opcodes get
// SIGSEGV (an illegal field combo inside them is misclassified —
// documented limitation; the emulator does not say which check
// failed). Div-by-zero never faults (RV32 semantics yield sentinel
// results), so SIGFPE cannot occur.
uint8_t Rv32GdbEmu::faultSignal() const {
    constexpr uint8_t kSigIll = 0x4;
    constexpr uint8_t kSigSegv = 0xb;
    const Addr pc = emu_.pc();
    const uint32_t ilen = emu_.lastInsn().len;
    if (ilen == 0) {
        // Fetch/decode-stage fault.
        if (pc & 1) return kSigSegv;  // misaligned fetch: access fault
        uint64_t hw = 0;
        if (!emu_.readMem(pc, 2, hw)) return kSigSegv;  // fetch fault
        if ((hw & 3) != 3) {
            // Compressed halfword: a reserved encoding is SIGILL; a
            // successful expand cannot have faulted at this stage.
            uint32_t w = 0;
            return expandCompressed(static_cast<uint16_t>(hw), w)
                       ? kSigSegv
                       : kSigIll;
        }
        uint64_t w64 = 0;
        if (!emu_.readMem(pc, 4, w64)) return kSigSegv;  // 4B fetch fault
        return kSigIll;  // unreachable; conservative
    }
    // Decoded instruction faulted: recover the encoding to classify.
    uint32_t w = 0;
    if (ilen == 2) {
        uint64_t hw = 0;
        if (!emu_.readMem(pc, 2, hw) ||
            !expandCompressed(static_cast<uint16_t>(hw), w))
            return kSigSegv;
    } else {
        uint64_t w64 = 0;
        if (!emu_.readMem(pc, 4, w64)) return kSigSegv;
        w = static_cast<uint32_t>(w64);
    }
    switch (w & 0x7f) {
        // Loads/stores/AMO/FP loads+stores: a fault here is a bad data
        // access in the overwhelmingly common case.
        case 0x03: case 0x23: case 0x2f: case 0x07: case 0x27:
        case 0x43: case 0x47: case 0x4b: case 0x4f:
            return kSigSegv;
        // Everything else that can appear in decoded form — ALU,
        // branches, jumps, SYSTEM, OP-FP, and unknown opcodes —
        // cannot fault on memory, so -1 means an illegal encoding.
        default:
            return kSigIll;
    }
}

// ---------------------------------------------------------------------------
// GdbEmuBackend — non-owning IDebuggerBackend over a borrowed GdbEmu
// ---------------------------------------------------------------------------
//
// The view backend that lets GdbRspServer route its continue path and
// Z0/Z1 breakpoint set through the unified debugger contract
// (IDebuggerBackend, dc/debugger.hpp) instead of a private step loop.
// It forwards every machine access to the same GdbEmu the server
// holds and owns only the debugger-side state the GdbEmu interface
// does not expose — the pc-match breakpoint set and the last hit —
// exactly like EmuDebuggerBackend (src/debugger_backend.cpp). That
// class cannot be reused here: it lives in lib dc_gdbemu and dc
// cannot link it (dc_arm_emu/dc_x64_emu/dc_rv64_emu reach back into
// dc — a static-lib cycle), so the small step-loop/breakpoint logic
// is duplicated deliberately. Differences from EmuDebuggerBackend,
// all documented rather than faked:
//   * lastError() is "" — GdbEmu exposes faultSignal() but no engine
//     diagnostic string.
//   * symbols() is empty and entry()/args() track reset() calls only —
//     the RSP server has no open-time image/symbol channel.
//   * stepOver() is real only on the RV32 adapter (GdbEmu::stepOver is
//     dc::Emulator::stepOver there; the 64-bit adapters inherit the
//     step() default, which would silently degrade — so it stays
//     rc -4 via supportsStepOver()).
//   * stepOut() uses the ABI link register — "ra" on RISC-V, "x30" on
//     AArch64 — snapshot-then-step-until-pc (the same heuristic
//     EmuDebuggerBackend::stepOut uses; see debugger.hpp). x86-64 has
//     no link register -> rc -4.

namespace {

constexpr uint64_t kBackendStepOutBudget = 10000000;  // == kStepBudget

std::string gdbEmuArchName(GdbEmuArch a) {
    switch (a) {
        case GdbEmuArch::RV32: return "rv32";
        case GdbEmuArch::RV64: return "rv64";
        case GdbEmuArch::AARCH64: return "aarch64";
        case GdbEmuArch::X64: return "x86-64";
    }
    return "unknown";
}

}  // namespace

class GdbEmuBackend final : public IDebuggerBackend {
public:
    explicit GdbEmuBackend(GdbEmu& emu)
        : emu_(emu), arch_(gdbEmuArchName(emu.arch())) {}

    const char* name() const override { return "emu"; }
    std::string archName() const override { return arch_; }
    bool supportsWatchpoints() const override {
        return emu_.watchpointsSupported();
    }
    bool supportsReverse() const override { return emu_.reverseSupported(); }
    bool supportsStepOver() const override {
        // Only the RV32 adapter overrides GdbEmu::stepOver with real
        // call-step-over semantics; elsewhere it is step() in
        // disguise, so report unsupported rather than degrade.
        return emu_.arch() == GdbEmuArch::RV32;
    }
    bool supportsStepOut() const override { return arch_ != "x86-64"; }
    bool supportsBreakpoints() const override { return true; }

    const std::vector<GdbRegDesc>& regDesc() const override {
        return emu_.regDesc();
    }
    bool regRead(int idx, uint8_t* out, size_t nbytes) const override {
        return emu_.regRead(idx, out, nbytes);
    }
    bool regWrite(int idx, const uint8_t* in, size_t nbytes) override {
        return emu_.regWrite(idx, in, nbytes);
    }
    Addr pc() const override { return emu_.pc(); }
    void setPc(Addr pc) override { emu_.setPc(pc); }
    uint64_t steps() const override { return emu_.steps(); }
    bool readMem(Addr addr, uint32_t size, uint64_t& out) const override {
        return emu_.readMem(addr, size, out);
    }
    bool writeMem(Addr addr, uint32_t size, uint64_t val) override {
        return emu_.writeMem(addr, size, val);
    }
    size_t regionCount() const override { return emu_.regionCount(); }
    Addr regionBase(size_t i) const override { return emu_.regionBase(i); }
    uint64_t regionSize(size_t i) const override { return emu_.regionSize(i); }
    bool regionWritable(size_t i) const override {
        return emu_.regionWritable(i);
    }

    void reset(Addr entry,
               const std::vector<uint64_t>& args) override {
        emu_.reset(entry, args);
        entry_ = entry;
        args_ = args;
        // Same rule as EmuDebuggerBackend: breakpoints die with the run.
        breakpoints_.clear();
        lastBpHit_ = 0;
    }

    DebugRunResult stepN(uint64_t n) override {
        const uint64_t cur = emu_.steps();
        const uint64_t target =
            n > ~uint64_t{0} - cur ? ~uint64_t{0} : cur + n;
        return runToStepTarget(target);
    }
    DebugRunResult run(uint64_t maxSteps) override {
        return runToStepTarget(maxSteps);
    }
    DebugRunResult stepOver() override {
        if (!supportsStepOver()) return unsupportedResult();
        const size_t hitsBefore = emu_.watchHits().size();
        const int rc = emu_.stepOver();
        DebugRunResult r;
        r.rc = rc;
        r.pc = emu_.pc();
        r.steps = emu_.steps();
        if (rc == 0) {
            if (emu_.watchpointsSupported() &&
                emu_.watchHits().size() > hitsBefore) {
                r.rc = -5;
            } else if (!breakpoints_.empty() &&
                       breakpoints_.count(emu_.pc()) != 0) {
                lastBpHit_ = emu_.pc();
                r.rc = -6;
            }
        }
        return r;
    }
    DebugRunResult stepOut() override {
        // Identical algorithm to EmuDebuggerBackend::stepOut — the
        // link-register snapshot-then-step loop (see debugger.hpp).
        if (!supportsStepOut()) return unsupportedResult();
        const char* linkName = arch_ == "aarch64" ? "x30" : "ra";
        const auto& descs = emu_.regDesc();
        int linkIdx = -1;
        for (size_t i = 0; i < descs.size(); ++i) {
            if (std::strcmp(descs[i].name, linkName) == 0) {
                linkIdx = static_cast<int>(i);
                break;
            }
        }
        if (linkIdx < 0) return unsupportedResult();
        const uint64_t retPc = emu_.regValue(linkIdx);

        const uint64_t cur = emu_.steps();
        const uint64_t target = kBackendStepOutBudget > ~uint64_t{0} - cur
                                    ? ~uint64_t{0}
                                    : cur + kBackendStepOutBudget;
        const bool watch = emu_.watchpointsSupported();
        const size_t hitsBefore = watch ? emu_.watchHits().size() : 0;
        const bool bps = !breakpoints_.empty();
        int rc = 0;
        while (emu_.steps() < target) {
            if (emu_.pc() == retPc) break;  // returned to the caller
            const uint64_t before = emu_.steps();
            rc = emu_.step();
            if (rc != 0 || emu_.steps() == before) break;
            if (watch && emu_.watchHits().size() > hitsBefore) {
                rc = -5;
                break;
            }
            if (bps && breakpoints_.count(emu_.pc()) != 0) {
                lastBpHit_ = emu_.pc();
                rc = -6;
                break;
            }
        }
        if (rc == 0 && emu_.steps() >= target && emu_.pc() != retPc)
            rc = -2;
        DebugRunResult r;
        r.rc = rc;
        r.pc = emu_.pc();
        r.steps = emu_.steps();
        return r;
    }

    bool addBreakpoint(Addr addr) override {
        return breakpoints_.insert(addr).second;
    }
    bool removeBreakpoint(Addr addr) override {
        const bool removed = breakpoints_.erase(addr) != 0;
        lastBpHit_ = 0;
        return removed;
    }
    void clearBreakpoints() override {
        breakpoints_.clear();
        lastBpHit_ = 0;
    }
    std::vector<Addr> breakpoints() const override {
        return std::vector<Addr>(breakpoints_.begin(), breakpoints_.end());
    }
    Addr lastBreakpointHit() const override { return lastBpHit_; }

    bool addWatchpoint(Addr addr, uint32_t size,
                       WatchKind kind) override {
        return emu_.addWatchpoint(addr, size, kind);
    }
    void clearWatchpoints() override { emu_.clearWatchpoints(); }
    void clearWatchHits() override { emu_.clearWatchHits(); }
    const std::deque<WatchHit>& watchHits() const override {
        return emu_.watchHits();
    }

    bool rewind(uint64_t nSteps) override { return emu_.rewind(nSteps); }
    bool rewindTo(Addr pc) override { return emu_.rewindTo(pc); }
    bool tracing() const override { return emu_.tracing(); }
    bool enableReverse(uint64_t capacity) override {
        if (capacity == 0 || !emu_.reverseSupported() || emu_.tracing())
            return false;
        emu_.startTrace(TraceMode::WritesOnly, capacity);
        return true;
    }

    const std::vector<std::pair<std::string, Addr>>&
    symbols() const override {
        static const std::vector<std::pair<std::string, Addr>> empty;
        return empty;
    }
    Addr entry() const override { return entry_; }
    const std::vector<uint64_t>& args() const override { return args_; }
    std::string lastError() const override { return ""; }

private:
    DebugRunResult unsupportedResult() const {
        DebugRunResult r;
        r.rc = -4;
        r.pc = emu_.pc();
        r.steps = emu_.steps();
        return r;
    }
    // Same loop as EmuDebuggerBackend::runToStepTarget: step until the
    // cumulative counter reaches `target` or a terminal rc /
    // watchpoint growth / breakpoint landing stops it.
    DebugRunResult runToStepTarget(uint64_t target) {
        DebugRunResult r;
        int rc = 0;
        const bool watch = emu_.watchpointsSupported();
        const size_t hitsBefore = watch ? emu_.watchHits().size() : 0;
        const bool bps = !breakpoints_.empty();
        while (emu_.steps() < target) {
            const uint64_t before = emu_.steps();
            rc = emu_.step();
            if (rc != 0 || emu_.steps() == before) break;
            if (watch && emu_.watchHits().size() > hitsBefore) {
                rc = -5;
                break;
            }
            if (bps && breakpoints_.count(emu_.pc()) != 0) {
                lastBpHit_ = emu_.pc();
                rc = -6;
                break;
            }
        }
        r.rc = rc;
        r.pc = emu_.pc();
        r.steps = emu_.steps();
        return r;
    }

    GdbEmu& emu_;
    std::string arch_;
    std::set<Addr> breakpoints_;
    Addr lastBpHit_ = 0;
    Addr entry_ = 0;
    std::vector<uint64_t> args_;
};

// ---------------------------------------------------------------------------
// GdbRspServer
// ---------------------------------------------------------------------------

GdbRspServer::GdbRspServer(GdbTransport& io, GdbEmu& emu)
    : io_(io), emu_(emu),
      dbgBackend_(std::make_unique<GdbEmuBackend>(emu_)) {}

GdbRspServer::GdbRspServer(GdbTransport& io, Emulator& emu)
    : io_(io),
      ownedEmu_(std::make_unique<Rv32GdbEmu>(emu)),
      emu_(*ownedEmu_),
      dbgBackend_(std::make_unique<GdbEmuBackend>(emu_)) {}

GdbRspServer::~GdbRspServer() = default;

IDebuggerBackend& GdbRspServer::debuggerBackend() { return *dbgBackend_; }

size_t GdbRspServer::breakpointCount() const {
    return dbgBackend_->breakpoints().size();
}

void GdbRspServer::reset(Addr entry, const std::vector<uint64_t>& args) {
    emu_.reset(entry, args);
    lastEntry_ = entry;
    lastArgs_ = args;
    ++resetGen_;  // new invocation: re-apply argv layout on next run
    started_ = true;
    lastStop_ = GdbStopReason::Entry;
    haveWatchHit_ = false;
    killed_ = false;
    detached_ = false;
    auxvBytes_.clear();  // stack (and its auxv) is gone after reset
    // Breakpoints and watchpoint specs intentionally survive reset —
    // they are host configuration, not machine state.
    if (reverseOn_) ensureTrace();  // reset() dropped the trace
}

bool GdbRspServer::hasBreakpoint(Addr addr) const {
    // The Z0/Z1 set lives in the IDebuggerBackend view (single source
    // of truth shared with the continue path).
    const auto bps = dbgBackend_->breakpoints();
    return std::find(bps.begin(), bps.end(), addr) != bps.end();
}

bool GdbRspServer::bpHit(Addr pc) const { return hasBreakpoint(pc); }

WatchKind GdbRspServer::watchKindForHit(const WatchHit& hit) const {
    // WatchHit::watchAddr is the matching watchpoint's base address;
    // find its spec to learn the configured direction. First match
    // wins (overlapping watchpoints at one address are an edge case).
    for (const auto& w : watchSpecs_)
        if (w.addr == hit.watchAddr) return w.kind;
    // No spec found (shouldn't happen — hits only come from
    // watchSpecs_-mirrored Emulator watchpoints): infer from the
    // access direction.
    return hit.write ? WatchKind::Write : WatchKind::Read;
}

void GdbRspServer::syncWatchpoints() {
    // Only the RV32 adapter has engine-level watchpoints; on the
    // 64-bit targets Z2/Z3/Z4 already fail at the dispatch layer, so
    // this is never reached with watchSpecs_ non-empty there.
    if (!emu_.watchpointsSupported()) return;
    // Engine has no per-watchpoint removal, so any change rebuilds
    // the whole set. Watch hits already recorded stay in the FIFO —
    // runTarget() clears it before each run anyway.
    emu_.clearWatchpoints();
    for (const auto& w : watchSpecs_)
        emu_.addWatchpoint(w.addr, w.size, w.kind);
}

// ---------------------------------------------------------------------------
// Framing
// ---------------------------------------------------------------------------

uint8_t GdbRspServer::payloadChecksum(const std::string& raw) {
    uint32_t sum = 0;
    for (const unsigned char c : raw) sum += c;
    return static_cast<uint8_t>(sum & 0xff);
}

std::string GdbRspServer::decodePayload(const std::string& raw) {
    // Single pass: `}` escapes and `*` RLE markers are recognized only
    // in unescaped position, so an escaped '}' or '*' can't be
    // misinterpreted. RLE expands `*c n` to c repeated n+1 times.
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size();) {
        const char c = raw[i];
        if (c == '}' && i + 1 < raw.size()) {
            out += static_cast<char>(raw[i + 1] ^ 0x20);
            i += 2;
        } else if (c == '*' && i + 2 < raw.size()) {
            const char ch = raw[i + 1];
            const unsigned count = static_cast<unsigned char>(raw[i + 2]);
            out.append(count + 1, ch);
            i += 3;
        } else {
            out += c;
            ++i;
        }
    }
    return out;
}

void GdbRspServer::sendPacket(const std::string& payload) {
    // Replies are plain (no RLE): all binary fields are hex-encoded and
    // payloads never contain '$', '#', '}', or '*'.
    char sumBuf[3];
    const uint8_t sum = payloadChecksum(payload);
    sumBuf[0] = "0123456789abcdef"[sum >> 4];
    sumBuf[1] = "0123456789abcdef"[sum & 15];
    sumBuf[2] = '\0';

    std::string frame;
    frame.reserve(payload.size() + 5);
    frame += '$';
    frame += payload;
    frame += '#';
    frame += sumBuf;
    lastTx_ = payload;
    io_.write(reinterpret_cast<const uint8_t*>(frame.data()), frame.size());
}

// Reads until one complete, checksum-valid packet arrives. ACKs for
// our packets ('+'), NAKs ('-' -> resend lastTx_), bare '?'/'!'/Ctrl-C
// escapes, and noise bytes are all handled inline; only the decoded
// payload is returned. Returns false on transport EOF/fatal error.
bool GdbRspServer::readPacket(std::string& payload) {
    uint8_t b = 0;
    for (;;) {
        // ---- wait for a packet start (or an escape) ----
        bool gotDollar = false;
        for (;;) {
            if (!io_.read(&b, 1)) return false;
            switch (b) {
                case '+':
                    continue;  // ACK for a packet we sent
                case '-':
                    if (!lastTx_.empty()) sendPacket(lastTx_);
                    continue;
                case '?':
                    sendPacket(stopReply());
                    continue;
                case '!':
                    sendPacket("OK");  // extended mode
                    continue;
                case 0x03:
                    sendPacket(stopReply());  // Ctrl-C interrupt
                    continue;
                case '$':
                    gotDollar = true;
                    break;
                default:
                    continue;  // stray noise byte
            }
            if (gotDollar) break;
        }

        // ---- collect packet body until '#' ----
        std::string raw;
        raw.reserve(64);
        bool terminated = false;
        while (io_.read(&b, 1)) {
            if (b == '#') {
                terminated = true;
                break;
            }
            if (b == '$') {
                // Peer restarted mid-packet; drop what we have.
                raw.clear();
                continue;
            }
            if (raw.size() > (1u << 20)) return false;  // runaway packet
            raw += static_cast<char>(b);
        }
        if (!terminated) return false;

        uint8_t c0 = 0, c1 = 0;
        if (!io_.read(&c0, 1) || !io_.read(&c1, 1)) return false;
        const int hi = hexVal(static_cast<char>(c0));
        const int lo = hexVal(static_cast<char>(c1));
        if (hi < 0 || lo < 0 ||
            ((hi << 4) | lo) != payloadChecksum(raw)) {
            // Bad checksum (or non-hex digits): NAK and wait for the
            // peer's retransmission.
            const char nak = '-';
            io_.write(reinterpret_cast<const uint8_t*>(&nak), 1);
            continue;
        }

        // Valid packet: ACK unless the peer negotiated no-ack mode.
        if (!noAckMode_) {
            const char ack = '+';
            io_.write(reinterpret_cast<const uint8_t*>(&ack), 1);
        }
        payload = decodePayload(raw);
        return true;
    }
}

int GdbRspServer::serve(Addr entry, const std::vector<uint64_t>& args,
                        const std::string& execFile) {
    if (!execFile.empty()) execFile_ = execFile;
    reset(entry, args);
    std::string payload;
    for (;;) {
        if (!readPacket(payload)) return 1;  // EOF / transport error
        const std::string reply = dispatch(payload);
        sendPacket(reply);
        if (killed_ || detached_) return 0;
    }
}

// ---------------------------------------------------------------------------
// Stop replies
// ---------------------------------------------------------------------------

// 'F' packet from the host — F<sig><addr>[;<reg>=<val>...]. The F
// packet is normally a stub->host fault-reply variant carrying
// register values; GDB never sends it, but scripted hosts/tests may.
// Tolerant best-effort handling: the leading hex blob (signal+fault
// address packed as one hex run) is validated but not interpreted —
// the engines expose no siginfo channel — and each ';'-separated
// field is applied as a P-style register write "regnum=value" where
// regnum indexes the adapter's regDesc() table. The value is a hex
// integer for regs up to 8 bytes wide; wider regs (x86-64 xmm/st)
// take exactly width*2 hex chars of little-endian bytes. Reply OK on
// success, E01 on malformed input. We still EMIT T stop replies
// (universally supported).
std::string GdbRspServer::cmdFaultReply(const std::string& arg) {
    if (arg.empty()) return "E01";
    size_t pos = 0;
    while (pos < arg.size() && isHex(arg[pos])) ++pos;  // sig+addr blob
    const auto& descs = emu_.regDesc();
    while (pos < arg.size()) {
        if (arg[pos] != ';') return "E01";
        const size_t fieldStart = pos + 1;
        const size_t eq = arg.find('=', fieldStart);
        const size_t semi = arg.find(';', fieldStart);
        const size_t fieldEnd =
            semi == std::string::npos ? arg.size() : semi;
        if (eq == std::string::npos || eq >= fieldEnd) return "E01";
        uint64_t reg = 0;
        size_t end = 0;
        if (!parseHex(arg, fieldStart, end, reg) || end != eq)
            return "E01";
        if (reg >= descs.size()) return "E01";
        const std::string valHex = arg.substr(eq + 1, fieldEnd - eq - 1);
        if (!regWriteHex(static_cast<int>(reg), valHex)) return "E01";
        if (semi == std::string::npos) break;
        pos = semi;
    }
    return "OK";
}

std::string GdbRspServer::stopReply() const {
    switch (lastStop_) {
        case GdbStopReason::Exit:
            return "W00";  // clean exit (pc reached kEmuHalt)
        case GdbStopReason::Fault: {
            // Signal-classified fault reply: 'T' + lowercase-hex signal
            // + thread field (RSP stop-reply packet; there is no
            // standard field for a fault address, so none is sent).
            // The signal comes from the adapter's faultSignal() —
            // arch-specific heuristics documented per adapter.
            return std::string("T") + hexLower(emu_.faultSignal()) +
                   "thread:1;";
        }
        case GdbStopReason::Watchpoint:
            if (haveWatchHit_) {
                // Standard watchpoint stop reason (GDB manual, "Stop
                // Reply Packets"): `watch:ADDR;` for a Z2 write
                // watchpoint, `rwatch:ADDR;` for Z3 read, `awatch:ADDR;`
                // for Z4 access — the field value is the watched
                // address as a single hex number (NOT addr:size).
                const char* key = "watch";
                if (lastWatchKind_ == WatchKind::Read) key = "rwatch";
                if (lastWatchKind_ == WatchKind::ReadWrite) key = "awatch";
                return std::string("T05") + key + ":" +
                       hexLower(lastWatchHit_.watchAddr) + ";thread:1;";
            }
            return "T05thread:1;";
        case GdbStopReason::ReplayEnd:
            // Standard "start of replay log" stop (GDB manual, Stop
            // Reply Packets): reverse execution ran off the oldest
            // retained trace record.
            return "T05replaylog:begin;thread:1;";
        case GdbStopReason::None:
        case GdbStopReason::Entry:
        case GdbStopReason::Step:
        case GdbStopReason::Continue:
        case GdbStopReason::Breakpoint:
        case GdbStopReason::Syscall:
        case GdbStopReason::Budget:
        default:
            return "T05thread:1;";  // SIGTRAP
    }
}

// Runs the target until a stop condition. `singleStep` executes exactly
// one instruction (or one stepOver when stepOverMode_ is set); the
// continue path runs through the IDebuggerBackend view's run() — the
// pc-match breakpoint set and the watch-hit FIFO live there, so `c`/
// `C`/vCont;c get the same stop conditions the old inline loop had.
// Returns the stop reply payload.
std::string GdbRspServer::runTarget(bool singleStep) {
    if (!started_) {
        // dispatch()-only use without reset(): start at pc 0 is almost
        // certainly a fault — report it rather than looping forever.
        lastStop_ = GdbStopReason::Fault;
        return stopReply();
    }
    if (exited()) {
        // Already at kEmuHalt: further run commands report exit again.
        lastStop_ = GdbStopReason::Exit;
        return stopReply();
    }

    maybeApplyArgv();  // lay out A/vRun argv on the stack once per run

    emu_.clearWatchHits();
    haveWatchHit_ = false;

    if (!singleStep) {
        // Continue: IDebuggerBackend::run() loops emu_.step() until a
        // terminal rc, a watchpoint hit (-5), a breakpoint landing
        // (-6 — the insn there has NOT run), or the step budget. The
        // resume-pc breakpoint skip falls out naturally: the backend
        // checks breakpoints only AFTER a step, so an instruction at
        // the resume pc executes once (gdb's step-over-bp rule).
        const DebugRunResult r = dbgBackend_->run(~uint64_t{0});
        // Watchpoint hits outrank every rc — the old loop checked the
        // FIFO before classifying step()'s return, so a faulting step
        // that also recorded a hit still reported Watchpoint.
        if (!emu_.watchHits().empty()) {
            lastWatchHit_ = emu_.watchHits().back();
            lastWatchKind_ = watchKindForHit(lastWatchHit_);
            haveWatchHit_ = true;
            lastStop_ = GdbStopReason::Watchpoint;
            return stopReply();
        }
        if (r.rc == 1) {
            lastStop_ = GdbStopReason::Exit;
        } else if (r.rc == -1 || r.rc == -4) {
            // -1 fault / -4 unsupported insn (64-bit engines): both
            // surface as signal-classified Fault stops.
            lastStop_ = GdbStopReason::Fault;
        } else if (r.rc == -3) {
            lastStop_ = GdbStopReason::Syscall;
        } else if (r.rc == -6) {
            lastStop_ = GdbStopReason::Breakpoint;
        } else if (r.rc == -5) {
            // Unreachable (the FIFO check above fires first) but kept
            // honest if the deque is ever cleared between run and here.
            lastStop_ = GdbStopReason::Watchpoint;
        } else {  // -2 budget, rc 0 no-progress, or unexpected codes
            lastStop_ = GdbStopReason::Budget;
        }
        return stopReply();
    }

    // Single-step: kept on the direct emu_ path — `s` deliberately does
    // NOT stop when the stepped instruction LANDS on a breakpoint (the
    // old loop returned Step unconditionally on rc 0), and
    // stepOverMode_ needs GdbEmu::stepOver which the backend contract
    // only honors on rv32.
    const Addr resumePc = emu_.pc();
    bool firstIter = true;

    for (;;) {
        if (!(firstIter && emu_.pc() == resumePc) && bpHit(emu_.pc())) {
            lastStop_ = GdbStopReason::Breakpoint;
            return stopReply();
        }
        firstIter = false;

        const int rc =
            stepOverMode_ ? emu_.stepOver() : emu_.step();

        if (!emu_.watchHits().empty()) {
            lastWatchHit_ = emu_.watchHits().back();
            lastWatchKind_ = watchKindForHit(lastWatchHit_);
            haveWatchHit_ = true;
            lastStop_ = GdbStopReason::Watchpoint;
            return stopReply();
        }
        if (rc == 0) {
            lastStop_ = GdbStopReason::Step;
            return stopReply();
        }
        if (rc == 1) {
            lastStop_ = GdbStopReason::Exit;
        } else if (rc == -1 || rc == -4) {
            // -1 fault / -4 unsupported insn (64-bit engines): both
            // surface as signal-classified Fault stops.
            lastStop_ = GdbStopReason::Fault;
        } else if (rc == -3) {
            lastStop_ = GdbStopReason::Syscall;
        } else {  // -2 budget, or any unexpected code
            lastStop_ = GdbStopReason::Budget;
        }
        return stopReply();
    }
}

// ---------------------------------------------------------------------------
// Command handlers
// ---------------------------------------------------------------------------

std::string GdbRspServer::cmdStop() { return stopReply(); }

// Total byte width of the g/G register blob (sum of regDesc widths).
size_t GdbRspServer::regsBlobBytes() const {
    size_t n = 0;
    for (const auto& d : emu_.regDesc()) n += d.bits / 8;
    return n;
}

std::string GdbRspServer::cmdRegsRead() {
    // 'g': every register in regDesc() order, each little-endian at
    // its own width (RV32: 33x4=132B; AArch64: 33x8+4=268B;
    // x86-64: 532B incl. 80-bit x87 and 128-bit xmm slots).
    const auto& descs = emu_.regDesc();
    static const char* k = "0123456789abcdef";
    std::string out;
    out.reserve(regsBlobBytes() * 2);
    for (size_t i = 0; i < descs.size(); ++i) {
        const size_t w = descs[i].bits / 8;
        std::vector<uint8_t> b(w);
        if (!emu_.regRead(static_cast<int>(i), b.data(), w)) return "E01";
        for (size_t j = 0; j < w; ++j) {
            out += k[b[j] >> 4];
            out += k[b[j] & 15];
        }
    }
    return out;
}

std::string GdbRspServer::cmdRegsWrite(const std::string& hex) {
    // 'G': same layout as `g`. Each reg's hex field is its width*2
    // little-endian bytes; writes go through regWrite (pc/rip
    // included — they are ordinary table entries).
    const auto& descs = emu_.regDesc();
    if (hex.size() != regsBlobBytes() * 2) return "E01";
    size_t pos = 0;  // hex-char offset
    for (size_t i = 0; i < descs.size(); ++i) {
        const size_t w = descs[i].bits / 8;
        std::vector<uint8_t> b(w);
        for (size_t j = 0; j < w; ++j) {
            const int hi = hexVal(hex[pos++]);
            const int lo = hexVal(hex[pos++]);
            if (hi < 0 || lo < 0) return "E01";
            b[j] = static_cast<uint8_t>((hi << 4) | lo);
        }
        if (!emu_.regWrite(static_cast<int>(i), b.data(), w)) return "E01";
    }
    return "OK";
}

std::string GdbRspServer::cmdRegRead(const std::string& arg) {
    uint64_t n = 0;
    size_t end = 0;
    if (!parseHex(arg, 0, end, n) || end != arg.size()) return "E01";
    const auto& descs = emu_.regDesc();
    if (n >= descs.size()) return "E01";
    const size_t w = descs[n].bits / 8;
    std::vector<uint8_t> b(w);
    if (!emu_.regRead(static_cast<int>(n), b.data(), w)) return "E01";
    static const char* k = "0123456789abcdef";
    std::string out;
    out.reserve(w * 2);
    for (size_t j = 0; j < w; ++j) {
        out += k[b[j] >> 4];
        out += k[b[j] & 15];
    }
    return out;
}

bool GdbRspServer::regWriteHex(int reg, const std::string& valHex) {
    const size_t width = emu_.regDesc()[reg].bits / 8;
    if (valHex.size() == width * 2) {
        // Exact-width field: raw register bytes in target order
        // (little-endian) — the encoding GDB uses for p/P/g/G.
        std::string bytes;
        if (!hexDecode(valHex, bytes)) return false;
        return emu_.regWrite(reg,
                             reinterpret_cast<const uint8_t*>(bytes.data()),
                             bytes.size());
    }
    // Lenient shorthand: any other length is parsed as an integer
    // register value and stored little-endian ("P1=2a" == 0x2a).
    uint64_t v = 0;
    size_t vend = 0;
    if (!parseHex(valHex, 0, vend, v) || vend != valHex.size())
        return false;
    if (width > 8) return false;  // integer shorthand can't fill >64b
    uint8_t b[8];
    for (size_t i = 0; i < width; ++i)
        b[i] = static_cast<uint8_t>(v >> (8 * i));
    return emu_.regWrite(reg, b, width);
}

std::string GdbRspServer::cmdRegWrite(const std::string& arg) {
    // P<regnum>=<hexvalue>
    const size_t eq = arg.find('=');
    if (eq == std::string::npos) return "E01";
    uint64_t n = 0;
    size_t end = 0;
    if (!parseHex(arg, 0, end, n) || end != eq) return "E01";
    const auto& descs = emu_.regDesc();
    if (n >= descs.size()) return "E01";
    return regWriteHex(static_cast<int>(n), arg.substr(eq + 1))
               ? "OK"
               : "E01";
}

std::string GdbRspServer::cmdMemRead(const std::string& arg) {
    Addr addr = 0;
    uint64_t len = 0;
    if (!parseAddrLen(arg, addr, len)) return "E01";
    // Cap reply size: 2*len hex chars must stay reasonable.
    if (len == 0 || len > (1u << 20)) return "E01";
    static const char* k = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (uint64_t off = 0; off < len;) {
        const uint32_t n =
            static_cast<uint32_t>(std::min<uint64_t>(len - off, 8));
        uint64_t v = 0;
        if (!emu_.readMem(addr + off, n, v)) return "E01";
        for (uint32_t i = 0; i < n; ++i) {
            out += k[(v >> (8 * i + 4)) & 0xf];
            out += k[(v >> (8 * i)) & 0xf];
        }
        off += n;
    }
    return out;
}

std::string GdbRspServer::cmdMemWrite(const std::string& arg) {
    // M<addr>,<len>:<hexdata>
    Addr addr = 0;
    uint64_t len = 0;
    size_t colon = arg.find(':');
    if (colon == std::string::npos) return "E01";
    if (!parseAddrLen(arg.substr(0, colon), addr, len)) return "E01";
    if (len == 0 || len > (1u << 20)) return "E01";
    const std::string& hex = arg.substr(colon + 1);
    if (hex.size() != len * 2) return "E01";
    // Decode to bytes first (a bad hex digit must not leave a partial
    // write), then commit in <=8-byte Emulator::writeMem chunks — each
    // chunk is atomic across a region edge.
    std::string bytes(static_cast<size_t>(len), '\0');
    for (uint64_t i = 0; i < len; ++i) {
        const int hi = hexVal(hex[2 * i]);
        const int lo = hexVal(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return "E01";
        bytes[static_cast<size_t>(i)] =
            static_cast<char>((hi << 4) | lo);
    }
    if (!putMemBytes(emu_, addr, bytes.data(), bytes.size())) return "E01";
    return "OK";
}

std::string GdbRspServer::cmdMemWriteBin(const std::string& arg) {
    // X<addr>,<len>:<binary> — `}` escapes and RLE were already decoded
    // by the packet layer.
    Addr addr = 0;
    uint64_t len = 0;
    size_t colon = arg.find(':');
    if (colon == std::string::npos) return "E01";
    if (!parseAddrLen(arg.substr(0, colon), addr, len)) return "E01";
    if (len == 0 || len > (1u << 20)) return "E01";
    const std::string data = arg.substr(colon + 1);
    if (data.size() != len) return "E01";
    // Same <=8-byte chunked commit as M: atomic per chunk, no partial
    // store inside a chunk.
    if (!putMemBytes(emu_, addr, data.data(), data.size())) return "E01";
    return "OK";
}

std::string GdbRspServer::resumeAt(Addr addr, bool step) {
    emu_.setPc(addr);
    return runTarget(step);
}

std::string GdbRspServer::cmdContinue(const std::string& arg, bool step) {
    // c / s with optional trailing hex address (address-qualified
    // resume: set pc, then run).
    if (!arg.empty()) {
        uint64_t addr = 0;
        size_t end = 0;
        if (!parseHex(arg, 0, end, addr) || end != arg.size())
            return "E01";
        return resumeAt(addr, step);
    }
    return runTarget(step);
}

std::string GdbRspServer::cmdContinueSig(const std::string& arg,
                                         bool step) {
    // C<sig>[;addr] / S<sig>[;addr]: resume delivering a signal. The
    // emulator has no signal-injection path — the signal is accepted
    // and ignored; an optional ";<addr>" sets the resume pc.
    const size_t semi = arg.find(';');
    const std::string sigPart = arg.substr(0, semi);
    if (sigPart.empty()) return "E01";
    uint64_t sig = 0;
    size_t end = 0;
    if (!parseHex(sigPart, 0, end, sig) || end != sigPart.size())
        return "E01";
    (void)sig;
    if (semi == std::string::npos) return runTarget(step);
    uint64_t addr = 0;
    if (!parseHex(arg, semi + 1, end, addr) || end != arg.size())
        return "E01";
    return resumeAt(addr, step);
}

// Decodes a hex string to bytes (pairs of hex digits); returns false on
// odd length or non-hex input.
static bool hexDecode(const std::string& hex, std::string& out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int hi = hexVal(hex[i]);
        const int lo = hexVal(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out += static_cast<char>((hi << 4) | lo);
    }
    return true;
}

std::string GdbRspServer::cmdSetArgs(const std::string& arg) {
    // A arglen,argnum,arg — per the RSP spec each `A` packet sets ONE
    // argv element: arglen = size of the decoded arg in bytes (some
    // stubs report hex-char count — both are accepted leniently),
    // argnum = argv[] index (0 is the program name), arg = hex bytes.
    // GDB sends one `A` packet per argument, so entries ACCUMULATE
    // across packets (they persist until the next vRun/reset-boundary
    // arg set — see cmdVRun). For tolerance a single packet may carry
    // several comma-separated triples.
    //
    // A bare `A` (empty payload) clears the stored argv — a stub-side
    // extension; it also zeroes a0/a1 when the target is started so a
    // previously applied layout does not linger.
    if (arg.empty()) {
        hostArgs_.clear();
        auxvBytes_.clear();
        argvGen_ = resetGen_;  // nothing left to (re)apply
        argvDirty_ = false;
        if (started_ &&
            (emu_.arch() == GdbEmuArch::RV32 ||
             emu_.arch() == GdbEmuArch::RV64)) {
            // RISC-V convention only (RV32 AND RV64): a0/a1 carried
            // argc/argv. The other 64-bit targets keep argc on the
            // stack ([sp]/[rsp]) — clearing argv storage there would
            // mean rewriting the laid-out block, which the next
            // applyArgv does anyway.
            const int a0 = regIndexByName("a0");
            const int a1 = regIndexByName("a1");
            if (a0 >= 0) emu_.setRegValue(a0, 0);
            if (a1 >= 0) emu_.setRegValue(a1, 0);
        }
        return "OK";
    }
    // Parse all triples into a pending list first so a malformed packet
    // leaves the stored argv untouched.
    std::vector<std::pair<uint64_t, std::string>> pending;
    size_t pos = 0;
    while (pos < arg.size()) {
        const size_t c1 = arg.find(',', pos);
        if (c1 == std::string::npos) return "E01";
        const size_t c2 = arg.find(',', c1 + 1);
        if (c2 == std::string::npos) return "E01";
        const size_t c3 = arg.find(',', c2 + 1);
        const std::string lenS = arg.substr(pos, c1 - pos);
        const std::string numS = arg.substr(c1 + 1, c2 - c1 - 1);
        const std::string argS =
            c3 == std::string::npos ? arg.substr(c2 + 1)
                                    : arg.substr(c2 + 1, c3 - c2 - 1);
        uint64_t argLen = 0, argNum = 0;
        size_t end = 0;
        if (!parseHex(lenS, 0, end, argLen) || end != lenS.size())
            return "E01";
        if (!parseHex(numS, 0, end, argNum) || end != numS.size())
            return "E01";
        if (argNum > 0xffff || argLen > (1u << 20)) return "E01";
        std::string decoded;
        if (!hexDecode(argS, decoded)) return "E01";
        // arglen sanity: accept it as byte count or hex-char count.
        if (argLen != decoded.size() && argLen != argS.size())
            return "E01";
        pending.emplace_back(argNum, std::move(decoded));
        if (c3 == std::string::npos) break;
        pos = c3 + 1;
    }
    for (auto& e : pending) {
        if (static_cast<size_t>(e.first) >= hostArgs_.size())
            hostArgs_.resize(static_cast<size_t>(e.first) + 1);
        hostArgs_[static_cast<size_t>(e.first)] = std::move(e.second);
    }
    argvDirty_ = true;  // argv content changed: rebuild the layout
    maybeApplyArgv();
    return "OK";
}

// Writes hostArgs_ onto the emulated stack in the standard
// initial-process-image form and points the argument registers at it:
//
//   low -> [argc][argv0..argvN-1][NULL][envp=NULL]
//          [auxv pairs][16B AT_RANDOM block] <- sp
//   high-> [arg strings, each NUL-terminated]
//
// The block is built just below the current sp (which reset() primes
// to the stack top): strings go in first at the highest addresses,
// then the pointer header below them, and sp is moved to the header
// so subsequent pushes can never overwrite argv. Pointer width and
// auxv pair size follow the target (4-byte words / 8-byte pairs on
// RV32, 8-byte words / 16-byte pairs on RV64/AArch64/x86-64).
//
// Register effects per arch (Linux initial-process conventions):
//   RV32/RV64 a0 = argc, a1 = &argv[0], a2..a7 = 0, sp -> block
//            (the RISC-V psABI passes argc/argv in registers on BOTH
//            ILP32 and LP64 — same convention, wider words).
//   AArch64  sp -> block only (the arm64 kernel zeroes the arg regs;
//            _start reads argc/argv from [sp]).
//   x86-64   rsp -> block only (SysV _start reads [rsp] = argc).
//
// auxv contents: RISC-V serves the AT_PHDR/PHENT/PHNUM pairs
// (ELF32-derived via ensureElfInfo — the ELF64 case reports 0 since
// only the ELF32 parser is wired)/PAGESZ/ENTRY/RANDOM/NULL.
// The other 64-bit targets omit the phdr trio — ensureElfInfo only
// parses ELF32, so those values would be fabricated; PAGESZ/ENTRY/
// RANDOM/NULL are still emitted. Best-effort: any failed writeMem
// aborts with the registers untouched.
bool GdbRspServer::applyArgv(Addr anchor) {
    const size_t n = hostArgs_.size();
    const bool is32 = (emu_.arch() == GdbEmuArch::RV32);
    const bool isRv =
        (emu_.arch() == GdbEmuArch::RV32 || emu_.arch() == GdbEmuArch::RV64);
    const uint32_t word = is32 ? 4u : 8u;  // pointer/word size
    // ELF-derived auxv values (program headers, entry). Without a
    // loadable exec-file the phdr fields degrade to 0 and AT_ENTRY
    // falls back to the reset entry — both are honest "unknown"
    // values a Linux auxv consumer tolerates.
    ensureElfInfo();
    const uint64_t entry = elfInfo_.loaded ? elfInfo_.entry : lastEntry_;

    // AT_RANDOM gets the address of the 16-byte random block appended
    // after the pairs; the block contents are a deterministic
    // splitmix64 stream seeded by the stack address (the engines have
    // no entropy source; the kernel only requires 16
    // unpredictable-looking bytes).
    struct AuxPair {
        uint64_t type;
        uint64_t val;
    };
    std::vector<AuxPair> pairs;
    pairs.reserve(7);
    if (isRv) {
        pairs.push_back({3, elfInfo_.phdr});   // AT_PHDR
        pairs.push_back({4, elfInfo_.phent});  // AT_PHENT
        pairs.push_back({5, elfInfo_.phnum});  // AT_PHNUM
    }
    pairs.push_back({6, 0x1000});             // AT_PAGESZ
    pairs.push_back({9, entry});              // AT_ENTRY
    const size_t randomPair = pairs.size();
    pairs.push_back({25, 0});                 // AT_RANDOM (patched)
    pairs.push_back({0, 0});                  // AT_NULL

    // Pointer header: argc + argv[] + argv-NULL + envp-NULL + auxv
    // (each auxv pair is two words).
    const uint64_t hdrWords = 1 + n + 1 + 1 + 2 * pairs.size();
    // 16-byte AT_RANDOM block after the words, 16-aligned.
    const uint64_t rndOff = (hdrWords * word + 15) & ~15ull;
    const uint64_t hdrBytes = rndOff + 16;
    // String bytes (each + NUL) plus the pointer header.
    uint64_t strBytes = 0;
    for (const auto& s : hostArgs_) strBytes += s.size() + 1;
    if (strBytes + hdrBytes > (1ull << 20)) return false;  // absurd argv

    uint64_t cursor = anchor & ~15ull;  // anchor, 16-aligned
    if (strBytes + hdrBytes + 16 > cursor) return false;   // underflow

    // Pass 1: lay out string addresses top-down.
    struct StrRef {
        uint64_t addr;
        const std::string* s;
    };
    std::vector<StrRef> strs;
    strs.reserve(n);
    for (const auto& s : hostArgs_) {
        const uint64_t len = s.size() + 1;
        if (cursor < len) return false;
        cursor -= len;
        strs.push_back(StrRef{cursor, &s});
    }
    // Pass 2: pointer header below the strings, 16-aligned.
    cursor &= ~15ull;
    if (cursor < hdrBytes) return false;
    cursor -= hdrBytes;
    const uint64_t base = cursor;
    const uint64_t randomAddr = base + rndOff;
    pairs[randomPair].val = randomAddr;

    // Pass 3: write everything. Strings first (NUL included), then the
    // header words and the AT_RANDOM block. Any failure aborts before
    // registers are touched.
    for (const auto& e : strs) {
        const std::string& s = *e.s;
        if (!s.empty() &&
            !putMemBytes(emu_, e.addr, s.data(), s.size()))
            return false;
        if (!emu_.writeMem(e.addr + s.size(), 1, 0)) return false;
    }
    uint64_t rng = (randomAddr ^ 0x9e3779b97f4a7c15ull) + emu_.steps();
    uint8_t rnd[16];
    for (int i = 0; i < 16; i += 8) {
        rng += 0x9e3779b97f4a7c15ull;
        uint64_t z = rng;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
        z ^= z >> 31;
        for (int j = 0; j < 8; ++j)
            rnd[i + j] = static_cast<uint8_t>(z >> (8 * j));
    }
    if (!putMemBytes(emu_, randomAddr, rnd, sizeof(rnd))) return false;

    uint64_t w = 0;
    auto putW = [&](uint64_t off, uint64_t val) {
        if (w != 0) return;  // sticky failure
        w = emu_.writeMem(base + off, word, val) ? 0 : 1;
    };
    putW(0, static_cast<uint64_t>(n));                    // argc
    for (size_t i = 0; i < n; ++i)
        putW(static_cast<uint64_t>(word * (1 + i)), strs[i].addr);
    putW(static_cast<uint64_t>(word * (1 + n)), 0);       // argv NULL
    putW(static_cast<uint64_t>(word * (2 + n)), 0);       // envp NULL
    // auxv pairs start after argc+argv+NULL+envp-NULL.
    for (size_t i = 0; i < pairs.size(); ++i) {
        putW(static_cast<uint64_t>(word * (3 + n + 2 * i)), pairs[i].type);
        putW(static_cast<uint64_t>(word * (4 + n + 2 * i)), pairs[i].val);
    }
    if (w != 0) return false;

    // Remember the pairs for qXfer:auxv:read (raw binary annex):
    // (type,value) each `word` bytes, little-endian.
    auxvBytes_.clear();
    auxvBytes_.reserve(pairs.size() * 2 * word);
    for (const auto& p : pairs) {
        for (uint32_t half = 0; half < 2; ++half) {
            const uint64_t v = half == 0 ? p.type : p.val;
            for (uint32_t i = 0; i < word; ++i)
                auxvBytes_.push_back(
                    static_cast<uint8_t>(v >> (8 * i)));
        }
    }

    const auto setRegByName = [&](const char* name, uint64_t v) {
        const int idx = regIndexByName(name);
        if (idx >= 0) emu_.setRegValue(idx, v);
    };
    if (isRv) {
        setRegByName("sp", base);                 // sp -> argc
        setRegByName("a0", static_cast<uint64_t>(n));   // argc
        setRegByName("a1", base + word);           // &argv[0]
        for (const char* r : {"a2", "a3", "a4", "a5", "a6", "a7"})
            setRegByName(r, 0);
    } else {
        // 64-bit Linux convention: argc/argv live on the stack only.
        setRegByName(emu_.arch() == GdbEmuArch::AARCH64 ? "sp" : "rsp",
                     base);
    }
    return true;
}

void GdbRspServer::maybeApplyArgv() {
    if (!started_ || hostArgs_.empty()) return;
    const bool newGen = (argvGen_ != resetGen_);
    if (!newGen && !argvDirty_) return;
    argvGen_ = resetGen_;
    argvDirty_ = false;
    // Anchor the block below sp captured at the FIRST apply of this
    // generation: later applies (one per `A` packet) reuse it so they
    // rewrite the SAME stack slot — sp already points at our own
    // lowered value by then and must not feed back into the anchor.
    if (newGen) {
        const int spIdx = regIndexByName(
            emu_.arch() == GdbEmuArch::X64 ? "rsp" : "sp");
        argvAnchor_ = spIdx >= 0 ? emu_.regValue(spIdx) : 0;
    }
    applyArgv(argvAnchor_);  // best-effort
}

std::string GdbRspServer::cmdVRun(const std::string& arg) {
    // vRun;<filename>[;<argument>]... — `arg` is everything after
    // "vRun;": hex-encoded fields separated by ';'. The stub cannot
    // load a different ELF: an empty filename means "re-run the
    // current program" (reset to the last entry/args, stopped at
    // entry); a filename matching execFile_ is treated the same. Any
    // other filename -> unsupported (empty reply). Trailing fields are
    // the program arguments: they replace hostArgs_ (argv[0] = the
    // filename when one is given, else the first argument) and are
    // laid out on the stack like `A`-packet argv at the next run.
    const size_t firstSep = arg.find(';');
    const std::string fileHex =
        firstSep == std::string::npos ? arg : arg.substr(0, firstSep);
    std::string file;
    if (!fileHex.empty() && !hexDecode(fileHex, file)) return "E01";
    if (!file.empty() && file != execFile_) return "";

    // Decode the argument fields up front so a bad packet changes
    // nothing.
    std::vector<std::string> vArgs;
    if (firstSep != std::string::npos) {
        size_t pos = firstSep + 1;
        while (pos <= arg.size()) {
            const size_t next = arg.find(';', pos);
            const std::string field =
                next == std::string::npos ? arg.substr(pos)
                                          : arg.substr(pos, next - pos);
            std::string decoded;
            if (!field.empty() && !hexDecode(field, decoded)) return "E01";
            vArgs.push_back(std::move(decoded));
            if (next == std::string::npos) break;
            pos = next + 1;
        }
    }

    if (!started_) {
        lastStop_ = GdbStopReason::Fault;
        return stopReply();
    }
    reset(lastEntry_, lastArgs_);
    // New invocation boundary: the vRun argument list IS the argv for
    // this run (empty -> no string args; numeric reset() args still
    // apply to a0..a7).
    hostArgs_.clear();
    if (!file.empty()) hostArgs_.push_back(file);
    for (auto& s : vArgs) hostArgs_.push_back(std::move(s));
    argvDirty_ = !hostArgs_.empty();
    maybeApplyArgv();
    return stopReply();
}

std::string GdbRspServer::cmdVCont(const std::string& arg) {
    if (arg == "vCont?") return "vCont;c;C;s;S;t;r";
    if (arg == "vMustReplyEmpty") return "";
    if (arg.rfind("vCont;", 0) != 0) return "E01";
    // Actions are ';'-separated: c, C<sig>, s, S<sig>, t, r<start>,<end>.
    // Single-threaded stub: only the first action is meaningful; extras
    // (including thread ids) are ignored.
    const std::string rest = arg.substr(6);
    const size_t semi = rest.find(';');
    std::string action = rest.substr(0, semi);
    // Optional per-action thread qualifier "<action>[:arg]:<tid>" —
    // multi-threaded stubs qualify each vCont action with the target
    // thread id. Single-threaded here: accept (and ignore) the
    // canonical ids "1" plus the wildcard selectors "0"/"-1"; any
    // other tid is left in place so the arg parser rejects it (E01).
    {
        const size_t c = action.rfind(':');
        if (c != std::string::npos && c != 0) {
            const std::string t = action.substr(c + 1);
            if (t == "1" || t == "0" || t == "-1") action.resize(c);
        }
    }
    char op = action.empty() ? '\0' : action[0];
    const std::string tail = action.size() > 1 ? action.substr(1) : "";

    // Validate the optional argument: `c:addr`/`s:addr` are
    // address-qualified resumes (set pc, then run);
    // `C<sig>[:addr]`/`S<sig>[:addr]` carry a signal number we accept
    // and ignore, plus an optional resume address; bare `c`/`s` take
    // nothing.
    if (op == 'c' || op == 'C' || op == 's' || op == 'S') {
        const bool isStep = (op == 's' || op == 'S');
        if (op == 'c' || op == 's') {
            if (tail.empty()) return runTarget(isStep);
            if (tail[0] != ':') return "E01";
            uint64_t addr = 0;
            size_t e = 0;
            if (!parseHex(tail, 1, e, addr) || e != tail.size())
                return "E01";
            return resumeAt(addr, isStep);
        }
        // C/S: <sig> or <sig>:<addr>
        if (tail.empty()) return "E01";
        const size_t colon = tail.find(':');
        uint64_t sig = 0;
        size_t end = 0;
        const std::string sigPart = tail.substr(0, colon);
        if (!parseHex(sigPart, 0, end, sig) || end != sigPart.size())
            return "E01";
        (void)sig;
        if (colon == std::string::npos) return runTarget(isStep);
        uint64_t addr = 0;
        size_t e2 = colon + 1;
        if (!parseHex(tail, colon + 1, e2, addr) || e2 != tail.size())
            return "E01";
        return resumeAt(addr, isStep);
    }
    if (op == 't') {
        // "Stop" action — all-stop mode: the target is already stopped,
        // so this is just a stop-reply request.
        return tail.empty() ? stopReply() : "E01";
    }
    if (op == 'r') {
        // Range step: r<start>,<end> (hex). Empty range == single step.
        uint64_t start = 0, end = 0;
        if (!parseAddrLen(tail, start, end)) return "E01";
        return cmdVContRange(start, end);
    }
    return "E01";
}

// vCont;r<start>,<end> — range stepping (GDB uses it for nexti-style
// stepping). Step once, then keep stepping while the pc stays inside
// [start, end); a stop reply is sent when the pc leaves the range or
// any other stop condition (breakpoint, watchpoint, halt, fault,
// budget) fires. start == end degenerates to a single step.
std::string GdbRspServer::cmdVContRange(uint64_t start, uint64_t end) {
    if (!started_) {
        lastStop_ = GdbStopReason::Fault;
        return stopReply();
    }
    if (exited()) {
        lastStop_ = GdbStopReason::Exit;
        return stopReply();
    }
    maybeApplyArgv();
    const Addr resumePc = emu_.pc();
    bool firstIter = true;
    emu_.clearWatchHits();
    haveWatchHit_ = false;
    for (;;) {
        const Addr pc = emu_.pc();
        if (!(firstIter && pc == resumePc) && bpHit(pc)) {
            lastStop_ = GdbStopReason::Breakpoint;
            return stopReply();
        }
        firstIter = false;
        const int rc = emu_.step();
        if (!emu_.watchHits().empty()) {
            lastWatchHit_ = emu_.watchHits().back();
            lastWatchKind_ = watchKindForHit(lastWatchHit_);
            haveWatchHit_ = true;
            lastStop_ = GdbStopReason::Watchpoint;
            return stopReply();
        }
        if (rc == 1) {
            lastStop_ = GdbStopReason::Exit;
        } else if (rc == -1 || rc == -4) {
            lastStop_ = GdbStopReason::Fault;
        } else if (rc == -3) {
            lastStop_ = GdbStopReason::Syscall;
        } else if (rc == -2) {
            lastStop_ = GdbStopReason::Budget;
        } else if (rc == 0) {
            const Addr npc = emu_.pc();
            if (npc < start || npc >= end) {
                lastStop_ = GdbStopReason::Continue;
                return stopReply();
            }
            continue;
        } else {
            lastStop_ = GdbStopReason::Budget;
        }
        return stopReply();
    }
}

// qXfer:<annex>:read:<obj>:<off>,<len> — object transfer reads.
// Supported annexes: features (target description XML), threads
// (single-thread XML), libraries (empty list). exec-file and anything
// else returns an empty reply (annex unsupported). Replies are
// chunked: 'm' + data when more remains, 'l' + data on the last chunk.
std::string GdbRspServer::cmdQXferRead(const std::string& p) {
    // p starts with "qXfer:" (or "QXfer:" — treat both the same).
    const size_t annexStart = 6;
    const size_t readPos = p.find(":read:", annexStart);
    if (readPos == std::string::npos) return "";
    const std::string annex = p.substr(annexStart, readPos - annexStart);
    const std::string spec = p.substr(readPos + 6);
    const size_t colon = spec.rfind(':');
    if (colon == std::string::npos) return "E01";
    const std::string range = spec.substr(colon + 1);
    const size_t comma = range.find(',');
    if (comma == std::string::npos) return "E01";
    uint64_t off = 0, len = 0;
    size_t end = 0;
    if (!parseHex(range, 0, end, off) || end != comma) return "E01";
    size_t end2 = comma + 1;
    if (!parseHex(range, comma + 1, end2, len) || end2 != range.size())
        return "E01";

    const char* data = nullptr;
    size_t dlen = 0;
    std::string dynData;  // backing store for generated annex payloads
    const std::string obj = spec.substr(0, colon);
    if (annex == "features") {
        // Any object name is accepted (gdb asks for "target.xml"); the
        // stub has exactly one target description — generated from the
        // adapter's register table so g/G/p/P and the XML can never
        // disagree about the layout.
        dynData = buildTargetXml();
        data = dynData.data();
        dlen = dynData.size();
    } else if (annex == "threads" && (obj.empty() || obj == "read")) {
        // GDB requests `qXfer:threads:read::off,len` — the annex object
        // name is EMPTY per the qXfer threads-read spec ("read" is also
        // accepted for stubs/clients that use it).
        data = kThreadsXml;
        dlen = sizeof(kThreadsXml) - 1;
    } else if (annex == "libraries" && (obj.empty() || obj == "read")) {
        // No shared libraries: empty final chunk.
        return "l";
    } else if (annex == "exec-file" &&
               (obj.empty() || obj == "read" || obj == "exec-file")) {
        // qXfer:exec-file:read — the ELF path as a plain (unescaped)
        // string. Empty execFile_ -> annex unsupported.
        if (execFile_.empty()) return "";
        data = execFile_.data();
        dlen = execFile_.size();
    } else if (annex == "memory-map") {
        // qXfer:memory-map:read — live map of the emulator's regions
        // (ELF sections + private stack), regenerated per request so
        // chunked reads always see the same deterministic document.
        dynData = buildMemoryMapXml();
        data = dynData.data();
        dlen = dynData.size();
    } else if (annex == "auxv" && (obj.empty() || obj == "read")) {
        // qXfer:auxv:read — RAW binary auxv pairs (not XML); binary
        // data needs its own escaping path, handled in cmdAuxvRead.
        return cmdAuxvRead(off, len);
    } else {
        return "";  // unsupported annex/object
    }

    if (off >= dlen) return "l";  // offset past end: empty last chunk
    const size_t avail = dlen - static_cast<size_t>(off);
    const size_t n =
        len == 0 ? avail : std::min<size_t>(avail, static_cast<size_t>(len));
    const bool last = (off + n) >= dlen;
    std::string r;
    r.reserve(n + 1);
    r += last ? 'l' : 'm';
    r.append(data + off, n);
    return r;
}

// qXfer:auxv:read payload — the raw auxiliary vector exactly as laid
// down on the emulated stack by applyArgv (ELF32: 8-byte u32 pairs;
// 64-bit targets: 16-byte u64 pairs; AT_NULL-terminated). Per the RSP
// read-aux-vector-packet spec the annex carries uninterpreted binary
// data — NOT XML — and the object name must be empty. Binary bytes
// that are framing-significant on the wire ('$' '#' '}' '*') are
// '}'-escaped (decoder XORs the next byte with 0x20); all other bytes
// pass through raw. Empty auxvBytes_ (no argv layout applied yet)
// answers 'l' — an empty final chunk.
std::string GdbRspServer::cmdAuxvRead(uint64_t off, uint64_t len) {
    const std::vector<uint8_t>& raw = auxvBytes_;
    if (off >= raw.size()) return "l";
    const size_t avail = raw.size() - static_cast<size_t>(off);
    const size_t n =
        len == 0 ? avail : std::min<size_t>(avail, static_cast<size_t>(len));
    const bool last = (off + n) >= raw.size();
    std::string r;
    r.reserve(n * 2 + 1);
    r += last ? 'l' : 'm';
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c =
            static_cast<unsigned char>(raw[static_cast<size_t>(off) + i]);
        if (c == '$' || c == '#' || c == '}' || c == '*') {
            r += '}';
            r += static_cast<char>(c ^ 0x20);
        } else {
            r += static_cast<char>(c);
        }
    }
    return r;
}

// Loads execFile_ (once per path) and extracts what the protocol
// annexes need from the ELF image: e_entry, the program-header table
// location/count/entry-size for the auxv vector, and per-section SHF
// flags for memory-map rom/ram classification. The ELF header fields
// e_phoff/e_phentsize/e_phnum live at file offsets 28/42/44 and are
// read through the PT_LOAD vaddr mapping (elfHeaderField). Images
// without program headers (synthetic fixtures, --raw binaries) leave
// phdr/phnum/phent at 0.
void GdbRspServer::ensureElfInfo() const {
    if (elfInfoTried_ && elfInfoPath_ == execFile_) return;
    elfInfoTried_ = true;
    elfInfoPath_ = execFile_;
    elfInfo_ = ElfAnnexInfo{};
    if (execFile_.empty()) return;
    auto elfR = ElfFile::load(execFile_);
    if (!elfR) return;
    const ElfFile& elf = *elfR;
    elfInfo_.loaded = true;
    elfInfo_.entry = elf.entry();
    auto phoff = elfHeaderField(elf, 28,
                                [](const ElfFile& e, Addr a) {
                                    return e.readU32(a);
                                });
    if (phoff && *phoff != 0) {
        uint32_t phnum = 0;
        uint32_t phent = 0;
        if (auto n = elfHeaderField(elf, 44,
                                    [](const ElfFile& e, Addr a) {
                                        return e.readU16(a);
                                    }))
            phnum = *n;
        if (auto pe = elfHeaderField(elf, 42,
                                     [](const ElfFile& e, Addr a) {
                                         return e.readU16(a);
                                     }))
            phent = *pe;
        if (phnum == 0)
            phnum = static_cast<uint32_t>(elf.segments().size());
        if (phnum != 0) {
            if (auto pv = fileOffsetToVaddr(elf, *phoff)) {
                elfInfo_.phdr = *pv;
                elfInfo_.phnum = phnum;
                // Elf32_Phdr is 32 bytes; honor e_phentsize when it is
                // larger (the loader already required >= 32).
                elfInfo_.phent = phent >= 32 ? phent : 32;
            }
        }
    }
    for (const auto& s : elf.sections()) {
        if (!(s.flags & kSHF_ALLOC)) continue;
        elfInfo_.sectionFlags.emplace_back(s.addr, s.flags);
    }
}

int GdbRspServer::regIndexByName(const char* name) const {
    const auto& descs = emu_.regDesc();
    for (size_t i = 0; i < descs.size(); ++i)
        if (std::strcmp(descs[i].name, name) == 0)
            return static_cast<int>(i);
    return -1;
}

// Builds the qXfer:features:read target description from the active
// adapter's regDesc() table: <architecture> comes from
// gdbArchName(); consecutive regs sharing a GdbRegDesc::feature value
// form one <feature> element. This keeps the XML and the g/G/p/P wire
// layout in lockstep — both are generated from the same table.
std::string GdbRspServer::buildTargetXml() const {
    std::string xml =
        "<?xml version=\"1.0\"?>"
        "<!DOCTYPE target SYSTEM \"gdb-target.dtd\">"
        "<target version=\"1.0\">"
        "<architecture>";
    xml += emu_.gdbArchName();
    xml += "</architecture>";
    const auto& descs = emu_.regDesc();
    const char* curFeature = nullptr;
    for (const auto& d : descs) {
        if (curFeature == nullptr ||
            std::strcmp(curFeature, d.feature) != 0) {
            if (curFeature != nullptr) xml += "</feature>";
            xml += "<feature name=\"";
            xml += d.feature;
            xml += "\">";
            curFeature = d.feature;
        }
        xml += "<reg name=\"";
        xml += d.name;
        xml += "\" bitsize=\"";
        char nb[16];
        std::snprintf(nb, sizeof(nb), "%u", d.bits);
        xml += nb;
        xml += "\" type=\"";
        xml += d.type;
        xml += "\"/>";
    }
    if (curFeature != nullptr) xml += "</feature>";
    xml += "</target>";
    return xml;
}

// qXfer:memory-map:read payload — one <memory> element per machine
// region. The memory-map DTD (gdb-memory-map.dtd) has no permission
// attributes — only type ram|rom|flash — so ELF SHF_WRITE maps to
// type="rom" (read-only) vs "ram" (writable); exec permissions are not
// representable. Regions are matched to ELF sections by base address
// (ensureElfInfo); unmatched regions — the private stack, or anything
// when the exec-file is unavailable — report "ram". The same SHF_WRITE
// fact gates Emulator::writeMem: M/X debugger writes into a "rom"
// region fail with E01 (emulated stores via Emulator::write stay
// permissive — the interpreter deliberately does not enforce page
// perms on instruction execution).
std::string GdbRspServer::buildMemoryMapXml() const {
    ensureElfInfo();
    std::string xml =
        "<?xml version=\"1.0\"?>"
        "<!DOCTYPE memory-map SYSTEM \"gdb-target.dtd\">"
        "<memory-map>";
    char buf[80];
    for (size_t i = 0; i < emu_.regionCount(); ++i) {
        const Addr base = emu_.regionBase(i);
        uint32_t shf = 0;
        bool matched = false;
        for (const auto& [saddr, sflags] : elfInfo_.sectionFlags) {
            if (saddr == base) {
                shf = sflags;
                matched = true;
                break;
            }
        }
        // Read-only when EITHER the engine refuses debugger writes to
        // the region (RV32 SHF_WRITE-derived Region::writable) OR the
        // ELF section match says non-writable. The 64-bit image emus
        // have no per-region writability (regionWritable() == true),
        // so non-ELF32 exec-files report everything "ram".
        const bool writable =
            emu_.regionWritable(i) && (!matched || (shf & kSHF_WRITE));
        const char* type = writable ? "ram" : "rom";
        std::snprintf(buf, sizeof(buf),
                      "<memory type=\"%s\" start=\"0x%llx\" length=\"0x%llx\"/>",
                      type,
                      static_cast<unsigned long long>(base),
                      static_cast<unsigned long long>(emu_.regionSize(i)));
        xml += buf;
    }
    xml += "</memory-map>";
    return xml;
}

// ---------------------------------------------------------------------------
// qRcmd monitor commands
// ---------------------------------------------------------------------------
//
// qRcmd,<hex> is GDB's generic "monitor" passthrough: the payload is a
// hex-encoded ASCII command line and the reply is the hex-encoded
// command output. This is the least-breaking way to expose machine
// state the 33-register g/G/p/P contract cannot carry — the FPU
// register file and the Zicsr CSR file — without touching the target
// description XML (adding org.gnu.gdb.riscv.fpu/csr features would
// change the expected g-packet layout and break real GDB clients).
//
// Command set (whitespace-separated; numbers accept 0x hex or decimal):
//   help                     list commands
//   freg <n>                 read f-register n (0-31), 16 hex digits
//   setfreg <n> <value>      write f-register n, raw 64-bit pattern
//   csr <addr>               read CSR (0x000-0xfff), 8 hex digits
//   setcsr <addr> <value>    write CSR (counter CSRs stay read-only,
//                            exactly as in emulated code)
// Replies are always non-empty text (hex-encoded); malformed packets
// -> E01, unknown/misused commands -> an "error:" line plus help hint.

namespace {

bool parseU64(const std::string& s, uint64_t& out) {
    if (s.empty()) return false;
    int base = 10;
    size_t i = 0;
    if (s.size() > 2 && s[0] == '0' &&
        (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        i = 2;
    }
    if (i >= s.size()) return false;
    uint64_t v = 0;
    for (; i < s.size(); ++i) {
        const char c = s[i];
        int d = -1;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (base == 16 && c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (base == 16 && c >= 'A' && c <= 'F') d = c - 'A' + 10;
        if (d < 0 || d >= base) return false;
        v = v * base + static_cast<uint64_t>(d);
    }
    out = v;
    return true;
}

std::vector<std::string> splitWords(const std::string& s) {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
        size_t j = i;
        while (j < s.size() && s[j] != ' ' && s[j] != '\t') ++j;
        if (j > i) out.push_back(s.substr(i, j - i));
        i = j;
    }
    return out;
}

}  // namespace

std::string GdbRspServer::cmdQCmd(const std::string& hex) {
    std::string cmd;
    if (!hexDecode(hex, cmd)) return "E01";
    const std::vector<std::string> w = splitWords(cmd);
    if (w.empty()) return "E01";

    char buf[96];
    auto out = [&](const char* fmt, uint64_t a = 0, uint64_t b = 0) {
        std::snprintf(buf, sizeof(buf), fmt,
                      static_cast<unsigned long long>(a),
                      static_cast<unsigned long long>(b));
        return hexEncode(std::string(buf));
    };
    const std::string errPrefix = "error: ";
    auto err = [&](const std::string& msg) {
        return hexEncode(errPrefix + msg + "\n(try 'monitor help')\n");
    };

    // The monitor commands below reach into RV32 Emulator internals
    // (f-regs, CSRs) that the GdbEmu interface does not expose — on
    // the 64-bit targets they are unsupported.
    if (emu_.arch() != GdbEmuArch::RV32)
        return err("monitor commands are RV32-only");

    if (w[0] == "help" || w[0] == "?") {
        return hexEncode(
            "riscv-decomp monitor commands:\n"
            "  freg <n>              read f-register n (0-31)\n"
            "  setfreg <n> <value>   write f-register n (raw 64-bit)\n"
            "  csr <addr>            read CSR 0x000-0xfff\n"
            "  setcsr <addr> <value> write CSR\n");
    }
    if ((w[0] == "freg" || w[0] == "setfreg") && w.size() >= 2) {
        uint64_t n = 0;
        if (!parseU64(w[1], n) || n > 31)
            return err("freg index must be 0-31");
        if (w[0] == "freg") {
            if (w.size() != 2) return err("usage: freg <n>");
            uint64_t v = 0;
            if (!emu_.fregRead(static_cast<uint32_t>(n), v))
                return err("f-regs unsupported on this target");
            return out("%016llx\n", v);
        }
        if (w.size() != 3) return err("usage: setfreg <n> <value>");
        uint64_t v = 0;
        if (!parseU64(w[2], v)) return err("bad f-register value");
        if (!emu_.fregWrite(static_cast<uint32_t>(n), v))
            return err("f-regs unsupported on this target");
        return out("%016llx\n", v);
    }
    if ((w[0] == "csr" || w[0] == "setcsr") && w.size() >= 2) {
        uint64_t a = 0;
        if (!parseU64(w[1], a) || a > 0xfff)
            return err("csr address must be 0x000-0xfff");
        if (w[0] == "csr") {
            if (w.size() != 2) return err("usage: csr <addr>");
            uint32_t v = 0;
            if (!emu_.csrRead(static_cast<uint32_t>(a), v))
                return err("CSRs unsupported on this target");
            return out("%08llx\n", v);
        }
        if (w.size() != 3) return err("usage: setcsr <addr> <value>");
        uint64_t v = 0;
        if (!parseU64(w[2], v) || v > 0xffffffffull)
            return err("bad csr value");
        if (!emu_.csrWrite(static_cast<uint32_t>(a),
                           static_cast<uint32_t>(v)))
            return err("CSRs unsupported on this target");
        uint32_t cur = 0;
        emu_.csrRead(static_cast<uint32_t>(a), cur);
        return out("%08llx\n", cur);
    }
    return err("unknown command '" + w[0] + "'");
}

// ---------------------------------------------------------------------------
// Reverse execution (bs/bc over the Emulator trace)
// ---------------------------------------------------------------------------

void GdbRspServer::ensureTrace() {
    reverseOn_ = true;
    if (traceCap_ == 0) return;
    // Keep an existing rewind-capable trace (it may already hold
    // history); only (re)start when tracing is off or in PcOnly mode.
    if (emu_.tracing() && emu_.traceMode() != TraceMode::PcOnly &&
        emu_.traceCapacity() == traceCap_)
        return;
    emu_.startTrace(TraceMode::WritesOnly, traceCap_);
}

// Rewinds exactly one traced instruction and synthesizes write-
// watchpoint hits from the undone record's stores: Emulator::rewind
// restores memory via patchMem, which bypasses noteAccess, so the
// server checks the popped record's writes against the configured
// watchpoint specs itself. The reported hit value is the RESTORED
// oldValue (what the watched bytes held before the undone store).
bool GdbRspServer::reverseStepOnce() {
    if (!emu_.tracing() || emu_.traceMode() == TraceMode::PcOnly)
        return false;
    // Watch-hit synthesis reads the undone record's stores — only the
    // RV32 adapter exposes its trace ring (and only it supports
    // watchpoints). The 64-bit engines keep their own delta traces
    // behind rewind() (Arm64Emu/X64Emu/Rv64Emu); with no watchpoint
    // specs there is nothing to synthesize, so the record access is
    // skipped entirely.
    TraceRecord undone;
    bool haveUndone = false;
    if (emu_.watchpointsSupported()) {
        const auto& tr = emu_.trace();
        if (tr.empty()) return false;
        undone = tr.back();  // copy: rewind() pops it
        haveUndone = true;
    }
    if (!emu_.rewind(1)) return false;
    haveWatchHit_ = false;
    if (!haveUndone) return true;
    for (const auto& w : undone.writes) {
        const uint64_t wb = w.addr;
        const uint64_t we = wb + w.size;
        for (const auto& spec : watchSpecs_) {
            if (spec.kind == WatchKind::Read) continue;  // no undo data
            const uint64_t sb = spec.addr;
            const uint64_t se = sb + spec.size;
            if (wb < se && we > sb) {
                lastWatchHit_ = WatchHit{spec.addr, undone.pc, true,
                                         w.addr, w.size, w.oldValue};
                lastWatchKind_ = spec.kind;
                haveWatchHit_ = true;
            }
        }
    }
    return true;
}

std::string GdbRspServer::cmdReverseStep() {
    // bs — backward single step (RSP "bs" packet, no parameters).
    if (!started_) {
        lastStop_ = GdbStopReason::Fault;
        return stopReply();
    }
    ensureTrace();
    emu_.clearWatchHits();
    haveWatchHit_ = false;
    if (!reverseStepOnce()) {
        lastStop_ = GdbStopReason::ReplayEnd;
        return stopReply();
    }
    lastStop_ = haveWatchHit_ ? GdbStopReason::Watchpoint
                              : GdbStopReason::Step;
    return stopReply();
}

std::string GdbRspServer::cmdReverseContinue() {
    // bc — backward continue: rewind until a breakpoint/watchpoint or
    // the trace base. Deliberately NOT guarded by exited(): rewinding
    // from kEmuHalt is the primary time-travel use case.
    if (!started_) {
        lastStop_ = GdbStopReason::Fault;
        return stopReply();
    }
    ensureTrace();
    emu_.clearWatchHits();
    haveWatchHit_ = false;
    for (;;) {
        if (!reverseStepOnce()) {
            lastStop_ = GdbStopReason::ReplayEnd;
            return stopReply();
        }
        if (haveWatchHit_) {
            lastStop_ = GdbStopReason::Watchpoint;
            return stopReply();
        }
        if (bpHit(emu_.pc())) {
            lastStop_ = GdbStopReason::Breakpoint;
            return stopReply();
        }
    }
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

std::string GdbRspServer::dispatch(const std::string& p) {
    if (p.empty()) return "";  // empty packet -> empty reply
    const char c = p[0];
    const std::string arg = p.size() > 1 ? p.substr(1) : "";

    switch (c) {
        case '?': return cmdStop();
        case 'g': return arg.empty() ? cmdRegsRead() : "E01";
        case 'G': return cmdRegsWrite(arg);
        case 'p': return cmdRegRead(arg);
        case 'P': return cmdRegWrite(arg);
        case 'm': return cmdMemRead(arg);
        case 'M': return cmdMemWrite(arg);
        case 'X': return cmdMemWriteBin(arg);
        case 'c': return cmdContinue(arg, false);
        case 's': return cmdContinue(arg, true);
        case 'C': return cmdContinueSig(arg, false);
        case 'S': return cmdContinueSig(arg, true);
        case 'A': return cmdSetArgs(arg);
        case 'k':
            killed_ = true;
            return "OK";
        case 'D':
            detached_ = true;
            return "OK";
        case 'H': {
            // Hg/Hc thread selection — single-threaded stub: thread "1"
            // plus the wildcard ids GDB uses for "all threads" (0 and
            // -1) are accepted; any other tid is an unknown thread.
            if (arg.size() < 2 || (arg[0] != 'g' && arg[0] != 'c'))
                return "E01";
            const std::string tid = arg.substr(1);
            if (tid == "1" || tid == "0" || tid == "-1") return "OK";
            return "E01";
        }
        case 'T':  // stop-reply packet from host — ignore
            return "";
        case 'F':  // fault-reply packet (reg writes applied, best-effort)
            return cmdFaultReply(arg);
        case 'q':
        case 'Q': {
            const std::string q = p;  // keep full payload for matching
            if (q == "qSupported" || q.rfind("qSupported:", 0) == 0) {
                std::string r =
                    "PacketSize=1024;QStartNoAckMode+;swbreak+;"
                    "hwbreak+;vContSupported+;QPassSignals+;"
                    "qXfer:auxv:read+;qXfer:memory-map:read+;"
                    "no-resumed+";
                if (emu_.reverseSupported()) {
                    // ReverseStep/ReverseContinue are the standard
                    // qSupported features for RSP reverse debugging;
                    // GDB then drives us with bs/bc packets. Only
                    // the RV32 adapter records instruction-level
                    // history for it.
                    r += ";ReverseStep+;ReverseContinue+";
                    ensureTrace();
                }
                return r;
            }
            if (q == "QStartNoAckMode") {
                noAckMode_ = true;
                return "OK";
            }
            if (q == "QDisableRandomization") {
                // The emulator has no ASLR/relro randomization to
                // disable: the ELF is always mapped at its link-time
                // addresses (see qOffsets). Honest no-op.
                return "OK";
            }
            if (q.rfind("QPassSignals", 0) == 0) {
                // Signal-passing filter: the stub never injects
                // signals, so any list is accepted and ignored.
                return "OK";
            }
            if (q == "qFatalSignals") {
                // Signals our stop replies can report as fatal:
                // SIGILL (T04), SIGTRAP (T05), SIGSEGV (Tb),
                // comma-separated hex.
                return "04,05,0b";
            }
            if (q == "qAttached") return "1";
            if (q == "qC") return "QC1";
            if (q == "qfThreadInfo") return "m1";
            if (q == "qsThreadInfo") return "l";
            if (q == "qOffsets") {
                // qOffsets reports the RELOCATION DELTA applied to the
                // downloaded image (GDB adds it to link-time section
                // addresses; nonzero values would corrupt symbol
                // resolution). The emulator maps every ELF section at
                // its link-time vaddr — zero relocation — so 0 is the
                // genuinely correct answer for every image this stub
                // can load.
                return "Text=0;Data=0;Bss=0";
            }
            if (q == "qSymbol::") return "OK";
            if (q.rfind("qXfer:", 0) == 0 ||
                q.rfind("QXfer:", 0) == 0)
                return cmdQXferRead(p);
            if (q.rfind("qRcmd,", 0) == 0)
                return cmdQCmd(q.substr(6));
            if (q.rfind("qThreadExtraInfo,", 0) == 0) {
                // Reply is a hex-encoded string (thread description),
                // not a status token. Only the real thread id "1" (and
                // the wildcard selectors "0"/"-1" GDB uses when no
                // thread is selected) get an answer — other tids are
                // unknown threads.
                const std::string tid = q.substr(17);
                if (tid == "1" || tid == "0" || tid == "-1")
                    return hexEncode("riscv-decomp emulated thread");
                return "";
            }
            return "";  // unknown query -> empty reply (unsupported)
        }
        case 'v':
            if (p.rfind("vCont", 0) == 0 || p == "vMustReplyEmpty")
                return cmdVCont(p);
            if (p.rfind("vRun;", 0) == 0) return cmdVRun(p.substr(5));
            if (p == "vCtrlC") return cmdStop();  // interrupt -> stop reply
            if (p.rfind("vKill", 0) == 0) {
                killed_ = true;
                return "OK";
            }
            return "";  // other v* packets -> unsupported
        case 'b':  // bs/bc — backward step/continue (reverse debugging)
            if (p == "bs" || p == "bc") {
                if (!emu_.reverseSupported()) return "";
                ensureTrace();
            }
            if (p == "bs") return cmdReverseStep();
            if (p == "bc") return cmdReverseContinue();
            return "";
        case 'Z':
        case 'z': {
            // Z<type>,<addr>,<aux>: type 0/1 = breakpoints (aux is the
            // bp kind — ignored, both map to the pc-match set),
            // type 2/3/4 = write/read/access watchpoints where aux is
            // the watched region length in bytes.
            const char typeCh = p.size() > 1 ? p[1] : '\0';
            const std::string rest = p.size() > 2 ? p.substr(2) : "";
            Addr addr = 0;
            uint64_t aux = 0;
            const size_t comma = rest.find(',');
            if (comma == std::string::npos) return "E01";
            size_t end = 0;
            if (!parseHex(rest, 0, end, addr) || end != comma) return "E01";
            size_t end2 = comma + 1;
            if (!parseHex(rest, comma + 1, end2, aux) ||
                end2 != rest.size())
                return "E01";
            const bool isSet = (c == 'Z');
            if (typeCh == '0' || typeCh == '1') {
                // Breakpoint set lives in the backend view; add is
                // idempotent (insert), remove of an absent addr is a
                // no-op — both still answer OK like before.
                if (isSet) {
                    dbgBackend_->addBreakpoint(addr);
                } else {
                    dbgBackend_->removeBreakpoint(addr);
                }
                return "OK";
            }
            if (typeCh == '2' || typeCh == '3' || typeCh == '4') {
                // Z2 write / Z3 read / Z4 access watchpoints — RV32
                // only; the 64-bit adapters cannot track watched
                // ranges (no region-level write tracking) so they
                // decline with an empty reply.
                if (!emu_.watchpointsSupported()) return "";
                if (aux == 0 || aux > 0x10000) return "E01";
                WatchKind wk = WatchKind::ReadWrite;
                if (typeCh == '2') wk = WatchKind::Write;
                if (typeCh == '3') wk = WatchKind::Read;
                auto match = [&](const WatchSpec& w) {
                    return w.addr == addr &&
                           w.size == static_cast<uint32_t>(aux) &&
                           w.kind == wk;
                };
                if (isSet) {
                    if (std::none_of(watchSpecs_.begin(), watchSpecs_.end(),
                                     match))
                        watchSpecs_.push_back(
                            WatchSpec{addr, static_cast<uint32_t>(aux), wk});
                } else {
                    auto it = std::find_if(
                        watchSpecs_.begin(), watchSpecs_.end(), match);
                    if (it != watchSpecs_.end()) watchSpecs_.erase(it);
                }
                syncWatchpoints();
                return "OK";
            }
            return "E01";  // unsupported bp type
        }
        default:
            return "";  // unknown command -> empty reply (unsupported)
    }
}

}  // namespace dc
