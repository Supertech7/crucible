// GdbEmu adapters for the 64-bit execution engines — see
// include/dc/gdbrsp.hpp. This file lives in lib dc_gdbemu (NOT dc)
// because dc::Arm64Emu/dc::X64Emu live in dc_arm_emu/dc_x64_emu,
// which reach back into dc through dc_arch/dc_x86 — linking them into
// dc itself would create a static-library cycle.
//
// Register layouts (the g/G/p/P wire order = the qXfer:features
// target description order, both driven by regDesc()):
//
//   AArch64 — org.gnu.gdb.aarch64, 34 regs:
//     x0..x30 (64-bit int), sp (data_ptr), pc (code_ptr),
//     pstate (32-bit int; only NZCV modeled -> bits 31..28).
//
//   x86-64 — the standard amd64 gdb layout, 56 regs:
//     org.gnu.gdb.i386.core: rax rbx rcx rdx rsi rdi rbp rsp r8..r15
//       (gdb order — NOT the Zydis enum order), rip, eflags,
//       cs ss ds es fs gs;
//     org.gnu.gdb.i386.i387: st0..st7 (80-bit i387_ext), fctrl fstat
//       ftag fiseg fioff foseg fooff (32-bit int) — the engine does not
//       model x87 state: reads return 0, writes are accepted and
//       discarded;
//     org.gnu.gdb.i386.sse: xmm0..xmm15 (128-bit vec128), mxcsr.
//
//   RV64 — the GDB RISC-V LP64 set, 33 regs in org.gnu.gdb.riscv.cpu:
//     zero ra sp gp tp t0 t1 t2 s0 s1 a0..a7 s2..s11 t3..t6 pc, all
//     64-bit. Indices match the architectural x numbers (idx i < 32 is
//     xN; idx 32 is pc), so no permutation table is needed. The engine
//     models no FPU/CSR state — no fpu/csr features are served.

#include "dc/gdbrsp.hpp"
#include "dc/arm64_interp.hpp"
#include "dc/riscv64_interp.hpp"
#include "dc/x64_interp.hpp"

#include <cstdio>
#include <cstring>

namespace dc {

namespace {

// Little-endian byte helpers shared by both adapters.
uint64_t getLe(const uint8_t* in, size_t nbytes) {
    uint64_t v = 0;
    for (size_t i = 0; i < nbytes && i < 8; ++i)
        v |= static_cast<uint64_t>(in[i]) << (8 * i);
    return v;
}
// Reads a register's little-endian bytes into `out` (nbytes wide).
void emitRegBytes(uint8_t* out, size_t nbytes, uint64_t v) {
    for (size_t i = 0; i < nbytes; ++i)
        out[i] = static_cast<uint8_t>(v >> (8 * i));
}

// Fault classification shared by the 64-bit adapters: step() rc is
// recorded by step(); -4 (unsupported IR/intrinsic) and "decode
// failed" both mean the instruction could not execute -> SIGILL (4);
// fetch/load/store faults -> SIGSEGV (0xb). -3 (syscall/exception)
// never reaches faultSignal() — the server stops it as Syscall.
uint8_t classifyFault(int lastRc, const std::string& lastError) {
    constexpr uint8_t kSigIll = 0x4;
    constexpr uint8_t kSigSegv = 0xb;
    if (lastRc == -4) return kSigIll;
    if (lastError.find("decode failed") != std::string::npos)
        return kSigIll;
    return kSigSegv;
}

}  // namespace

// ---------------------------------------------------------------------------
// Arm64GdbEmu
// ---------------------------------------------------------------------------

const std::vector<GdbRegDesc>& Arm64GdbEmu::regDesc() const {
    static const std::vector<GdbRegDesc> kRegs = [] {
        std::vector<GdbRegDesc> v;
        v.reserve(34);
        for (int i = 0; i <= 30; ++i) {
            static char names[31][8];
            std::snprintf(names[i], sizeof(names[i]), "x%d", i);
            v.push_back({names[i], 64, "int", "org.gnu.gdb.aarch64"});
        }
        v.push_back({"sp", 64, "data_ptr", "org.gnu.gdb.aarch64"});
        v.push_back({"pc", 64, "code_ptr", "org.gnu.gdb.aarch64"});
        v.push_back({"pstate", 32, "int", "org.gnu.gdb.aarch64"});
        return v;
    }();
    return kRegs;
}

// pstate <-> NZCV: the engine exposes the four flags as pseudo-regs
// 0x600..0x603; GDB's aarch64 pstate packs them at bits 31..28
// (N Z C V) — the only bits this engine models.
static uint32_t arm64Pstate(const Arm64Emu& emu) {
    uint32_t p = 0;
    if (emu.flagN()) p |= 1u << 31;
    if (emu.flagZ()) p |= 1u << 30;
    if (emu.flagC()) p |= 1u << 29;
    if (emu.flagV()) p |= 1u << 28;
    return p;
}

bool Arm64GdbEmu::regRead(int idx, uint8_t* out, size_t nbytes) const {
    if (idx < 0 || idx > 33 || nbytes > 8) return false;
    uint64_t v = 0;
    if (idx <= 30) {
        v = emu_.x(static_cast<uint32_t>(idx));       // x0..x30 -> ids 1..31
    } else if (idx == 31) {
        v = emu_.sp();                               // id 33
    } else if (idx == 32) {
        v = emu_.pc();
    } else {
        v = arm64Pstate(emu_);                       // NZCV -> bits 31..28
    }
    emitRegBytes(out, nbytes, v);
    return true;
}

bool Arm64GdbEmu::regWrite(int idx, const uint8_t* in, size_t nbytes) {
    if (idx < 0 || idx > 33 || nbytes > 8) return false;
    const uint64_t v = getLe(in, nbytes);
    if (idx <= 30) {
        emu_.setX(static_cast<uint32_t>(idx), v);    // x0..x30
    } else if (idx == 31) {
        emu_.setSp(v);
    } else if (idx == 32) {
        emu_.setPc(v);
    } else {
        // pstate: only the NZCV bits exist in the engine.
        emu_.setReg(0x600, (v >> 31) & 1);           // N
        emu_.setReg(0x601, (v >> 30) & 1);           // Z
        emu_.setReg(0x602, (v >> 29) & 1);           // C
        emu_.setReg(0x603, (v >> 28) & 1);           // V
    }
    return true;
}

Addr Arm64GdbEmu::pc() const { return emu_.pc(); }
void Arm64GdbEmu::setPc(Addr pc) { emu_.setPc(pc); }
uint64_t Arm64GdbEmu::steps() const { return emu_.steps(); }

void Arm64GdbEmu::reset(Addr entry, const std::vector<uint64_t>& args) {
    emu_.reset(entry, args);
}

bool Arm64GdbEmu::readMem(Addr addr, uint32_t size, uint64_t& out) const {
    return emu_.read(addr, size, out);
}
bool Arm64GdbEmu::writeMem(Addr addr, uint32_t size, uint64_t val) {
    return emu_.write(addr, size, val);
}

size_t Arm64GdbEmu::regionCount() const { return emu_.regions().size(); }
Addr Arm64GdbEmu::regionBase(size_t i) const {
    return emu_.regions()[i].base;
}
uint64_t Arm64GdbEmu::regionSize(size_t i) const {
    return emu_.regions()[i].bytes.size();
}
bool Arm64GdbEmu::regionWritable(size_t) const { return true; }

int Arm64GdbEmu::step() {
    lastRc_ = emu_.step();
    return lastRc_;
}

uint8_t Arm64GdbEmu::faultSignal() const {
    return classifyFault(lastRc_, emu_.lastError());
}

// ---- Reverse execution (bs/bc over Arm64Emu's delta trace) ----
// The engine trace is always rewind-capable (delta undo records);
// TraceMode::PcOnly maps to capacity 0 (recording off) since the
// engine has no coverage-only mode. traceMode() reports WritesOnly
// whenever a rewind-capable trace is live so ensureTrace() keeps it.

void Arm64GdbEmu::startTrace(TraceMode mode, uint64_t capacity) {
    emu_.startTrace(mode == TraceMode::PcOnly ? 0 : capacity);
}
bool Arm64GdbEmu::tracing() const { return emu_.tracing(); }
TraceMode Arm64GdbEmu::traceMode() const {
    return emu_.tracing() ? TraceMode::WritesOnly : TraceMode::PcOnly;
}
uint64_t Arm64GdbEmu::traceCapacity() const {
    return emu_.traceCapacity();
}
bool Arm64GdbEmu::rewind(uint64_t nSteps) { return emu_.rewind(nSteps); }
bool Arm64GdbEmu::rewindTo(Addr pc) { return emu_.rewindTo(pc); }

// ---------------------------------------------------------------------------
// Rv64GdbEmu
// ---------------------------------------------------------------------------

const std::vector<GdbRegDesc>& Rv64GdbEmu::regDesc() const {
    static const std::vector<GdbRegDesc> kRegs = [] {
        // GDB RISC-V ABI names in architectural x0..x31 order, then pc.
        // Type assignments mirror the RV32 table (ra code_ptr, the
        // pointer-ish regs data_ptr, everything else int).
        static const struct {
            const char* name;
            const char* type;
        } kNames[33] = {
            {"zero", "int"},       {"ra", "code_ptr"},
            {"sp", "data_ptr"},    {"gp", "data_ptr"},
            {"tp", "data_ptr"},    {"t0", "int"},
            {"t1", "int"},         {"t2", "int"},
            {"s0", "data_ptr"},    {"s1", "int"},
            {"a0", "int"},         {"a1", "int"},
            {"a2", "int"},         {"a3", "int"},
            {"a4", "int"},         {"a5", "int"},
            {"a6", "int"},         {"a7", "int"},
            {"s2", "int"},         {"s3", "int"},
            {"s4", "int"},         {"s5", "int"},
            {"s6", "int"},         {"s7", "int"},
            {"s8", "int"},         {"s9", "int"},
            {"s10", "int"},        {"s11", "int"},
            {"t3", "int"},         {"t4", "int"},
            {"t5", "int"},         {"t6", "int"},
            {"pc", "code_ptr"},
        };
        std::vector<GdbRegDesc> v;
        v.reserve(33);
        for (const auto& r : kNames)
            v.push_back({r.name, 64, r.type, "org.gnu.gdb.riscv.cpu"});
        return v;
    }();
    return kRegs;
}

bool Rv64GdbEmu::regRead(int idx, uint8_t* out, size_t nbytes) const {
    if (idx < 0 || idx > 32 || nbytes > 8) return false;
    const uint64_t v = idx < 32 ? emu_.reg(static_cast<uint32_t>(idx))
                                : emu_.pc();
    emitRegBytes(out, nbytes, v);
    return true;
}

bool Rv64GdbEmu::regWrite(int idx, const uint8_t* in, size_t nbytes) {
    if (idx < 0 || idx > 32 || nbytes > 8) return false;
    const uint64_t v = getLe(in, nbytes);
    if (idx == 32) {
        emu_.setPc(v);
    } else {
        // idx == 0 (x0): Rv64Emu::setReg drops the write — no-op.
        emu_.setReg(static_cast<uint32_t>(idx), v);
    }
    return true;
}

Addr Rv64GdbEmu::pc() const { return emu_.pc(); }
void Rv64GdbEmu::setPc(Addr pc) { emu_.setPc(pc); }
uint64_t Rv64GdbEmu::steps() const { return emu_.steps(); }

void Rv64GdbEmu::reset(Addr entry, const std::vector<uint64_t>& args) {
    emu_.reset(entry, args);
}

bool Rv64GdbEmu::readMem(Addr addr, uint32_t size, uint64_t& out) const {
    return emu_.read(addr, size, out);
}
bool Rv64GdbEmu::writeMem(Addr addr, uint32_t size, uint64_t val) {
    return emu_.write(addr, size, val);
}

size_t Rv64GdbEmu::regionCount() const { return emu_.regions().size(); }
Addr Rv64GdbEmu::regionBase(size_t i) const {
    return emu_.regions()[i].base;
}
uint64_t Rv64GdbEmu::regionSize(size_t i) const {
    return emu_.regions()[i].bytes.size();
}
bool Rv64GdbEmu::regionWritable(size_t) const { return true; }

int Rv64GdbEmu::step() {
    lastRc_ = emu_.step();
    return lastRc_;
}

uint8_t Rv64GdbEmu::faultSignal() const {
    // Decode rejections and unsupported IR both mean the instruction
    // cannot execute -> SIGILL; fetch/data-memory faults -> SIGSEGV.
    // (Syscall stops never reach faultSignal — the server classifies
    // rc -3 itself.)
    switch (emu_.lastFaultKind()) {
        case Rv64FaultKind::Decode:
        case Rv64FaultKind::Unsupported:
            return 0x4;   // SIGILL
        default:
            return 0xb;   // SIGSEGV
    }
}

// ---- Reverse execution (bs/bc over Rv64Emu's delta trace) ----
// Same mapping as Arm64GdbEmu/X64GdbEmu: the engine trace is always
// rewind-capable; TraceMode::PcOnly maps to capacity 0 (recording off)
// since the engine has no coverage-only mode. traceMode() reports
// WritesOnly whenever a rewind-capable trace is live so ensureTrace()
// keeps it.

void Rv64GdbEmu::startTrace(TraceMode mode, uint64_t capacity) {
    emu_.startTrace(mode == TraceMode::PcOnly ? 0 : capacity);
}
bool Rv64GdbEmu::tracing() const { return emu_.tracing(); }
TraceMode Rv64GdbEmu::traceMode() const {
    return emu_.tracing() ? TraceMode::WritesOnly : TraceMode::PcOnly;
}
uint64_t Rv64GdbEmu::traceCapacity() const {
    return emu_.traceCapacity();
}
bool Rv64GdbEmu::rewind(uint64_t nSteps) { return emu_.rewind(nSteps); }
bool Rv64GdbEmu::rewindTo(Addr pc) { return emu_.rewindTo(pc); }

// ---------------------------------------------------------------------------
// X64GdbEmu
// ---------------------------------------------------------------------------

const std::vector<GdbRegDesc>& X64GdbEmu::regDesc() const {
    static const std::vector<GdbRegDesc> kRegs = [] {
        std::vector<GdbRegDesc> v;
        v.reserve(56);
        // org.gnu.gdb.i386.core: 16 GPRs in GDB order, rip, eflags,
        // cs ss ds es fs gs.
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
        // org.gnu.gdb.i386.i387: st0..st7 (80-bit) + fctrl block.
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
        // org.gnu.gdb.i386.sse: xmm0..xmm15 + mxcsr.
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

// GDB amd64 GPR order -> Zydis GPR64 enum index (IR id = index + 1):
// rax rcx rdx rbx rsp rbp rsi rdi r8..r15. The gdb order is
// rax rbx rcx rdx rsi rdi rbp rsp r8..r15 — this table performs the
// permutation for table indices 0..15.
constexpr uint32_t kGdbToZydis[16] = {0, 3, 1, 2, 6, 7, 5, 4,
                                      8, 9, 10, 11, 12, 13, 14, 15};

// EFLAGS bit positions <-> engine pseudo-regs 0x600..0x605
// (CF, ZF, SF, OF, PF, DF).
constexpr struct {
    uint32_t eflagsBit;
    uint32_t regId;
} kEflagsMap[6] = {
    {0, 0x600},   // CF
    {6, 0x601},   // ZF
    {7, 0x602},   // SF
    {11, 0x603},  // OF
    {2, 0x604},   // PF
    {10, 0x605},  // DF
};

uint32_t x64Eflags(const X64Emu& emu) {
    uint32_t f = 0;
    for (const auto& m : kEflagsMap)
        if (emu.reg(m.regId)) f |= 1u << m.eflagsBit;
    return f;
}

}  // namespace

bool X64GdbEmu::regRead(int idx, uint8_t* out, size_t nbytes) const {
    // Table layout: 0..15 GPRs, 16 rip, 17 eflags, 18..23 segs,
    // 24..31 st0..7, 32..38 fctrl block, 39..54 xmm0..15, 55 mxcsr.
    if (idx < 0 || idx > 55 || nbytes > 16) return false;
    if (idx <= 15) {
        emitRegBytes(out, nbytes, emu_.reg(kGdbToZydis[idx] + 1));
        return true;
    }
    if (idx == 16) {                       // rip
        emitRegBytes(out, nbytes, emu_.pc());
        return true;
    }
    if (idx == 17) {                       // eflags
        emitRegBytes(out, nbytes, x64Eflags(emu_));
        return true;
    }
    if (idx <= 23) {                       // cs ss ds es fs gs: unmodeled
        for (size_t i = 0; i < nbytes; ++i) out[i] = 0;
        return true;
    }
    if (idx <= 38) {                       // x87 st + fctrl block
        for (size_t i = 0; i < nbytes; ++i) out[i] = 0;
        return true;
    }
    if (idx <= 54) {                       // xmm0..xmm15 (128-bit)
        const auto words = emu_.regWide(0x4000 + (idx - 39));
        for (size_t i = 0; i < nbytes; ++i) {
            const size_t w = i / 8;
            out[i] = w < words.size()
                         ? static_cast<uint8_t>(words[w] >> (8 * (i % 8)))
                         : 0;
        }
        return true;
    }
    // mxcsr: unmodeled.
    for (size_t i = 0; i < nbytes; ++i) out[i] = 0;
    return true;
}

bool X64GdbEmu::regWrite(int idx, const uint8_t* in, size_t nbytes) {
    if (idx < 0 || idx > 55 || nbytes > 16) return false;
    if (idx <= 15) {
        emu_.setReg(kGdbToZydis[idx] + 1, getLe(in, nbytes));
        return true;
    }
    if (idx == 16) {                       // rip
        emu_.setPc(getLe(in, nbytes));
        return true;
    }
    if (idx == 17) {                       // eflags: modeled bits only
        const uint64_t v = getLe(in, nbytes);
        for (const auto& m : kEflagsMap)
            emu_.setReg(m.regId, (v >> m.eflagsBit) & 1);
        return true;
    }
    if (idx <= 54) {                       // xmm0..xmm15
        std::vector<uint64_t> words(nbytes / 8 + 1, 0);
        for (size_t i = 0; i < nbytes; ++i)
            words[i / 8] |= static_cast<uint64_t>(in[i]) << (8 * (i % 8));
        emu_.setRegWide(0x4000 + (idx - 39), words);
        return true;
    }
    // Segment regs, x87, fctrl block, mxcsr: unmodeled — accept and
    // discard (regDesc contract).
    return true;
}

Addr X64GdbEmu::pc() const { return emu_.pc(); }
void X64GdbEmu::setPc(Addr pc) { emu_.setPc(pc); }
uint64_t X64GdbEmu::steps() const { return emu_.steps(); }

void X64GdbEmu::reset(Addr entry, const std::vector<uint64_t>& args) {
    emu_.reset(entry, args);
}

bool X64GdbEmu::readMem(Addr addr, uint32_t size, uint64_t& out) const {
    return emu_.read(addr, size, out);
}
bool X64GdbEmu::writeMem(Addr addr, uint32_t size, uint64_t val) {
    return emu_.write(addr, size, val);
}

size_t X64GdbEmu::regionCount() const { return emu_.regions().size(); }
Addr X64GdbEmu::regionBase(size_t i) const {
    return emu_.regions()[i].base;
}
uint64_t X64GdbEmu::regionSize(size_t i) const {
    return emu_.regions()[i].bytes.size();
}
bool X64GdbEmu::regionWritable(size_t) const { return true; }

int X64GdbEmu::step() {
    lastRc_ = emu_.step();
    return lastRc_;
}

uint8_t X64GdbEmu::faultSignal() const {
    return classifyFault(lastRc_, emu_.lastError());
}

// ---- Reverse execution (bs/bc over X64Emu's delta trace) ----
// Same mapping as Arm64GdbEmu: the engine trace is always
// rewind-capable; PcOnly maps to capacity 0.

void X64GdbEmu::startTrace(TraceMode mode, uint64_t capacity) {
    emu_.startTrace(mode == TraceMode::PcOnly ? 0 : capacity);
}
bool X64GdbEmu::tracing() const { return emu_.tracing(); }
TraceMode X64GdbEmu::traceMode() const {
    return emu_.tracing() ? TraceMode::WritesOnly : TraceMode::PcOnly;
}
uint64_t X64GdbEmu::traceCapacity() const {
    return emu_.traceCapacity();
}
bool X64GdbEmu::rewind(uint64_t nSteps) { return emu_.rewind(nSteps); }
bool X64GdbEmu::rewindTo(Addr pc) { return emu_.rewindTo(pc); }

}  // namespace dc
