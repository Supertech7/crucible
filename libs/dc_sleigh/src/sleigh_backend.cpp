// SleighBackend — IArchBackend adapter over a parsed SleighSpec.
// See include/dc/sleigh.hpp for the carrier contract and v1 scope.
//
// Unlike dc_x86/dc_arm there is NO static self-registration: a SLEIGH
// backend is parameterized by a parsed spec (dynamic), so instances are
// created with makeSleighBackend(). backendFor(ArchId::SLEIGH) remains
// nullptr until the CLI "--sleigh <spec>" slice wires spec loading —
// that is deliberate, not an omission.

#include "dc/sleigh.hpp"

#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc::sleigh {
namespace {

uint32_t loadLe32(std::span<const uint8_t> bytes) {
    uint32_t v = 0;
    const size_t n = bytes.size() < 4 ? bytes.size() : 4;
    for (size_t i = 0; i < n; ++i)
        v |= static_cast<uint32_t>(bytes[i]) << (8 * i);
    return v;
}

// Re-decode DecodedInsn::bytes through the spec. Returns false when the
// bytes no longer match (should not happen — decode() produced them).
bool rematch(const SleighSpec& spec, const DecodedInsn& d,
             SleighDecode& out) {
    return spec.decode(d.bytes, out);
}

}  // namespace

// ---------------------------------------------------------------------------
// IArchBackend implementation
// ---------------------------------------------------------------------------

Result<DecodedInsn> SleighBackend::decode(std::span<const uint8_t> bytes,
                                          Addr pc) const {
    SleighDecode m;
    if (!spec_->decode(bytes, m)) {
        return Result<DecodedInsn>::failure(
            "no sleigh pattern matches at pc=0x" + std::to_string(pc));
    }
    DecodedInsn out;
    out.insn.pc = pc;
    out.insn.length = m.insnBytes;
    out.insn.word = loadLe32(bytes.first(m.insnBytes));
    out.insn.id = InsnId::Invalid;
    // Best-effort carrier mapping: operand fields named like the RISC-V
    // carrier fields land there; everything else stays 0. Real operand
    // access goes through formatDecoded/liftDecoded.
    for (const auto& op : m.operands) {
        const std::string& n = op.first;
        const uint64_t v = op.second;
        if (n == "rd") out.insn.rd = static_cast<uint32_t>(v);
        else if (n == "rs1") out.insn.rs1 = static_cast<uint32_t>(v);
        else if (n == "rs2") out.insn.rs2 = static_cast<uint32_t>(v);
        else if (n == "imm") out.insn.imm = static_cast<int32_t>(v);
        else if (n == "funct3") out.insn.funct3 = static_cast<uint32_t>(v);
        else if (n == "funct7") out.insn.funct7 = static_cast<uint32_t>(v);
    }
    out.bytes.assign(bytes.begin(),
                     bytes.begin() + static_cast<std::ptrdiff_t>(m.insnBytes));
    remember(pc, out);
    return Result<DecodedInsn>::success(std::move(out));
}

std::string SleighBackend::formatInsn(
    const Insn& insn, const InsnSymResolver* /*symResolver*/) const {
    const CacheEntry* e = find(insn);
    if (!e) return "?";
    DecodedInsn d;
    d.insn = insn;
    d.bytes = e->bytes;
    return formatDecoded(d, nullptr);
}

std::string SleighBackend::formatDecoded(
    const DecodedInsn& decoded, const InsnSymResolver* /*symResolver*/) const {
    SleighDecode m;
    if (!rematch(*spec_, decoded, m)) return "?";
    return spec_->format(m);
}

LiftedInsn SleighBackend::lift(const Insn& insn) const {
    const CacheEntry* e = find(insn);
    if (!e) {
        // No decode() on record — emit the opaque marker (same convention
        // as the x86-64 backend's cache-miss path).
        LiftedInsn out;
        out.stmts.push_back(Stmt::makeSyscall(kSleighUnsupportedSyscall));
        out.term.kind = TermKind::Fall;
        return out;
    }
    DecodedInsn d;
    d.insn = insn;
    d.bytes = e->bytes;
    return liftDecoded(d);
}

LiftedInsn SleighBackend::liftDecoded(const DecodedInsn& /*decoded*/) const {
    // p-code → IR translation is the next slice (header ROADMAP). Until
    // then every decoded instruction lifts to the unsupported marker so
    // it is visible as a side effect rather than a silent nop.
    LiftedInsn out;
    out.stmts.push_back(Stmt::makeSyscall(kSleighUnsupportedSyscall));
    out.term.kind = TermKind::Fall;
    return out;
}

// ---------------------------------------------------------------------------
// decode cache (Insn-only path)
// ---------------------------------------------------------------------------

void SleighBackend::remember(Addr pc, const DecodedInsn& d) const {
    std::lock_guard<std::mutex> lock(cacheMu_);
    if (cache_.size() >= (size_t{1} << 16)) cache_.clear();
    cache_[pc] = CacheEntry{d.bytes};
}

const SleighBackend::CacheEntry* SleighBackend::find(const Insn& insn) const {
    std::lock_guard<std::mutex> lock(cacheMu_);
    const auto it = cache_.find(insn.pc);
    if (it == cache_.end()) return nullptr;
    const CacheEntry& e = it->second;
    // Validate: byte count and the low-4-byte word carrier must agree
    // with what decode() consumed.
    if (e.bytes.size() != insn.length ||
        loadLe32(std::span<const uint8_t>(e.bytes)) != insn.word) {
        return nullptr;
    }
    return &e;
}

std::unique_ptr<IArchBackend> makeSleighBackend(const SleighSpec& spec) {
    return std::make_unique<SleighBackend>(spec);
}

}  // namespace dc::sleigh
