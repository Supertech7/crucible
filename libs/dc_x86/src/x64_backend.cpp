// x86-64 IArchBackend adapter (BUILD_PLAN Phase 2, x86-64 slice).
//
// Decoder and formatter are Zydis (vendored amalgamation under
// third_party/zydis, MIT license). Decode helpers live in
// x64_decode.cpp, the IR lifter in x64_lift.cpp; this file owns the
// IArchBackend surface: decode(), the Insn-shaped carrier mapping, the
// decode cache that lets the legacy Insn-only entry points
// (lift/formatInsn, used by cfg.cpp) recover the raw bytes for
// re-decode, and the backendFor() self-registration.
//
// Insn carrier mapping for x86-64 (documented contract — Insn cannot
// hold a 15-byte variable-length instruction):
//   insn.pc      = instruction address
//   insn.length  = Zydis instruction length (1..15)
//   insn.word    = first min(4,length) bytes, little-endian, zero-padded
//   insn.imm     = FNV-1a 32-bit hash of ALL consumed bytes (cache key
//                  check for the Insn-only path; NOT an operand value)
//   insn.id      = InsnId::Invalid (InsnId is the RISC-V enum; x86 has no
//                  ids there — do not interpret rd/rs*/funct* fields)
//   insn.bytes   (DecodedInsn::bytes) = exact raw encoding
// Callers that need real semantics must use liftDecoded()/formatDecoded()
// (or keep the DecodedInsn); lift(Insn&)/formatInsn(Insn&) work through a
// pc-keyed decode cache populated by decode().
//
// Registration: dc_arch cannot reference x64Backend() (dc_x86 depends on
// dc_arch, not vice versa), so this TU self-registers with
// registerArchBackend() from a static initializer. Because the
// initializer lives in the same object file as x64Backend(), any link
// that pulls the backend in (i.e. references x64Backend() or
// liftInstruction()) also registers it — backendFor(ArchId::X64) then
// resolves. Consumers that never touch dc_x86 see nullptr, exactly like
// any other not-yet-wired architecture.

#include "x64_common.hpp"

#include <Zydis.h>

#include <cstdio>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {
namespace {

// FNV-1a 32-bit — cheap integrity check tying an Insn back to the bytes
// decode() consumed (see header comment).
uint32_t fnv1a32(std::span<const uint8_t> bytes) {
    uint32_t h = 2166136261u;
    for (uint8_t b : bytes) {
        h ^= b;
        h *= 16777619u;
    }
    return h;
}

uint32_t loadLe32(std::span<const uint8_t> bytes) {
    uint32_t v = 0;
    const size_t n = bytes.size() < 4 ? bytes.size() : 4;
    for (size_t i = 0; i < n; ++i) v |= static_cast<uint32_t>(bytes[i]) << (8 * i);
    return v;
}

// One decoded-instruction cache entry: the raw bytes plus the hash that
// was stamped into insn.imm at decode time.
struct CacheEntry {
    std::vector<uint8_t> bytes;
    uint32_t hash = 0;
};

class X64Backend final : public IArchBackend {
public:
    ArchId archId() const override { return ArchId::X64; }

    const ArchInfo& archInfo() const override { return x64Arch(); }

    // x86-64 instructions are 1..15 bytes; pipeline fetch loops size
    // their window with this (see IArchBackend::maxInsnBytes).
    size_t maxInsnBytes() const override { return 15; }
    size_t minInsnBytes() const override { return 1; }

    Result<DecodedInsn> decode(std::span<const uint8_t> bytes,
                               Addr pc) const override {
        if (bytes.empty()) {
            return Result<DecodedInsn>::failure(
                "need at least 1 byte to decode an x86-64 instruction");
        }
        ZydisDecodedInstruction insn;
        // DecodeInstruction (no operand decode) — operands are recovered
        // on demand by formatDecoded/liftDecoded via decodeFull.
        const ZyanStatus st = ZydisDecoderDecodeInstruction(
            &x64::decoder(), nullptr, bytes.data(), bytes.size(), &insn);
        if (!ZYAN_SUCCESS(st) || insn.length == 0 ||
            insn.length > bytes.size()) {
            return Result<DecodedInsn>::failure(
                "invalid or truncated x86-64 instruction encoding");
        }

        DecodedInsn out;
        out.insn.pc = pc;
        out.insn.length = insn.length;
        out.insn.word = loadLe32(bytes.first(insn.length));
        out.insn.imm = static_cast<int32_t>(
            fnv1a32(bytes.first(insn.length)));
        out.insn.id = InsnId::Invalid;
        out.bytes.assign(bytes.begin(),
                         bytes.begin() + static_cast<std::ptrdiff_t>(insn.length));

        remember(pc, out);
        return Result<DecodedInsn>::success(std::move(out));
    }

    std::string formatInsn(const Insn& insn,
                           const InsnSymResolver* symResolver) const override {
        // Legacy Insn-only path: recover the raw bytes from the decode
        // cache and re-dispatch through formatDecoded.
        const CacheEntry* e = find(insn);
        if (!e) return "?";
        DecodedInsn d;
        d.insn = insn;
        d.bytes = e->bytes;
        return formatDecoded(d, symResolver);
    }

    std::string formatDecoded(const DecodedInsn& decoded,
                              const InsnSymResolver* /*symResolver*/) const override {
        ZydisDecodedInstruction insn;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!x64::decodeFull(decoded.bytes, decoded.insn.pc, insn, ops)) {
            return "?";
        }
        // Intel syntax — the common decompiler output style (documented
        // choice; AT&T would need ZYDIS_FORMATTER_STYLE_ATT).
        char buf[256];
        const ZyanStatus st = ZydisFormatterFormatInstruction(
            &x64::formatter(), &insn, ops, insn.operand_count_visible, buf,
            sizeof(buf), decoded.insn.pc, nullptr);
        if (!ZYAN_SUCCESS(st)) return "?";
        return std::string(buf);
    }

    LiftedInsn lift(const Insn& insn) const override {
        const CacheEntry* e = find(insn);
        if (!e) {
            // No decode() on record for this Insn — cannot recover the
            // encoding. Emit the opaque marker so the instruction is at
            // least visible as a side effect rather than a silent nop.
            LiftedInsn out;
            out.stmts.push_back(Stmt::makeSyscall(x64::kUnsupportedSyscall));
            out.term.kind = TermKind::Fall;
            return out;
        }
        DecodedInsn d;
        d.insn = insn;
        d.bytes = e->bytes;
        return liftDecoded(d);
    }

    LiftedInsn liftDecoded(const DecodedInsn& decoded) const override {
        return x64::liftInstruction(decoded.insn.pc, decoded.bytes);
    }

    // assemble() inherits the default "not supported" — Keystone is a
    // later slice (Phase-2 in-place assembler work).

private:
    // Record pc -> raw bytes so the Insn-only lift/formatInsn path can
    // re-decode. Bounded: an oversized cache is dropped wholesale (the
    // next decode() of the same pc simply repopulates it).
    void remember(Addr pc, const DecodedInsn& d) const {
        std::lock_guard<std::mutex> lock(mu_);
        if (cache_.size() >= (size_t{1} << 18)) cache_.clear();
        cache_[pc] = CacheEntry{d.bytes,
                                static_cast<uint32_t>(d.insn.imm)};
    }

    const CacheEntry* find(const Insn& insn) const {
        std::lock_guard<std::mutex> lock(mu_);
        const auto it = cache_.find(insn.pc);
        if (it == cache_.end()) return nullptr;
        const CacheEntry& e = it->second;
        // Validate against the fields decode() stamped: byte count and
        // the FNV hash (insn.imm). word is implied by the hash+length.
        if (e.bytes.size() != insn.length ||
            static_cast<uint32_t>(insn.imm) != e.hash) {
            return nullptr;
        }
        return &e;
    }

    mutable std::mutex mu_;
    mutable std::unordered_map<Addr, CacheEntry> cache_;
};

}  // namespace

const IArchBackend& x64Backend() {
    static const X64Backend kX64;
    return kX64;
}

namespace {

class X86Backend final : public IArchBackend {
public:
    ArchId archId() const override { return ArchId::X86; }
    const ArchInfo& archInfo() const override { return x86Arch(); }
    size_t maxInsnBytes() const override { return 15; }
    size_t minInsnBytes() const override { return 1; }

    Result<DecodedInsn> decode(std::span<const uint8_t> bytes,
                               Addr pc) const override {
        if (bytes.empty()) {
            return Result<DecodedInsn>::failure(
                "need at least 1 byte to decode an x86 instruction");
        }
        ZydisDecodedInstruction insn;
        const ZyanStatus st = ZydisDecoderDecodeInstruction(
            &x86::decoder32(), nullptr, bytes.data(), bytes.size(), &insn);
        if (!ZYAN_SUCCESS(st) || insn.length == 0 ||
            insn.length > bytes.size()) {
            return Result<DecodedInsn>::failure(
                "invalid or truncated x86 instruction encoding");
        }
        DecodedInsn out;
        out.insn.pc = pc;
        out.insn.length = insn.length;
        out.insn.word = loadLe32(bytes.first(insn.length));
        out.insn.imm = static_cast<int32_t>(
            fnv1a32(bytes.first(insn.length)));
        out.insn.id = InsnId::Invalid;
        out.bytes.assign(bytes.begin(),
                         bytes.begin() + static_cast<std::ptrdiff_t>(insn.length));
        remember(pc, out);
        return Result<DecodedInsn>::success(std::move(out));
    }

    std::string formatInsn(const Insn& insn,
                           const InsnSymResolver* symResolver) const override {
        const CacheEntry* e = find(insn);
        if (!e) return "?";
        DecodedInsn d;
        d.insn = insn;
        d.bytes = e->bytes;
        return formatDecoded(d, symResolver);
    }

    std::string formatDecoded(const DecodedInsn& decoded,
                              const InsnSymResolver* /*symResolver*/) const override {
        ZydisDecodedInstruction insn;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!x86::decodeFull32(decoded.bytes, decoded.insn.pc, insn, ops))
            return "?";
        char buf[256];
        const ZyanStatus st = ZydisFormatterFormatInstruction(
            &x64::formatter(), &insn, ops, insn.operand_count_visible, buf,
            sizeof(buf), decoded.insn.pc, nullptr);
        if (!ZYAN_SUCCESS(st)) return "?";
        return std::string(buf);
    }

    LiftedInsn lift(const Insn& insn) const override {
        const CacheEntry* e = find(insn);
        if (!e) {
            LiftedInsn out;
            out.stmts.push_back(Stmt::makeSyscall(x64::kUnsupportedSyscall));
            out.term.kind = TermKind::Fall;
            return out;
        }
        DecodedInsn d;
        d.insn = insn;
        d.bytes = e->bytes;
        return liftDecoded(d);
    }

    LiftedInsn liftDecoded(const DecodedInsn& decoded) const override {
        return x86::liftInstruction32(decoded.insn.pc, decoded.bytes);
    }

private:
    void remember(Addr pc, const DecodedInsn& d) const {
        std::lock_guard<std::mutex> lock(mu_);
        if (cache_.size() >= (size_t{1} << 18)) cache_.clear();
        cache_[pc] = CacheEntry{d.bytes, static_cast<uint32_t>(d.insn.imm)};
    }

    const CacheEntry* find(const Insn& insn) const {
        std::lock_guard<std::mutex> lock(mu_);
        const auto it = cache_.find(insn.pc);
        if (it == cache_.end()) return nullptr;
        const CacheEntry& e = it->second;
        if (e.bytes.size() != insn.length ||
            static_cast<uint32_t>(insn.imm) != e.hash) {
            return nullptr;
        }
        return &e;
    }

    mutable std::mutex mu_;
    mutable std::unordered_map<Addr, CacheEntry> cache_;
};

}  // namespace

const IArchBackend& x86Backend() {
    static const X86Backend kX86;
    return kX86;
}

namespace {

// backendFor(ArchId::X64) / backendFor(ArchId::X86) resolve through the
// dc_arch registry. The registrar lives in this TU so it is linked
// whenever x64Backend() or x86Backend() is referenced.
struct X64BackendRegistration {
    X64BackendRegistration() {
        registerArchBackend(ArchId::X64, x64Backend());
        registerArchBackend(ArchId::X86, x86Backend());
    }
};
const X64BackendRegistration kX64BackendRegistration;

}  // namespace

}  // namespace dc
