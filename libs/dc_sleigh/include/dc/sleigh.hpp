#pragma once

// dc_sleigh — SLEIGH-to-IR bridge, Phase-7 v1 (BUILD_PLAN).
//
// WHAT THIS IS
// -----------
// A bounded parser for a documented SUBSET of the Ghidra .slaspec format,
// plus a constructor-style pattern matcher that turns raw instruction
// bytes into (mnemonic, named field operands) — the same "match a bit
// pattern, extract fields" model SLEIGH uses, minus p-code semantics.
//
// WHAT v1 PARSES (the "dc-sleigh v1" grammar)
// -------------------------------------------
//   # comment                    (also // comments; ; NOT supported)
//   define endian   = little|big
//   define alignment = <positive int>
//   define addrsize = 32|64       (optional; default 32)
//   define token <name> offset=<n> size=<n> { ...fields... }
//   define pattern <name> { token = <name>; fix <field> = <value>; field <field>; }
//
// Token field list syntax (one field per line inside the braces; braces
// may also appear inline):
//   <fieldname> : <width> [= <value>]
// Fields are declared MOST-SIGNIFICANT-BIT FIRST (the real .slaspec
// convention): the first field occupies the top `width` bits of the
// token's size*8 bits. Widths must sum exactly to size*8.
// Optional `= <value>` makes the field a fixed-bit constraint checked
// at parse time against the token layout (value must fit in width).
//
// Pattern body items, one per line:
//   token = <token name>          (exactly one, required)
//   fix   <field> = <value>       (repeatable; value must fit field width)
//   field <field>                 (repeatable; operand extracted in order)
// Numbers: decimal, 0x-hex, 0b-binary. Names: [A-Za-z_][A-Za-z0-9_.]*.
//
// WHAT v1 REJECTS (clean error, never a crash)
// -------------------------------------------
// Everything else in real .slaspec/.sinc/.sl files: @define blocks,
// constructors (:name), p-code semantic tables, operand type mappings,
// delayed slots, endianness-per-field overrides, `define` keys other
// than the four above, multiple tokens per instruction word, size>8
// tokens, non-power-of-two/alignment inconsistencies, negative numbers,
// duplicate names. See parseSleighSpec() error strings for specifics.
//
// MATCHING MODEL
// --------------
// Patterns are tried in DECLARATION ORDER; the first pattern whose token
// has enough bytes available AND whose `fix` constraints all hold wins.
// (Real SLEIGH resolves constructor conflicts by specificity ranking;
// v1 relies on spec authors ordering specific patterns first — the same
// rule Ghidra specs effectively follow.)
//
// DECODE PATH
// -----------
// SleighBackend implements IArchBackend (libs/dc_arch). The Insn
// carrier is populated as follows (documented contract, mirrors the
// dc_x86 approach for shapes Insn cannot hold):
//   insn.pc      = instruction address
//   insn.length  = consumed bytes (token size)
//   insn.word    = first min(4,length) bytes little-endian, zero-padded
//   insn.id      = InsnId::Invalid (InsnId is the RISC-V enum)
//   insn.rd/rs1/rs2/imm/funct3/funct7 = raw field value when a matched
//                  operand field carries that name (0 otherwise)
//   insn.bytes (DecodedInsn) = exact raw encoding consumed
// formatDecoded()/liftDecoded() re-run the pattern match on
// DecodedInsn::bytes, so they see the full operand list; the Insn-only
// lift()/formatInsn() go through a pc-keyed decode cache exactly like
// the x86-64 backend.
//
// LIFTING STATUS: decode + disassembly work end-to-end. liftDecoded()
// emits an opaque `Syscall kSleighUnsupported` marker + Fall — the
// SLEIGH p-code → IR translator is the NEXT slice (see ROADMAP below).
//
// REGISTER/ABI MODEL: v1 specs carry no register file or calling
// convention declarations, so SleighBackend::archInfo() exposes an
// ArchInfo with addrBits from `define addrsize`, an empty RegisterFile,
// and a default (empty) CallingConv. ABI-aware lifting must wait for a
// `define register`/space extension.
//
// ROADMAP (next slices)
// ---------------------
//  1. `define space`/`define register` → real RegisterFile + symbol
//     resolution for operand fields (reg:<n> vs scalar immediates).
//  2. p-code constructor bodies (:name ... = pattern) + the .sinc
//     disassembly table → per-pattern semantic templates.
//  3. p-code → IR translator (the actual SLEIGH semantics): temp
//     space, COPY/LOAD/STORE/INT_* ops → Stmt/Expr.
//  4. .sla binary cache (compiled specs) so real Ghidra .slaspec files
//     for MIPS32/PPC/TriCore/Xtensa can be consumed without re-parsing.
//  5. Constructor specificity ordering + multi-token (prefix) ISAs.

#include "dc/arch_backend.hpp"
#include "dc/result.hpp"

#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace dc::sleigh {

// One field of a token: `width` bits ending at LSB position `lsb`.
// `fixed` (when hasFixed) constrains the extracted value to `fixedValue`.
struct FieldDef {
    std::string name;
    uint32_t width = 0;
    uint32_t lsb = 0;
    bool hasFixed = false;
    uint64_t fixedValue = 0;
};

// `define token` — a bit-layout template of `sizeBytes` bytes placed at
// `offset` (v1 requires offset == 0 for the instruction token; other
// offsets are rejected).
struct TokenDef {
    std::string name;
    uint32_t offset = 0;
    uint32_t sizeBytes = 0;
    std::vector<FieldDef> fields;  // declaration order = MSB-first layout

    const FieldDef* field(std::string_view name) const;
    // Extract one field's value from a raw token word (raw is already
    // endian-normalized to a uint64).
    uint64_t extract(uint64_t raw, const FieldDef& f) const;
};

// `define pattern` — one constructor: a mnemonic, the token it matches,
// fixed field constraints, and the operand fields extracted in order.
struct InsnPattern {
    std::string name;
    std::string tokenName;
    size_t line = 0;  // source line of 'define pattern' (diagnostics)
    // (field name, required value) constraints checked against the
    // token's extracted field values.
    std::vector<std::pair<std::string, uint64_t>> fixes;
    // Operand fields, in declaration order — the decoded operand list.
    std::vector<std::string> operandFields;
};

// A successful pattern match against instruction bytes.
struct SleighDecode {
    const InsnPattern* pattern = nullptr;
    const TokenDef* token = nullptr;
    uint64_t raw = 0;          // endian-normalized token word
    uint32_t insnBytes = 0;    // bytes consumed (= token->sizeBytes)
    std::vector<std::pair<std::string, uint64_t>> operands;
};

// Parsed .slaspec subset. Immutable after parseSleighSpec() returns;
// share via const SleighSpec& (the backend does not copy it).
struct SleighSpec {
    bool bigEndian = false;
    uint32_t alignment = 1;
    uint32_t addrBits = 32;
    std::vector<TokenDef> tokens;
    std::vector<InsnPattern> patterns;

    const TokenDef* tokenByName(std::string_view name) const;
    const InsnPattern* patternByName(std::string_view name) const;

    // Match instruction bytes against the pattern table. `bytes` is the
    // remaining stream at pc; patterns whose token needs more bytes than
    // available are skipped. Returns false when nothing matches.
    // First match in declaration order wins (see file header).
    bool decode(std::span<const uint8_t> bytes, SleighDecode& out) const;

    // Render "mnemonic f0=v0 f1=v1 ..." (decimal values). Deterministic
    // format used by formatDecoded(); e.g. "add rd=5 rs=3 rt=2".
    std::string format(const SleighDecode& d) const;

    // Build the IArchBackend-facing descriptor: addrBits from the spec,
    // empty register file / calling convention (see header ROADMAP).
    ArchInfo archInfo() const;
};

// Parse the dc-sleigh v1 grammar. On failure returns Result::failure with
// a line-numbered diagnostic; never throws on malformed input.
Result<SleighSpec> parseSleighSpec(std::string_view text);

// Marker syscall number emitted by liftDecoded() until the p-code
// translator lands (same convention as dc_x86's kUnsupportedSyscall).
constexpr uint32_t kSleighUnsupportedSyscall = 0xffff;

// ---------------------------------------------------------------------------
// IArchBackend adapter
// ---------------------------------------------------------------------------
//
// One SleighBackend per parsed spec — specs are dynamic, so there is no
// process-wide singleton and no backendFor(ArchId::SLEIGH) registration
// in v1 (that wiring arrives with the CLI "--sleigh <file>" slice).
// The backend borrows the spec: `spec` must outlive the backend.
class SleighBackend : public IArchBackend {
public:
    explicit SleighBackend(const SleighSpec& spec) : spec_(&spec) {
        arch_ = spec.archInfo();
    }

    ArchId archId() const override { return ArchId::SLEIGH; }
    const ArchInfo& archInfo() const override { return arch_; }

    // Instruction length = token size; v1 specs declare size<=8 tokens,
    // but the pipeline contract uses these bounds for fetch windows.
    size_t maxInsnBytes() const override {
        size_t m = minInsnBytes();
        for (const auto& t : spec_->tokens)
            if (t.sizeBytes > m) m = t.sizeBytes;
        return m;
    }
    size_t minInsnBytes() const override {
        size_t m = SIZE_MAX;
        for (const auto& t : spec_->tokens)
            if (!t.fields.empty() && t.sizeBytes < m) m = t.sizeBytes;
        return m == SIZE_MAX ? 1 : m;
    }

    Result<DecodedInsn> decode(std::span<const uint8_t> bytes,
                               Addr pc) const override;
    std::string formatInsn(const Insn& insn,
                           const InsnSymResolver* symResolver = nullptr)
        const override;
    LiftedInsn lift(const Insn& insn) const override;
    std::string formatDecoded(const DecodedInsn& decoded,
                              const InsnSymResolver* symResolver = nullptr)
        const override;
    LiftedInsn liftDecoded(const DecodedInsn& decoded) const override;

private:
    const SleighSpec* spec_;
    ArchInfo arch_;

    // pc -> consumed bytes cache backing the Insn-only hooks (the Insn
    // carrier cannot hold the operand list; see file header). Same
    // pattern as dc_x86's X64Backend.
    struct CacheEntry {
        std::vector<uint8_t> bytes;
    };
    void remember(Addr pc, const DecodedInsn& d) const;
    const CacheEntry* find(const Insn& insn) const;

    mutable std::mutex cacheMu_;
    mutable std::unordered_map<Addr, CacheEntry> cache_;
};

// Factory: returns a backend borrowing `spec` (spec must outlive it).
// Prefer stack allocation of the result's pointee in tests/tools.
std::unique_ptr<IArchBackend> makeSleighBackend(const SleighSpec& spec);

}  // namespace dc::sleigh
