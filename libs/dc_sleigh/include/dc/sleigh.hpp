#pragma once

// dc_sleigh — SLEIGH-to-IR bridge, Phase-7 v1 (BUILD_PLAN).
//
// WHAT THIS IS (v2)
// -----------------
// A bounded parser for a documented SUBSET of the Ghidra .slaspec format,
// plus a constructor-style pattern matcher that turns raw instruction
// bytes into (mnemonic, named field operands), plus a STRUCTURAL parse
// of `define constructor` p-code bodies and a minimal p-code -> IR
// translator covering the common integer/memory/control ops.
//
// WHAT v2 PARSES (the "dc-sleigh v2" grammar)
// ------------------------------------------
//   # comment                    (also // comments; ; NOT supported)
//   .include "file.sinc"         (top-level; resolved relative to the
//                                 including file's directory, depth <= 16,
//                                 include cycles rejected; requires the
//                                 parseSleighSpecFile /
//                                 parseSleighSpecWithDir entry points —
//                                 plain parseSleighSpec(text) rejects
//                                 includes because it has no base dir)
//   define endian   = little|big
//   define alignment = <positive int>
//   define addrsize = 32|64       (optional; default 32)
//   define <NAME>   = <constexpr> (macro constant; NAME must not collide
//                                 with a grammar keyword. constexpr is a
//                                 + - * / % << >> & | ^ expression over
//                                 decimal/0x/0b integers, earlier macro
//                                 names, and parentheses. Usable in
//                                 pattern 'fix' values, constructor
//                                 immediates, and 'local' sizes.)
//   @define <NAME>  = <constexpr> (same as 'define <NAME> = ...'; the
//                                 multi-line @define operand-type block
//                                 form is NOT supported)
//   define token <name> offset=<n> size=<n> { ...fields... }
//   define pattern <name> { token = <name>; fix <field> = <value>;
//                           field <field>; reg <field>; }
//   define constructor <name> { <p-code statements> }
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
//   fix   <field> = <value>       (repeatable; value = int or macro name)
//   field <field>                 (repeatable; operand extracted in order)
//   reg   <field>                 (repeatable; marks an operand field as a
//                                  REGISTER reference for the p-code
//                                  lifter instead of an immediate scalar;
//                                  must also appear as a 'field' operand)
// Numbers: decimal, 0x-hex, 0b-binary. Names: [A-Za-z_][A-Za-z0-9_.]*.
//
// CONSTRUCTOR / P-CODE SUBSET
// ---------------------------
// `define constructor <name> { ... }` bodies are ';'-separated statements
// (one or more per line). Supported statement forms:
//   local <name> : <nbytes> [= <expr>]     local variable declaration
//   <var> = <atom-or-op-call>              assignment (Copy when atom)
//   <OP>(<dst>, <args...>)                 call form for value ops
//   STORE(<addr>, <val>)                   memory write
//   BRANCH(<target>)                       unconditional branch
//   CALL(<target>[, <args...>])            call marker
//   CALLIND(<target>[, <args...>])         indirect call marker
//   RETURN(<value>)                        return marker
// <atom> is a number, an identifier, or a parenthesized nested op call.
// Op names are the standard p-code spellings (COPY LOAD STORE INT_ADD
// INT_SUB INT_MULT INT_DIV INT_SDIV INT_REM INT_SREM INT_NEGATE INT_NOT
// INT_AND INT_OR INT_XOR INT_EQUAL INT_NOTEQUAL INT_LESS INT_SLESS
// INT_LESSEQUAL INT_SLESSEQUAL INT_ZEXT INT_SEXT INT_LEFT INT_RIGHT
// INT_SRIGHT BOOL_AND BOOL_OR BOOL_XOR BOOL_NEGATE BRANCH CALL CALLIND
// RETURN). Unknown op names parse into POp::Unknown and fail at lift
// time with a diagnostic — never a silent miscompile.
// A constructor is bound to the pattern of the SAME NAME (matched after
// the whole spec is parsed, so order does not matter). Constructors
// without a same-named pattern are a parse error.
//
// Identifier resolution order inside a constructor (documented, matches
// the task contract): constructor variables first — operand vars
// (pattern fields, reg- or imm-typed), then 'local' decls, then implicit
// temps created by assignment LHS — then macro constants (@define /
// define NAME = ...), then other constructors (recorded as POp::UserOp,
// rejected at lift time), else a line-numbered parse error.
//
// WHAT v2 STILL REJECTS (clean error, never a crash)
// -------------------------------------------------
// Real .slaspec/.sinc constructs outside the subset above: multi-token
// (prefix) ISAs and token offset != 0, operand type tables (@define
// blocks), define keys other than those listed, 'space'/'register'
// declarations, context-dependent constructors, delayed slots,
// endianness-per-field overrides, .sla binary specs, constructor
// arguments other than bare field names, and every p-code op not listed
// (INT_CARRY, FLOAT_*, CPUI_*, etc. parse as Unknown -> lift diagnostic).
//
// MATCHING MODEL
// --------------
// Patterns are tried in DECLARATION ORDER; the first pattern whose token
// has enough bytes available AND whose `fix` constraints all hold wins.
// (Real SLEIGH resolves constructor conflicts by specificity ranking;
// v2 relies on spec authors ordering specific patterns first — the same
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
// runs the p-code translator when the matched pattern has a same-named
// `define constructor`; supported ops produce real Stmt/Expr IR (see
// POp below). Unsupported/unknown p-code ops, unresolved identifiers at
// lift time, and patterns WITHOUT a constructor all fall back to the
// opaque `Syscall kSleighUnsupported` marker + Fall — visible as a side
// effect, never a silent miscompile. Use liftDecodedResult() for the
// diagnostic-carrying variant.
//
// TRANSLATED P-CODE -> IR CONVENTIONS (v2, documented approximations)
// -----------------------------------------------------------------
//   * Operand fields are 32-bit-class values. Fields listed in a
//     pattern's 'reg' items become synthetic register ids
//     (kSleighOperandRegBase + operand index); all other operand fields
//     become Imm constants of their extracted value. There is no
//     automatic sign/zero extension of field values — specs that need
//     it must spell INT_SEXT/INT_ZEXT in the constructor (a known gap:
//     operand vars have no declared width, so INT_ZEXT on an operand
//     uses the operand's byte size).
//   * 'local'/'temp' vars become synthetic register ids in private
//     ranges (kSleighLocalRegBase / kSleighTempRegBase + var index).
//     Ids are reused across instructions — safe because p-code temps
//     are written before read within one constructor and never carry
//     state across instructions.
//   * LOAD produces Expr::makeLoad(addr, width=dst var size in bytes,
//     signExt=false); STORE produces Stmt::makeStore(addr, val,
//     width=val var size, or addrBits/8 for non-var values).
//   * INT_DIV/INT_REM map to unsigned DivU/RemU; INT_SDIV/INT_SREM to
//     signed Div/Rem (p-code convention). INT_LESS/LESSEQUAL unsigned,
//     INT_SLESS/SLESSEQUAL signed.
//   * INT_ZEXT/INT_SEXT target width = destination var size*8 bits;
//     INT_LEFT/INT_RIGHT/INT_SRIGHT -> Shl/Shr/Sar.
//   * BRANCH(t): Imm target -> TermKind::Jump{target=imm}; otherwise
//     IndirectJump{targetExpr}. CALL/CALLIND -> Stmt::makeCall with the
//     translated callee + trailing args. RETURN(v) -> TermKind::Return
//     with retVal = translated v (approximation: p-code RETURN carries
//     the return ADDRESS space in real SLEIGH; we treat the operand as
//     the return value expression — documented, revisit with real specs).
//   * Statements after a terminator are still emitted; the LAST
//     terminator-kind statement wins. Multi-exit constructors are out
//     of scope for v2.
//   * CALL args: only trailing explicit args are forwarded; p-code
//     CALLARGS-style varargs are not modeled.
//
// REGISTER/ABI MODEL: v1 specs carry no register file or calling
// convention declarations, so SleighBackend::archInfo() exposes an
// ArchInfo with addrBits from `define addrsize`, an empty RegisterFile,
// and a default (empty) CallingConv. The synthetic sleigh reg ids above
// live outside every architectural range, so regName()/isArgReg() etc.
// treat them as pseudo-registers. ABI-aware lifting must wait for a
// `define register`/space extension.
//
// ROADMAP (next slices)
// ---------------------
//  1. `define space`/`define register`/operand type tables -> real
//     RegisterFile + register-vs-scalar operand typing (replaces the
//     'reg <field>' marker and synthetic ids).
//  2. Remaining p-code ops (INT_CARRY family, FLOAT_*, CPUI_*,
//     MULTIEQUAL, PUSHDATA) + per-space LOAD/STORE addressing.
//  3. Constructor argument lists + context (size=) matching so real
//     Ghidra .slaspec/.sinc files parse unmodified.
//  4. .sla binary cache (compiled specs) so real Ghidra specs for
//     MIPS32/PPC/TriCore/Xtensa can be consumed without re-parsing.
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
    std::string file; // source file label ("" for in-memory text)
    // (field name, required value) constraints checked against the
    // token's extracted field values.
    std::vector<std::pair<std::string, uint64_t>> fixes;
    // Operand fields, in declaration order — the decoded operand list.
    std::vector<std::string> operandFields;
    // Subset of operandFields marked `reg <field>`: register references
    // for the p-code lifter (synthetic reg ids) instead of immediates.
    std::vector<std::string> regFields;
};

// A successful pattern match against instruction bytes.
struct SleighDecode {
    const InsnPattern* pattern = nullptr;
    const TokenDef* token = nullptr;
    uint64_t raw = 0;          // endian-normalized token word
    uint32_t insnBytes = 0;    // bytes consumed (= token->sizeBytes)
    std::vector<std::pair<std::string, uint64_t>> operands;
};

// ---------------------------------------------------------------------------
// p-code constructor AST (structural parse — see header doc for the
// statement grammar and the identifier resolution order)
// ---------------------------------------------------------------------------

// p-code operation codes covered by the v2 subset. POp::Unknown keeps
// the original spelling in PExpr::opName so lift-time diagnostics can
// name it; POp::UserOp marks an identifier that resolved to another
// constructor (real SLEIGH "user-defined op" — rejected at lift time).
enum class POp : uint32_t {
    Unknown,
    Copy, Load, Store,
    IntAdd, IntSub, IntMult, IntDiv, IntSDiv, IntRem, IntSRem,
    IntNegate, IntNot, IntAnd, IntOr, IntXor,
    IntEqual, IntNotEqual,
    IntLess, IntSLess, IntLessEqual, IntSLessEqual,
    IntZExt, IntSExt, IntLeft, IntRight, IntSRight,
    BoolAnd, BoolOr, BoolXor, BoolNegate,
    Branch, Call, CallInd, Return,
    UserOp,
};

struct PExpr;
using PExprPtr = std::shared_ptr<const PExpr>;

// One p-code operand: an immediate, a constructor variable (resolved to
// an index into ConstructorDef::vars), or a nested op call.
struct PArg {
    enum class Kind : uint8_t { Imm, Var, Expr, UserOp, Bad } kind =
        Kind::Imm;
    int64_t imm = 0;        // Kind::Imm
    int32_t var = -1;       // Kind::Var -> ConstructorDef::vars index
    PExprPtr expr;          // Kind::Expr -> nested op call
    std::string name;       // original text (diagnostics / UserOp)
};

// One p-code expression: `OP(arg, ...)` or, for op==Copy with a single
// arg, a bare atom (var/imm/nested expr).
struct PExpr {
    POp op = POp::Unknown;
    std::string opName;      // original op spelling (diagnostics)
    std::vector<PArg> args;
};

enum class PStmtKind : uint8_t {
    LocalDecl,  // optional init -> Assign at that program point
    Assign,     // dst = expr
    Store,      // STORE(addrExpr, valArg)
    Branch,     // BRANCH(target)
    Call,       // CALL / CALLIND (callee + callArgs)
    Return,     // RETURN(value)
};

struct PStmt {
    PStmtKind kind = PStmtKind::Assign;
    std::string dstName;     // Assign/LocalDecl: var name (resolved post-parse)
    int32_t dst = -1;        // resolved ConstructorDef::vars index
    PExpr expr;              // Assign rhs / Branch / Call callee / Return value
    PArg storeVal;           // Store only: value operand
    std::vector<PArg> callArgs;  // Call only: trailing args
    uint32_t localSize = 0;  // LocalDecl only: declared size in bytes
    size_t line = 0;
    std::string file;
};

// A variable visible inside one constructor body.
enum class PVarKind : uint8_t {
    OperandReg,  // pattern 'reg' field -> synthetic register id
    OperandImm,  // other pattern operand field -> Imm of extracted value
    Local,       // 'local name : nbytes' declaration
    Temp,        // implicit temp created by an assignment LHS
};

struct PCtorVar {
    std::string name;
    PVarKind kind = PVarKind::Temp;
    uint32_t sizeBytes = 4;   // Local: declared; Temp/OperandReg: addrBits/8;
                              // OperandImm: max(1, ceil(fieldWidth/8))
    int32_t operandIndex = -1;  // Operand*: index into pattern.operandFields
    std::string fieldName;       // Operand*: token field name (value lookup)
};

// `define constructor <name> { ... }` — bound post-parse to the pattern
// of the same name (ConstructorDef::pattern).
struct ConstructorDef {
    std::string name;
    size_t line = 0;
    std::string file;
    std::vector<PCtorVar> vars;    // operands first, then locals, then temps
    std::vector<PStmt> stmts;
    const InsnPattern* pattern = nullptr;  // set during final validation
};

// Synthetic register-id bases for sleigh vars (see header doc). These
// sit above the FP range (0x4000+) and below nothing architectural —
// Reg nodes with these ids print as pseudo-registers.
constexpr uint32_t kSleighOperandRegBase = 0x7000;  // + operand index
constexpr uint32_t kSleighLocalRegBase = 0x7800;    // + vars index
constexpr uint32_t kSleighTempRegBase = 0x8000;     // + vars index

// Parsed .slaspec subset. Immutable after parseSleighSpec() returns;
// share via const SleighSpec& (the backend does not copy it).
struct SleighSpec {
    bool bigEndian = false;
    uint32_t alignment = 1;
    uint32_t addrBits = 32;
    std::vector<TokenDef> tokens;
    std::vector<InsnPattern> patterns;
    std::vector<ConstructorDef> constructors;
    // Macro constants from 'define <NAME> = <constexpr>' / '@define'.
    std::unordered_map<std::string, uint64_t> macros;

    const TokenDef* tokenByName(std::string_view name) const;
    const InsnPattern* patternByName(std::string_view name) const;
    const ConstructorDef* constructorByName(std::string_view name) const;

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

// Parse the dc-sleigh v2 grammar from an in-memory string. `.include`
// directives are REJECTED here (no base directory to resolve them
// against) — use parseSleighSpecWithDir / parseSleighSpecFile for specs
// that include .sinc files. On failure returns Result::failure with a
// line-numbered diagnostic; never throws on malformed input.
Result<SleighSpec> parseSleighSpec(std::string_view text);

// Parse from a string with an explicit include root: `.include "x.sinc"`
// resolves against `includeDir` (and nested includes against each
// included file's own directory). An empty includeDir rejects includes.
Result<SleighSpec> parseSleighSpecWithDir(std::string_view text,
                                          const std::string& includeDir);

// Parse a spec FILE: `.include` resolves relative to the file's
// directory. I/O failures come back as Result::error.
Result<SleighSpec> parseSleighSpecFile(const std::string& path);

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

    // Diagnostic-carrying variant of liftDecoded(): identical translation,
    // but failures (no constructor, unresolved/unsupported p-code op, bad
    // operand) return Result::error naming the op/statement instead of
    // the opaque Syscall marker. liftDecoded() calls this and falls back
    // to the marker on failure.
    Result<LiftedInsn> liftDecodedResult(const DecodedInsn& decoded) const;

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
