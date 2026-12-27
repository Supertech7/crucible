#pragma once

#include "dc/arch.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace dc {

// ---------------------------------------------------------------------------
// Expressions
// ---------------------------------------------------------------------------

enum class BinOp {
    Add, Sub, Mul, MulH, MulHSU, MulHU, Div, DivU, Rem, RemU,
    And, Or, Xor,
    Shl, Shr, Sar,
    Eq, Ne,
    Lt, Le, Gt, Ge,
    LtU, LeU, GtU, GeU,
    // Zbc carry-less multiply (GF(2) polynomial product). Operands are the
    // two 32-bit values; the op selects which XLEN-bit window of the 64-bit
    // carry-less product is produced: Clmul = bits [31:0],
    // ClmulH = bits [63:32], ClmulR = bits [62:31]. All three are
    // commutative. Emitted as dc_clmul* helper calls (uint32_t result).
    Clmul, ClmulH, ClmulR,
    // RV32F/RV32D floating-point arithmetic and comparisons. Operands and
    // results are FP registers (or FImm constants); the *S variants compute
    // in single precision, the *D variants in double precision.
    FAddS, FSubS, FMulS, FDivS, FMinS, FMaxS,
    FSGnjS, FSGnjnS, FSGnjxS,
    FEqS, FLtS, FLeS,   // produce int32 0/1 in an integer register
    FAddD, FSubD, FMulD, FDivD, FMinD, FMaxD,
    FSGnjD, FSGnjnD, FSGnjxD,
    FEqD, FLtD, FLeD,
};

const char* binOpSymbol(BinOp op);
bool isComparison(BinOp op);
bool isUnsignedComparison(BinOp op);
// RV32F/D classification helpers shared by passes/emitter.
bool isFpBinOp(BinOp op);
uint32_t fpBinWidth(BinOp op);   // 4 = single precision, 8 = double
bool isFpSingle(BinOp op);
bool isFpCompare(BinOp op);

enum class UnOp {
    Neg, LogNot, BitNot, Clz, Ctz, CPop, Rev8,
    // RV32F/D unary FP ops: operand is an FP reg/FImm (*S single, *D double),
    // result is FP reg/FImm.
    FSqrtS, FSqrtD,
    // Classify: result is int32 in an integer register.
    FClassS, FClassD,
    // Raw bit moves between integer and FP register files (no conversion):
    // FMvXW: int32 <- low 32 bits of float reg; FMvWX: float <- int32 bits.
    // (Only the 32-bit variants exist on RV32; the D variants are RV64-only.)
    FMvXW, FMvWX,
    // Integer <-> floating-point conversions. First letter = destination:
    // FCvtWS = fcvt.w.s (int32 <- float), FCvtSW = fcvt.s.w (float <- int32),
    // U suffix = unsigned integer side. SD/DS = float<->double.
    FCvtWS, FCvtWUS, FCvtWD, FCvtWUD,
    FCvtSW, FCvtSWU, FCvtSD, FCvtDS,
    FCvtDW, FCvtDWU,
    // Zicsr CSR access. The operand is Imm(csr number): CsrRead yields the
    // CSR's current value (impure — CSRs are mutable state), CsrAddr marks
    // a CSR store target (used only as a Store address).
    CsrRead, CsrAddr,
    // NEON half/bfloat16 <-> single conversions (appended; isFpUnOp covers
    // them via the second range). Same first-letter = destination naming:
    //   FCvtSH: fp16  -> fp32   (fcvt.s.h)
    //   FCvtHS: fp32  -> fp16   (fcvt.h.s)
    //   FCvtSB: bf16  -> fp32   (fcvt.s.b)
    //   FCvtBS: fp32  -> bf16   (fcvt.b.s, BFCVTN)
    //   FCvtTO: fp64  -> fp32, round-to-odd narrow (FCVTXN)
    // Narrow results that are fp16/bf16 have no FImm width, so the
    // constant folder only folds the ops whose result is fp32/fp64.
    FCvtSH, FCvtHS, FCvtSB, FCvtBS, FCvtTO,
    // 64-bit raw bit-reinterpret move int64 bits -> double bit pattern
    // (fmv.d.x; no numeric conversion): operand is an integer value,
    // result is FP-valued (double). The inverse FMvXD is documented at
    // the enum tail.
    FMvDX,
    // FP-domain round-to-integral ops (double precision only; operand
    // and result are both double-VALUED — the integral result stays in
    // FP format, unlike the FCvt* ops which yield an integer register
    // value). These model the PPC frin/friz/frip/frim family:
    //   FTruncD:  round toward zero        (C trunc)
    //   FCeilD:   round toward +infinity   (C ceil)
    //   FFloorD:  round toward -infinity   (C floor)
    //   FRoundD:  round to nearest, ties-to-even (C nearbyint/rint —
    //             the FPSCR RN default; specs whose rounding mode is
    //             unmodeled assume RN)
    FTruncD, FCeilD, FFloorD, FRoundD,
    // 64-bit raw bit-reinterpret move, the FMvDX inverse (fmv.x.d):
    // operand is an FP value (double), result is INTEGER-valued — the
    // raw 64-bit bit pattern as an int64. Needed by MIPS32
    // dmfc1/dmtc1/mfhc1/mthc1 (64-bit GPR<->FPR moves). Appended at the
    // enum tail and deliberately NOT covered by isFpUnOp: that
    // classifier feeds exprFpResult/exprFpValued, which must report the
    // result as integer-valued, and the detail_ssa copy of the
    // int-result exclusion list cannot be extended for a tail-appended
    // op. Every consumer therefore treats FMvXD as an ordinary
    // integer unop — exactly its result type.
    FMvXD,
};

bool isFpUnOp(UnOp op);

// Bit-count operations whose numerical result depends on the machine
// operand width (not merely on the operand's value). Rev8 is grouped with
// them in the emitter, but is not a count operation: its byte-reverse
// semantics are defined separately by each backend.
inline bool isCountUnOp(UnOp op) {
    return op == UnOp::Clz || op == UnOp::Ctz || op == UnOp::CPop;
}

// Condition-flag operations (IR v2). A Flag node yields ONE 1-bit result —
// the named flag of the corresponding binary arithmetic — while the
// arithmetic result itself is a separate Expr node (e.g. `a + b` as Bin::Add
// plus `Flag(CarryAdd, a, b)` for its carry-out). This keeps every Expr a
// single-result node, which all existing traversals assume. RV32 has no
// flag-producing instructions, so no RV32 pass consumes these yet; they
// exist so future x86/ARM lifters do not need hacks.
enum class FlagOp : uint32_t {
    CarryAdd,     // unsigned carry-out of lhs + rhs
    CarrySub,     // unsigned borrow of lhs - rhs
    OverflowAdd,  // signed overflow of lhs + rhs
    OverflowSub,  // signed overflow of lhs - rhs
};

const char* flagOpName(FlagOp op);

struct Expr;
struct Stmt;
using ExprPtr = std::shared_ptr<const Expr>;

// makeConcat width argument meaning "capture structurally exact operand
// width metadata". A literal 0 is different: it records an explicitly
// unknown/dynamic lane width and prevents later reconstruction from
// re-inferring layout from whatever expression a child was rewritten into.
inline constexpr uint32_t kConcatWidthInfer = 0xffffffffu;

struct Expr {
    // IR v2 kinds (additive infrastructure for future x86/ARM lifters —
    // the RV32 lifter never produces them):
    //   Extract:   bits [loBit, loBit + bits) of lhs; `bits` = slice width
    //   Concat:    lhs (high) : rhs (low) join; `bits` = total width when
    //              both operands carry one, else 0
    //   ZeroExt:   zero-extend lhs to `bits` bits
    //   SignExt:   sign-extend the low `srcBits` bits of lhs to `bits`
    //              bits (`srcBits == 0` falls back to lhs->bits for
    //              legacy/hand-built nodes)
    //   Intrinsic: opaque `auxOp` id applied to `args` (the only n-ary
    //              node; every other kind uses lhs/rhs/selElse)
    //   Flag:      1-bit flag result; `auxOp` = FlagOp, lhs/rhs = operands
    enum class Kind { Imm, Reg, Ssa, Bin, Un, Load, Select, Opaque,
                      FImm, Fma,
                      Extract, Concat, ZeroExt, SignExt, Intrinsic, Flag };

    Kind kind = Kind::Opaque;
    int64_t imm = 0;
    uint32_t reg = 0;
    uint32_t ssa = 0;
    BinOp binOp = BinOp::Add;
    UnOp unOp = UnOp::Neg;
    ExprPtr lhs;
    ExprPtr rhs;
    ExprPtr selElse;  // Select: else operand (lhs = condition, rhs = then)
    uint32_t width = 4;   // Load/FImm/Fma width in bytes (F*: 4 = single, 8 = double)
    bool signExt = true;  // Load sign extension
    uint32_t fpSize = 0;  // Load: 4 (flw) / 8 (fld) marks an FP-typed load
    uint32_t fmaOp = 0;   // Fma: 0=fmadd, 1=fmsub, 2=fnmsub, 3=fnmadd

    // IR v2 fields (all default to "unspecified"; see the Kind comment):
    uint16_t bits = 0;    // explicit result width in bits (1/8/16/32/64/
                          // 128/256); 0 = unspecified/legacy. Populated by
                          // the factories where unambiguous: Imm/Reg/Ssa
                          // -> 32, Load/FImm/Fma -> width*8, and the v2
                          // kinds per their width parameter.
    uint16_t concatHiBits = 0; // Concat: semantic width of the high operand.
    uint16_t concatLoBits = 0; // Concat: semantic width of the low operand.
                               // These are recorded on the node because
                               // rewrites may remove width-carrying children.
    uint16_t srcBits = 0; // SignExt: explicit source width in bits. Width
                          // metadata on the operand is optimization-lossy —
                          // range rewrites may remove a width-carrying
                          // Extract — so the extension records the width it
                          // was built with. 0 = capture/fall back to lhs.
    uint16_t countBits = 0; // Un Clz/Ctz/CPop: operand-domain width in bits.
                            // Like srcBits, this is semantic because range
                            // rewrites may remove width-carrying operands.
                            // 0 = legacy/unspecified (arch/evaluator width).
    uint16_t loBit = 0;   // Extract: bit index of the slice's low end
    // Structural tree height (leaf = 1), maintained once by intern() so
    // inlining passes can bound the expressions they compose in O(1).
    // Saturates at 0xffff; derived from the child pointers, so it is not
    // part of structural equality.
    uint16_t depth = 1;
    // Expanded-tree node count (leaf = 1): every use of a shared child is
    // counted at that use, matching printer/naive-consumer cost. Like depth,
    // intern() maintains it in O(1), it saturates at 0xffff, and it is not
    // part of structural equality.
    uint16_t expandedCost = 1;
    uint32_t auxOp = 0;   // Intrinsic: intrinsic id; Flag: FlagOp value
    // Intrinsic: argument list. Declared last so the hot scalar fields
    // stay at their offsets; vector-of-shared_ptr is cheap to copy.
    std::vector<ExprPtr> args;

    // Memoized isPure() result: -1 unknown, 0 false, 1 true. isPure() is a
    // pure function of the (immutable) node, so the cached value never goes
    // stale; it exists so repeated purity queries on hot paths are O(1).
    // mutable + atomic because isPure takes const ExprPtr& and passes may
    // query from worker threads.
    mutable std::atomic<int8_t> pureCache{-1};

    Expr() = default;
    // std::atomic is neither copyable nor assignable, so the implicit
    // special members are replaced by explicit ones that copy the cached
    // purity bit (harmless: intern() resets it before storing).
    Expr(const Expr& o) noexcept { copyFrom(o); }
    Expr& operator=(const Expr& o) noexcept {
        if (this != &o) copyFrom(o);
        return *this;
    }
    // Move ops: intern(Expr) takes its argument by value and every factory
    // passes std::move(node), so without these the by-value parameter and
    // the make_shared<Expr>(std::move(e)) store each pay a full copyFrom
    // (shared_ptr refcount churn on lhs/rhs/selElse/args) per intern call.
    // Scalar fields copy; the child pointers move. The moved-from husk is
    // poisoned to Kind::Opaque so an accidental reuse cannot alias the
    // moved children (Opaque is never interned/merged anyway).
    Expr(Expr&& o) noexcept { moveFrom(std::move(o)); }
    Expr& operator=(Expr&& o) noexcept {
        if (this != &o) moveFrom(std::move(o));
        return *this;
    }

    // Hash-consing entry point: returns the canonical shared_ptr for `e`.
    // Structurally identical expressions (per sameExpr) that were built
    // through the makeX factories or this function share ONE object, so
    // sameExpr's pointer-equality fast path fires. Expr::Kind::Opaque is
    // exempt: sameExpr deliberately treats two Opaques as unequal, so they
    // are never merged — intern() returns a fresh object for them, exactly
    // like the old make_shared behavior.
    //
    // `e` is taken BY VALUE: pass std::move(node) from factories to avoid a
    // copy. On a table miss the node is moved into the canonical object;
    // on a hit the argument is discarded.
    static ExprPtr intern(Expr e);

    static ExprPtr makeImm(int64_t value);
    static ExprPtr makeReg(uint32_t reg);
    static ExprPtr makeSsa(uint32_t id);
    static ExprPtr makeBin(BinOp op, ExprPtr lhs, ExprPtr rhs);
    // countWidthBits is significant only for Clz/Ctz/CPop. Lifters pass
    // the machine operand width explicitly because range rewrites may
    // remove width-carrying Extract operands; 0 means legacy/infer.
    static ExprPtr makeUn(UnOp op, ExprPtr operand,
                          uint32_t countWidthBits = 0);
    static ExprPtr makeLoad(ExprPtr addr, uint32_t width, bool signExt,
                            uint32_t fpSize = 0);
    static ExprPtr makeSelect(ExprPtr cond, ExprPtr thenE, ExprPtr elseE);
    static ExprPtr makeOpaque();
    // FImm: raw IEEE bit pattern in `imm` (low 32 bits for width==4).
    static ExprPtr makeFImm(int64_t bits, uint32_t width);
    // Fma: fused multiply-add `a*b ± c`; lhs/rhs are multiplicands,
    // selElse is the addend. `fmaOp` selects the sign variant.
    static ExprPtr makeFma(uint32_t fmaOp, uint32_t width, ExprPtr a,
                           ExprPtr b, ExprPtr c);

    // IR v2 factories (all interned; no constant folding — the RV32
    // lifter never builds these, so they stay opaque to the folder).
    // Null/invalid operands yield makeOpaque(), matching the other makers.
    static ExprPtr makeExtract(ExprPtr src, int loBit, int widthBits);
    // Optional widths are semantic overrides for operands whose Expr
    // metadata is heuristic (notably raw registers). When omitted the
    // factory captures only structurally exact width nodes; legacy scalar
    // expressions remain dynamic/unknown rather than freezing Reg's
    // inherited 32-bit metadata into the bit-vector layout.
    static ExprPtr makeConcat(ExprPtr hi, ExprPtr lo,
                              uint32_t hiWidthBits = kConcatWidthInfer,
                              uint32_t loWidthBits = kConcatWidthInfer);
    static ExprPtr makeZeroExt(ExprPtr src, int toBits);
    // `srcBits == 0` captures src->bits (the common lifter form wraps the
    // operand in a width-carrying Extract). Pass an explicit width when
    // rebuilding an existing SignExt whose operand has been rewritten.
    static ExprPtr makeSignExt(ExprPtr src, int toBits, int srcBits = 0);
    static ExprPtr makeIntrinsic(uint32_t id, std::vector<ExprPtr> args);
    static ExprPtr makeFlag(FlagOp op, ExprPtr lhs, ExprPtr rhs);

private:
    void copyFrom(const Expr& o) noexcept;
    void moveFrom(Expr&& o) noexcept;
};

// Width SignExt sign-extends FROM. New nodes carry srcBits explicitly;
// legacy/hand-built nodes fall back to the operand metadata (0 when both
// are unknown, which evaluators treat as the machine container width).
inline uint16_t signExtSourceWidth(const ExprPtr& e) {
    if (!e || e->kind != Expr::Kind::SignExt) return 0;
    if (e->srcBits != 0) return e->srcBits;
    return e->lhs ? e->lhs->bits : 0;
}

// Explicit operand-domain width of a bit-count operation; 0 for legacy
// nodes. This deliberately does not infer from the operand: Reg/Bin width
// metadata is heuristic, and rewrites may remove exact width nodes.
inline uint16_t countOpWidth(const ExprPtr& e) {
    if (!e || e->kind != Expr::Kind::Un || !isCountUnOp(e->unOp)) return 0;
    return e->countBits;
}

// Rebuild a unary node after replacing its operand, preserving semantic
// metadata that is not part of the operand tree.
inline ExprPtr remakeUn(const ExprPtr& e, ExprPtr operand) {
    if (!e || e->kind != Expr::Kind::Un) return nullptr;
    return Expr::makeUn(e->unOp, std::move(operand), countOpWidth(e));
}

// Explicit Concat operand widths. Zero means unknown/legacy dynamic width;
// deliberately no fallback to child `bits`, because raw Reg/Bin metadata is
// heuristic and must not become bit-vector layout semantics in evaluators.
inline uint16_t concatHiWidth(const ExprPtr& e) {
    return e && e->kind == Expr::Kind::Concat ? e->concatHiBits : 0;
}
inline uint16_t concatLoWidth(const ExprPtr& e) {
    return e && e->kind == Expr::Kind::Concat ? e->concatLoBits : 0;
}

// Rebuild a Concat after replacing operands while preserving the lane
// layout the node was constructed with.
inline ExprPtr remakeConcat(const ExprPtr& e, ExprPtr hi, ExprPtr lo) {
    if (!e || e->kind != Expr::Kind::Concat) return nullptr;
    return Expr::makeConcat(std::move(hi), std::move(lo),
                            concatHiWidth(e), concatLoWidth(e));
}

bool isPure(const ExprPtr& expr);
inline uint32_t exprDepth(const ExprPtr& expr) {
    return expr ? expr->depth : 0;
}
// Number of nodes in the fully expanded expression tree, counting each use
// of a shared hash-consed subgraph separately because printers and most
// recursive consumers expand it each time. Saturated at 0xffff.
inline uint32_t exprExpandedCost(const ExprPtr& expr) {
    return expr ? expr->expandedCost : 0;
}
bool exprReadsReg(const ExprPtr& expr, uint32_t reg);
bool sameExpr(const ExprPtr& a, const ExprPtr& b);

// ---------------------------------------------------------------------------
// Shared RV32F/D floating-point semantics. Values are raw IEEE-754 bit
// patterns; `width` is 4 (single) or 8 (double). Used by both the IR constant
// folder and the instruction emulator so they agree on NaN/rounding rules.
// ---------------------------------------------------------------------------
namespace fp {

double bitsToDouble(int64_t bits, uint32_t width);
int64_t doubleToBits(double d, uint32_t width);
int64_t canonicalNan(uint32_t width);          // 0x7fc00000 / 0x7ff8...
int64_t cvtToInt(double d, bool isUnsigned);   // RISC-V fcvt.w*/fcvt.wu* rules
int64_t minMaxBits(double a, double b, bool isMax, uint32_t width);
int64_t classBits(int64_t bits, uint32_t width);  // fclass bitmask
int64_t sqrtBits(int64_t bits, uint32_t width);   // fsqrt; neg -> canonical NaN
int64_t fmaBits(uint32_t fmaOp, uint32_t width, int64_t a, int64_t b,
                int64_t c);  // fmaOp: 0=fmadd 1=fmsub 2=fnmsub 3=fnmadd

}  // namespace fp

// Substitutes Reg reads with their defining expressions from `defs`,
// recursively, with a depth cap and a self-reference guard. Registers with
// no entry (or a self-referential definition) keep their Reg node.
ExprPtr resolveRegExprs(const ExprPtr& e,
                        const std::unordered_map<uint32_t, ExprPtr>& defs,
                        int depth = 0);

// Collects every register read by an expression / statement into `reads`
// (Reg nodes only; Load addresses count, Imm/Ssa/Opaque do not).
void collectReads(const ExprPtr& expr, std::unordered_set<uint32_t>& reads);
void collectStmtReads(const Stmt& stmt, std::unordered_set<uint32_t>& reads);

// Kernel/ABI syscall register models. syscallHasAbiEffects distinguishes
// real register-contract kernel boundaries (RV ecall, x64 SYSCALL, AArch64
// Linux SVC) from opaque pseudo-instruction/trap markers. The collect
// helpers append the exact implicit register reads/defs for each model.
bool syscallHasAbiEffects(uint32_t syscallNum,
                          const ArchInfo& arch = rv32Arch());
void collectSyscallReads(uint32_t syscallNum,
                         std::unordered_set<uint32_t>& reads,
                         const ArchInfo& arch = rv32Arch(),
                         int argCount = -1);
void collectSyscallDefs(uint32_t syscallNum,
                        std::unordered_set<uint32_t>& defs,
                        const ArchInfo& arch = rv32Arch());

// ABI-complete variants. collectStmtReadsAll adds the implicit reads
// collectStmtReads misses: an ABI Syscall consumes its kernel argument
// registers (a0..a7 on RV32, the arch-specific nr/argument set on x64 and
// AArch64), and a Call reads every arg-register slot its args vector does
// not cover (argCount tail slots and null arg exprs). collectStmtDefs
// models register writes: Assign dst; Call clobbers all caller-saved regs;
// Syscall uses the exact kernel clobber contract (RV arg+scratch regs,
// x64 rax/rcx/r11, AArch64 x0 only). collectTermReadsAll adds terminator
// implicit reads on top of the explicit expr reads: bare `return` reads
// retReg (+fpRetReg, reported conservatively); a TailCall (or
// function-leaving CondJump — caller supplies the CFG check via
// condJumpLeavesFunction) reads a0..a{argCount-1} (or all int arg regs
// when arity is unknown) when tailArgs is empty. All three take the
// architecture descriptor; the default keeps RV32 behavior for callers
// that have not been migrated yet.
struct Terminator;
void collectStmtReadsAll(const Stmt& stmt, std::unordered_set<uint32_t>& reads,
                         const ArchInfo& arch = rv32Arch());
void collectStmtDefs(const Stmt& stmt, std::unordered_set<uint32_t>& defs,
                     const ArchInfo& arch = rv32Arch());
void collectTermReadsAll(const Terminator& term, std::unordered_set<uint32_t>& reads,
                         bool condJumpLeavesFunction,
                         const ArchInfo& arch = rv32Arch());

// Collects every Imm leaf (as a uint32_t) in an expression, statement,
// terminator, or whole function — used by --xrefs to find absolute data
// references. Code addresses in terminators (target/fallthrough) are not
// Exprs and are not collected.
struct Stmt;
struct Terminator;
struct Function;

void collectExprImms(const ExprPtr& expr, std::unordered_set<Addr>& imms);
void collectStmtImms(const Stmt& stmt, std::unordered_set<Addr>& imms);
void collectTermImms(const Terminator& term, std::unordered_set<Addr>& imms);
void collectFunctionImms(const Function& fn, std::unordered_set<Addr>& imms);

// ---------------------------------------------------------------------------
// RV32I registers
// ---------------------------------------------------------------------------

namespace rv {
constexpr uint32_t X0 = 0;
constexpr uint32_t RA = 1;
constexpr uint32_t SP = 2;
constexpr uint32_t GP = 3;
constexpr uint32_t TP = 4;
constexpr uint32_t T0 = 5;
constexpr uint32_t T1 = 6;
constexpr uint32_t T2 = 7;
constexpr uint32_t S0 = 8;
constexpr uint32_t S1 = 9;
constexpr uint32_t A0 = 10;
constexpr uint32_t A1 = 11;
constexpr uint32_t A2 = 12;
constexpr uint32_t A3 = 13;
constexpr uint32_t A4 = 14;
constexpr uint32_t A5 = 15;
constexpr uint32_t A6 = 16;
constexpr uint32_t A7 = 17;
constexpr uint32_t S2 = 18;
constexpr uint32_t S11 = 27;
constexpr uint32_t T3 = 28;
constexpr uint32_t T4 = 29;
constexpr uint32_t T5 = 30;
constexpr uint32_t T6 = 31;

// Floating-point registers live in their own ID range starting at 0x4000,
// above every existing pseudo-register class (frame slots 0x100+, CSE
// temporaries 0x1000+, SSA splits 0x2000+). f0..f31 map to F0..F31.
constexpr uint32_t F0 = 0x4000;
constexpr uint32_t F31 = 0x401F;
constexpr uint32_t FP_BASE = F0;
constexpr uint32_t FP_COUNT = 32;

inline bool isFpReg(uint32_t reg) {
    return reg >= F0 && reg < F0 + FP_COUNT;
}
inline uint32_t fpRegIndex(uint32_t reg) { return reg - F0; }
inline uint32_t fpRegAt(uint32_t idx) { return F0 + idx; }

// FP argument registers fa0..fa7 (f10..f17) — the FP analogue of a0..a7.
// They form an independent argument sequence: integer and FP arguments
// are allocated separately by the ABI.
constexpr uint32_t FA0 = F0 + 10;
constexpr uint32_t FA7 = F0 + 17;
constexpr uint32_t FP_ARG_COUNT = 8;
inline bool isFpArgReg(uint32_t reg) {
    return reg >= FA0 && reg <= FA7;
}
inline uint32_t fpArgRegAt(uint32_t idx) { return FA0 + idx; }
// Returns true and sets index (0..7) when reg is fa0..fa7.
inline bool fpArgRegIndex(uint32_t reg, int& index) {
    if (!isFpArgReg(reg)) return false;
    index = static_cast<int>(reg - FA0);
    return true;
}
}  // namespace rv

// Register naming/predicates take the architecture descriptor (default:
// RV32) so passes/emit can be migrated off the hardcoded rv:: tables.
// regName prints the ABI name for architectural ids (from
// ArchInfo::regs) and keeps the IR pseudo-register spellings
// (local_N/tmp_N/<arch>_<n>) for non-architectural ids.
std::string regName(uint32_t reg, const ArchInfo& arch = rv32Arch());
// CSR/system-state name for pseudocode emission (`csr.<name>`): known
// architectural names, or "csr_0xNNN" for unrecognized numbers. The index
// namespace originated with RV32 Zicsr; values at/above 0x1000 are virtual
// indices (architectural RV CSRs are 12-bit) and currently identify
// AArch64 user-visible system registers.
constexpr uint32_t kCsrA64TpidrEl0  = 0x1000;
constexpr uint32_t kCsrA64Tpidr2El0 = 0x1001;
constexpr uint32_t kCsrA64Fpcr      = 0x1002;
constexpr uint32_t kCsrA64Fpsr      = 0x1003;
constexpr uint32_t kCsrA64DczidEl0  = 0x1004;
constexpr uint32_t kCsrA64CtrEl0    = 0x1005;
constexpr uint32_t kCsrA64MidrEl1   = 0x1006;
constexpr uint32_t kCsrA64GcsprEl0  = 0x1007;
std::string csrName(uint32_t csr);
bool isCallerSaved(uint32_t reg, const ArchInfo& arch = rv32Arch());
bool isCalleeSaved(uint32_t reg, const ArchInfo& arch = rv32Arch());
bool isArgReg(uint32_t reg, const ArchInfo& arch = rv32Arch());
// Returns true and sets index (0..n-1) when reg is an integer arg register.
bool argRegIndex(uint32_t reg, int& index, const ArchInfo& arch = rv32Arch());

// ---------------------------------------------------------------------------
// Statements and terminators
// ---------------------------------------------------------------------------

enum class StmtKind { Assign, Store, Call, Syscall };

// Call only: one virtual-dispatch candidate recovered by
// annotateVtableCalls (src/emit/emit_recover.cpp). The callee register
// resolved to a word load at a constant byte offset from a pointer
// whose loaded word equals a discovered vtable address point.
// `proven` distinguishes the two evidence tiers:
//   * proven == true  — must-fact: the vptr value is an Imm constant,
//     or the vptr word was read from isReadOnlyData image bytes (the
//     loaded vptr cannot differ at run time);
//   * proven == false — CANDIDATE: the vptr word was read from writable
//     image memory (.data/.bss file bytes), or the vptr was loaded
//     through the entry this-pointer of a function that is itself a
//     decoded vtable method target. A constructor/store may have
//     replaced the vptr before the call, and `this` may point at a
//     subclass overriding the slot, so the class attribution is a
//     heuristic — the emitter renders it under `vcall?:` to keep it
//     visually distinct from proven facts.
// `name` is the unsanitized "<Class>::vfunc<slot>" or demangled-method
// spelling ("" when neither is known — the emitter then falls back to
// the target's function name). Display-only like Stmt::callTargets:
// rendered as a `/* vcall: ... */` comment (proven) or `/* vcall?: ... */`
// (candidate); no semantics-bearing pass may read it.
struct VcallTarget {
    Addr target = 0;
    std::string name;
    bool proven = false;
};

// RVA atomic operation selector, meaningful only on Store statements with
// `atomic == true`. LR/SC form the reservation pair; the rest are AMOs that
// return the pre-access memory word. Width is always 4 (.w) on RV32 — .d
// encodings are RV64-only and never reach the IR.
enum class AtomicOp : uint32_t {
    Lr,      // lr.w:  rd = *addr; records a reservation on addr
    Sc,      // sc.w:  if reservation matches, *addr = value; rd = 0 else 1
    Swap,    // amoswap.w
    Add,     // amoadd.w
    Xor,     // amoxor.w
    And,     // amoand.w
    Or,      // amoor.w
    Min,     // amomin.w  (signed)
    Max,     // amomax.w  (signed)
    MinU,    // amominu.w (unsigned)
    MaxU,    // amomaxu.w (unsigned)
};

struct Stmt {
    StmtKind kind = StmtKind::Assign;

    // Assign
    uint32_t dst = 0;
    ExprPtr value;

    // Store
    ExprPtr addr;
    uint32_t width = 4;
    uint32_t fpSize = 0;  // 4 (fsw) / 8 (fsd): value is an FP reg/FImm
    // Store only: RVA atomic RMW marker (lr/sc/amo* at either width).
    // `value` is the rs2 operand (nullptr for lr); the destination
    // register lives on the sibling Assign the lifter emits next to this
    // statement, so atomic stores define no registers of their own.
    // Atomic stores observe and (except lr) write memory: they are never
    // eliminated, forwarded, or CSE'd as ordinary loads/stores.
    bool atomic = false;
    AtomicOp atomicOp = AtomicOp::Lr;
    // Store only: per-lane writemask predicate (AVX-512 {k} masked stores
    // and scatter lanes lifted by the x86-64 lifter). nullptr =
    // unconditional store — every pre-existing form. When set, `mask` is
    // a bitmask expression: bit i gates lane i of the access, where lane
    // i covers bytes [i*maskElemBytes, (i+1)*maskElemBytes) of the
    // `width`-byte region starting at `addr` and value bits
    // [i*maskElemBytes*8, ...). A lane whose mask bit is 0 leaves memory
    // unchanged. `maskElemBytes` is the lane stride in bytes (a power of
    // two dividing `width`); maskElemBytes == width means a single-lane
    // predicate (scatter lanes: `mask` is then just a 0/1 expression).
    // Masked stores are side effects like atomic stores: passes never
    // eliminate, forward, CSE, or merge them, and emulators that cannot
    // honor the mask must reject them (see Arm64Emu::execStmt).
    ExprPtr mask;
    uint32_t maskElemBytes = 0;

    // Call
    ExprPtr callee;
    std::vector<ExprPtr> args;
    // Call only: conditional call — `if (cond) result = callee(args)`.
    // When set, the call executes only if cond evaluates nonzero; control
    // ALWAYS falls through to the next statement either way (a conditional
    // call adds no CFG edge — it is a may-call for every analysis, exactly
    // like an unconditional one). nullptr = unconditional call. Produced
    // by SLEIGH CCALL/CCALLIND (e.g. PPC bclrl/bcctrl). Carries the same
    // read/def/clobber contract as callee/args: walkers must visit it.
    ExprPtr cond;
    int argCount = -1;  // filled in by the emitter prepass
    // FP argument count (fa0..fa{fpArgCount-1}) from the same forward
    // analysis as argCount. FP args carry no expression slots: emission
    // prints the ABI register names, which are real declared locals.
    int fpArgCount = -1;
    bool resultUsed = true;  // a0 live after the call (markCallResults)
    // fa0 live after the call: set when the callee returns float/double.
    bool fpResultUsed = false;

    // Syscall
    uint32_t syscallNum = 0;
    // Kernel-ABI syscalls only: proven number of integer argument registers
    // the invoked syscall reads (not counting the syscall-number register).
    // -1 means unknown and keeps the conservative full ABI argument set.
    // This is semantic metadata derived from the syscall number, never a
    // guess from register liveness: unused high argument registers contain
    // arbitrary caller values and are not syscall inputs.
    int syscallArgCount = -1;

    // Call only: the call result is returned directly (`return f(...)`), so
    // the emitter prints a return statement instead of `a0 = f(...)`.
    bool retResult = false;

    // Call only: executable target addresses proven for this indirect call
    // by the emit-time resolveIndirectTargets pass (sorted, all verified
    // executable; empty = unproven or already resolved to Imm). Populated
    // by annotateIndirectCallTargets inside emitFunction after every IR
    // transform; display-only — the emitter renders it as a
    // `/* targets: ... */` comment and no semantics-bearing pass reads it.
    std::vector<Addr> callTargets;

    // Call only: virtual-dispatch candidates proven through a vtable-slot
    // load (see VcallTarget above). Populated by annotateVtableCalls inside
    // emitFunction/emitProgram after every IR transform; display-only —
    // the emitter renders it as a `/* vcall: ... */` comment.
    std::vector<VcallTarget> vcallTargets;

    // Address of the machine instruction(s) that produced this node; 0 when
    // not attributable (e.g. statements synthesized by passes). All stmts an
    // instruction expands to (atomic lr/amo pairs, CSR staging, call arg
    // setup) share the same insnAddr.
    Addr insnAddr = 0;

    static Stmt makeAssign(uint32_t dst, ExprPtr value);
    static Stmt makeStore(ExprPtr addr, ExprPtr value, uint32_t width,
                          uint32_t fpSize = 0);
    // RVA atomic RMW. `width` is the atomic cell width: 4 for the .w
    // forms (the only width on RV32), 8 for RV64 .d forms. `value` is
    // the rs2 operand — nullptr for lr, which has no rs2.
    static Stmt makeAtomicStore(ExprPtr addr, ExprPtr value, AtomicOp op,
                                uint32_t width = 4);
    // Per-lane predicated store (see the `mask` field comment).
    // `maskElemBytes` is the lane stride in bytes; it must be a nonzero
    // divisor of `width` (pass `width` itself for a single-lane
    // predicate).
    static Stmt makeMaskedStore(ExprPtr addr, ExprPtr value, uint32_t width,
                                ExprPtr mask, uint32_t maskElemBytes);
    static Stmt makeCall(ExprPtr callee, std::vector<ExprPtr> args);
    static Stmt makeSyscall(uint32_t number);
};

// RISC-V environment instructions. ecall is a real Linux user-space syscall
// boundary (a7=nr, a0..a5=args, result a0); ebreak is a synchronous trap
// marker with no ordinary result-register contract.
constexpr uint32_t kScRvEcall = 0;
constexpr uint32_t kScRvEbreak = 1;
// Pseudo syscall numbers carried on StmtKind::Syscall for privileged
// SYSTEM/MISC-MEM instructions that have no register-level IR semantics
// (mret/sret/uret/wfi/sfence.vma/fence.i). They reuse the Syscall kind so
// every pass treats them as opaque side effects; the emitter renders them
// as comments.
constexpr uint32_t kScMret = 2;
constexpr uint32_t kScSret = 3;
constexpr uint32_t kScUret = 4;
constexpr uint32_t kScWfi = 5;
constexpr uint32_t kScSfenceVma = 6;
constexpr uint32_t kScFenceI = 7;
constexpr uint32_t kScVector = 8;
constexpr uint32_t kScUnsupported = 9;
// x86-64 Linux SYSCALL instruction: rax=nr, args rdi/rsi/rdx/r10/r8/r9,
// result rax, rcx/r11 clobbered. Unlike the marker values above this one
// IS rendered as a real helper-call statement (see emit_print.cpp).
constexpr uint32_t kScX64Syscall = 10;
// AArch64 Linux SVC #0: x8=nr, args x0..x5, result x0. Linux restores
// every other user register across the kernel boundary (unlike a normal
// AAPCS call), so only x0 is modeled as clobbered.
constexpr uint32_t kScA64Syscall = 11;
// x86-64 XSAVE-family processor-state saves. The xstate layout is dynamic
// (XCR0/CPUID-sized, with compaction variants), so these remain opaque
// side-effect markers rather than memory-write IR. They are not traps;
// distinct display treatment keeps them out of the misleading ebreak census.
constexpr uint32_t kScX64Xsave = 12;
constexpr uint32_t kScX64Xsavec = 13;

// AArch64 opaque system/exception markers. The lifter keeps these as
// opaque side effects because the IR has no privilege/ordering/monitor
// model, but they are not all traps: atomic ordering, barriers, system
// registers, and exception-generation instructions need distinct display
// treatment. Values are kScA64OpaqueBase + op*0x10000 + a 16-bit operand
// payload (the instruction immediate, barrier option, or packed system
// encoding, depending on the operation). The op numbering is a stable IR
// encoding contract (append-only), unlike the backend's internal
// arm64::Op enum order.
constexpr uint32_t kScA64OpaqueBase = 0x40000000;
constexpr uint32_t kScA64OpInvalid = 0;
constexpr uint32_t kScA64OpSvc = 1;
constexpr uint32_t kScA64OpHvc = 2;
constexpr uint32_t kScA64OpSmc = 3;
constexpr uint32_t kScA64OpBrk = 4;
constexpr uint32_t kScA64OpHlt = 5;
constexpr uint32_t kScA64OpDcps = 6;
constexpr uint32_t kScA64OpMsr = 7;
constexpr uint32_t kScA64OpMrs = 8;
constexpr uint32_t kScA64OpDmb = 9;
constexpr uint32_t kScA64OpDsb = 10;
constexpr uint32_t kScA64OpIsb = 11;
constexpr uint32_t kScA64OpClrex = 12;
constexpr uint32_t kScA64OpDaifSet = 13;
constexpr uint32_t kScA64OpDaifClr = 14;
constexpr uint32_t kScA64OpEret = 15;
constexpr uint32_t kScA64OpDrps = 16;
constexpr uint32_t kScA64OpExclusive = 17;
constexpr uint32_t kScA64OpCas = 18;
constexpr uint32_t kScA64OpAtomic = 19;
// System instructions outside the MRS/MSR register-transfer spaces:
// op0==0 is PSTATE/hint space (after the decoded hint/barrier subset is
// removed) and op0==1 is cache/TLB/GCS/prediction maintenance. They are
// distinct because neither is a system-register read or write.
constexpr uint32_t kScA64OpPstate = 20;
constexpr uint32_t kScA64OpSysMaint = 21;
constexpr uint32_t kScA64OpaqueLimit = 32;

// Number of x0..x5 input arguments read by a Linux asm-generic/AArch64
// syscall number, or -1 when the number is unknown/newer than the table.
// Covers the legacy asm-generic range, kexec_file_load (294), and the
// common modern numbers 424+ shared with x86-64. This is ABI metadata for
// liveness/emission precision; unknown numbers conservatively use the full
// six-argument kernel register contract.
int a64LinuxSyscallArgCount(int64_t nr);

// Same asm-generic query for LP64 RISC-V. Adds RISC-V's arch-specific
// riscv_flush_icache syscall (259, three arguments) to the shared table.
// RV32 deliberately has no width-aware query yet: 64-bit syscall arguments
// occupy register pairs there, so these C-argument counts are not always
// machine-register counts.
int rv64LinuxSyscallArgCount(int64_t nr);

// Same Linux ABI arity query for the x86-64 syscall numbering. Covers the
// classic contiguous table through 335 and modern common syscalls from
// 424 upward; reserved holes/newer numbers return -1.
int x64LinuxSyscallArgCount(int64_t nr);

enum class TermKind {
    Fall,
    Jump,
    CondJump,
    Return,
    IndirectJump,
    TailCall,  // direct jump outside the current function
};

struct Terminator {
    TermKind kind = TermKind::Fall;
    Addr target = 0;       // Jump / CondJump / TailCall
    Addr fallthrough = 0;  // CondJump; conditional IndirectJump (cond != nullptr)
    ExprPtr cond;              // CondJump; conditional IndirectJump: when set on
                           // an IndirectJump terminator the branch is
                           // conditional — cond true takes the computed
                           // `*targetExpr` edge, cond false falls through to
                           // `fallthrough`. Unconditional IndirectJump leaves
                           // cond null. isSwitch is never combined with cond.
    ExprPtr targetExpr;        // IndirectJump
    ExprPtr retVal;            // Return: folded `a0 = expr; return` value
    int argCount = -1;         // TailCall / conditional tail call, filled by emitter
    // FP argument count for TailCall / function-leaving CondJump, filled by
    // the same annotateCallArgs analysis as argCount.
    int fpArgCount = -1;
    // Return: true when retVal was folded from an `fa0 = expr` definition —
    // the function returns its value through fa0 (float/double), not a0.
    bool retIsFp = false;
    // TailCall only: argument expressions folded from trailing a0..a7
    // assignments at emission time. Empty means print ABI registers.
    std::vector<ExprPtr> tailArgs;

    // Recovered jump-table switch (only meaningful when kind == IndirectJump).
    // switchCases maps case value -> target block start address; the arms are
    // emitted as gotos. switchDefault is the out-of-range target block start.
    bool isSwitch = false;
    ExprPtr switchIndex;
    std::vector<std::pair<int64_t, Addr>> switchCases;
    Addr switchDefault = 0;

    // Address of the machine instruction that produced this terminator; 0
    // when not attributable (CFG-synthesized edges such as the emit_prep
    // latch jump). Terminators rewritten in place (Fall -> Return at
    // function end, Jump -> TailCall/IndirectJump) keep the original
    // instruction's address.
    Addr insnAddr = 0;

    // Decode-halt marker: set ONLY on the Return that buildFunction
    // synthesizes when a Fall fall-off coincides with Function::
    // decodeHaltPc — decoding stopped at an undecodable instruction, so
    // control reaching this terminator means the machine faults fetching
    // the next instruction, NOT a real `ret`. Distinguishes the synthetic
    // Return from a genuine one even when a real ret is the last decoded
    // insn before the halt (block.end == decodeHaltPc alone cannot).
    // Real Returns and extent fall-off Returns on fully decoded
    // functions leave this false. Only meaningful when kind == Return.
    bool decodeHalt = false;

    // Trap marker: set ONLY on Returns synthesized from instructions
    // that raise a synchronous trap with no normal continuation in the
    // current function (AArch64 brk). Structurally this is an exit like
    // Return — there is no fallthrough successor — but it must not read
    // the result register, participate in return-type inference, or have
    // a trailing assignment folded into retVal. Only meaningful when
    // kind == Return.
    bool trap = false;
};

struct BasicBlock {
    int id = -1;
    Addr start = 0;
    Addr end = 0;
    std::vector<Stmt> stmts;
    std::vector<std::string> disasm;
    Terminator term;
    std::vector<int> succ;
};

struct Function {
    std::string name;
    Addr address = 0;
    Addr size = 0;
    int entry = 0;
    std::vector<BasicBlock> blocks;
    bool hasIndirectJump = false;
    // First address inside [address, address+size) that failed to decode
    // (0 = the whole extent decoded). Everything past it is absent from
    // blocks, so branches into it degrade to constant computed gotos.
    Addr decodeHaltPc = 0;
};

}  // namespace dc
