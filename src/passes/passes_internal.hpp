#pragma once

// Private internals shared by the src/passes/*.cpp translation units.
// Everything here used to live in anonymous namespaces inside the
// monolithic src/passes.cpp; it is NOT part of the public API in
// include/dc/passes.hpp. `namespace detail` keeps these names out of
// the dc:: namespace proper so they cannot collide with symbols in
// other translation units.

#include "dc/passes.hpp"
#include "dc/ssa.hpp"

#include <algorithm>
#include <cstdlib>
#include <functional>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace dc {
namespace detail {

// Maximum structural height an inlining/substitution pass may compose, and
// maximum expanded-tree node count. Deep or wide input expressions may still
// exist, but passes must leave them as named temporaries instead of
// recursively expanding them further. The node bound counts shared DAG nodes
// once per expansion site, matching printer/consumer cost.
inline constexpr uint32_t kMaxInlineExprDepth = 24;
inline constexpr uint32_t kMaxInlineExprNodes = 4096;

inline bool withinInlineExprBudget(const ExprPtr& e) {
    return exprDepth(e) <= kMaxInlineExprDepth &&
           exprExpandedCost(e) <= kMaxInlineExprNodes;
}

int exprCost(const ExprPtr& e, int depth = 0, const ArchInfo& arch = rv32Arch());

void countVersionUses(const ExprPtr& e, int block, int stmtIdx, const SsaForm& ssa,
                      std::unordered_map<uint32_t, int>& counts,
                      std::unordered_set<uint32_t>* unresolved = nullptr,
                      std::vector<std::tuple<uint32_t, int, uint32_t>>* clobberReads = nullptr,
                      int depth = 0, const ArchInfo& arch = rv32Arch());

void countStmtUses(const Stmt& stmt, int block, int stmtIdx, const SsaForm& ssa,
                   std::unordered_map<uint32_t, int>& counts,
                   std::unordered_set<uint32_t>* unresolved = nullptr,
                   std::vector<std::tuple<uint32_t, int, uint32_t>>* clobberReads = nullptr, const ArchInfo& arch = rv32Arch());

ExprPtr substituteSsa(const ExprPtr& expr, int block, int stmtIdx, const SsaForm& ssa,
                      const std::unordered_map<uint32_t, int>* useCounts = nullptr,
                      const std::vector<char>* memBarriers = nullptr,
                      int depth = 0, const ArchInfo& arch = rv32Arch());

std::pair<ExprPtr, int64_t> addrBaseOffset(const ExprPtr& e, int depth = 0, const ArchInfo& arch = rv32Arch());

struct MemFact {
    ExprPtr addr;
    int64_t offset = 0;
    ExprPtr value;
    uint32_t width = 4;
};

void factReads(const MemFact& f, std::unordered_set<uint32_t>& out, const ArchInfo& arch = rv32Arch());

bool sameFact(const MemFact& a, const MemFact& b, const ArchInfo& arch = rv32Arch());

bool sameFacts(const std::vector<MemFact>& a, const std::vector<MemFact>& b, const ArchInfo& arch = rv32Arch());

ExprPtr extractStoredBytes(const ExprPtr& stored, int64_t byteOff, uint32_t width,
                           bool signExt, const ArchInfo& arch = rv32Arch());

ExprPtr concatFactsForLoad(const ExprPtr& root, int64_t loff, uint32_t lw,
                           const std::vector<MemFact>& facts, const ArchInfo& arch = rv32Arch());

ExprPtr extendLoadedValue(ExprPtr v, uint32_t width, bool signExt, const ArchInfo& arch = rv32Arch());

ExprPtr forwardLoadsWithFacts(const ExprPtr& e, const std::vector<MemFact>& facts,
                              int depth = 0, const ArchInfo& arch = rv32Arch());

void killFactReads(std::vector<MemFact>& facts, uint32_t dst, const ArchInfo& arch = rv32Arch());

bool storeFactDisjoint(const MemFact& f, const ExprPtr& root, int64_t off,
                       int64_t width, const ArchInfo& arch = rv32Arch());

void applyStoreFact(std::vector<MemFact>& facts, const ExprPtr& addr, const ExprPtr& value,
                    uint32_t width, uint32_t fpSize = 0, bool recordFact = true, const ArchInfo& arch = rv32Arch());

void transferStoreFacts(const BasicBlock& block, std::vector<MemFact>& facts, const ArchInfo& arch = rv32Arch());

std::vector<MemFact> meetFacts(const std::vector<const std::vector<MemFact>*>& sets, const ArchInfo& arch = rv32Arch());

void forwardStoresAcrossBlocks(Function& fn, const ArchInfo& arch = rv32Arch());

bool frameBaseOffset(const ExprPtr& addr, uint32_t base, int64_t& off, const ArchInfo& arch = rv32Arch());

struct ArgSave {
    int idx;        // a0..a7 -> 0..7
    int64_t off;    // slot offset (or pseudo-slot depth for promoted frames)
};

bool hasArgSaveRun(const std::vector<ArgSave>& saves, const ArchInfo& arch = rv32Arch());

bool detectVarArgs(const Function& fn, const ArchInfo& arch = rv32Arch());

bool exprFpResult(const ExprPtr& e, int depth = 0, const ArchInfo& arch = rv32Arch());

enum class RetClass { Int, Fp, Unknown };

RetClass classifyExit(const BasicBlock& block, const ArchInfo& arch = rv32Arch());

inline constexpr uint32_t kParamLiveAll = 0xFFFF;  // a0..a7 | fa0..fa7

int paramUseBit(uint32_t r, const ArchInfo& arch = rv32Arch());

uint32_t paramUseReg(int bit, const ArchInfo& arch = rv32Arch());

void collectAddrReads(const ExprPtr& e, std::unordered_set<uint32_t>& out,
                      int depth = 0, const ArchInfo& arch = rv32Arch());

void valueReadsOf(const ExprPtr& e, std::unordered_set<uint32_t>& out, const ArchInfo& arch = rv32Arch());

void stmtUseContexts(const Stmt& s, std::unordered_set<uint32_t>& addr,
                     std::unordered_set<uint32_t>& esc, const ArchInfo& arch = rv32Arch());

void termUseContexts(const Terminator& t, std::unordered_set<uint32_t>& addr,
                     std::unordered_set<uint32_t>& esc, const ArchInfo& arch = rv32Arch());

void propagateEntryConsts(Function& fn, const ArchInfo& arch = rv32Arch());

struct LoadFact {
    ExprPtr addr;
    uint32_t width = 0;
    bool signExt = true;
    uint32_t fpSize = 0;  // nonzero = FP-typed load (flw/fld)
    uint32_t dst = 0;
    std::unordered_set<uint32_t> addrReads;
};

ExprPtr dedupLoads(const ExprPtr& e, const std::vector<LoadFact>& facts,
                   int depth = 0, const ArchInfo& arch = rv32Arch());

void eliminateRedundantLoads(Function& fn, const ArchInfo& arch = rv32Arch());

void mergeIdenticalReturns(Function& fn, const ArchInfo& arch = rv32Arch());

bool sdivBiasMatch(const ExprPtr& bias, const ExprPtr& x, int64_t k, const ArchInfo& arch = rv32Arch());

bool sdivAddMatch(const ExprPtr& e, ExprPtr& xOut, int64_t k, const ArchInfo& arch = rv32Arch());

bool sdivPow2Match(const ExprPtr& e, ExprPtr& xOut, int64_t& kOut, const ArchInfo& arch = rv32Arch());

ExprPtr makeRawDivPow2(const ExprPtr& x, int64_t k, const ArchInfo& arch = rv32Arch());

std::vector<std::set<uint32_t>> liveOutSets(const Function& fn, const ArchInfo& arch = rv32Arch());

int countRegReads(const ExprPtr& e, uint32_t r, const ArchInfo& arch = rv32Arch());

int countStmtRegReads(const Stmt& stmt, uint32_t r, const ArchInfo& arch = rv32Arch());

bool stmtImplicitRegRead(const Stmt& stmt, uint32_t r, const ArchInfo& arch = rv32Arch());

ExprPtr replaceRegReads(const ExprPtr& e, uint32_t r, const ExprPtr& repl, const ArchInfo& arch = rv32Arch());

void replaceStmtRegRead(Stmt& stmt, uint32_t r, const ExprPtr& repl, const ArchInfo& arch = rv32Arch());

void replaceTermRegRead(Terminator& term, uint32_t r, const ExprPtr& repl, const ArchInfo& arch = rv32Arch());

bool stmtWithinInlineExprBudget(const Stmt& stmt);
bool termWithinInlineExprBudget(const Terminator& term);

int countTermRegReads(const Terminator& term, uint32_t r, const ArchInfo& arch = rv32Arch());

std::vector<std::set<uint32_t>> liveOutSets(const Function& fn, const ArchInfo& arch );

void inlineSelfRefAssigns(Function& fn, const ArchInfo& arch = rv32Arch());

using PathFact = std::pair<BinOp, int64_t>;  // (comparison, immediate)

using RegFacts = std::map<uint32_t, std::set<PathFact>>;

BinOp negateCmp(BinOp op, const ArchInfo& arch = rv32Arch());

BinOp swapCmp(BinOp op, const ArchInfo& arch = rv32Arch());

bool isSignedCmp(BinOp op, const ArchInfo& arch = rv32Arch());

void condFacts(const ExprPtr& e, bool polarity,
               std::vector<std::tuple<uint32_t, BinOp, int64_t>>& out, const ArchInfo& arch = rv32Arch());

void edgeFacts(const Terminator& term, int succId,
               const std::unordered_map<Addr, int>& blockAt,
               std::vector<std::tuple<uint32_t, BinOp, int64_t>>& out, const ArchInfo& arch = rv32Arch());

std::optional<RegFacts> transferFacts(const std::optional<RegFacts>& in,
                                      const BasicBlock& block, const ArchInfo& arch = rv32Arch());

int evalRegCmp(uint32_t r, BinOp op, int64_t k, const RegFacts& facts, const ArchInfo& arch = rv32Arch());

bool isBoolExpr(const ExprPtr& e, const ArchInfo& arch = rv32Arch());

int evalBoolExpr(const ExprPtr& e, const BasicBlock& b, const RegFacts& facts,
                 int depth, const ArchInfo& arch = rv32Arch());

int evalLocalBoolDef(uint32_t reg, const BasicBlock& b, const RegFacts& facts,
                     int depth, const ArchInfo& arch = rv32Arch());

int evalBoolExpr(const ExprPtr& e, const BasicBlock& b, const RegFacts& facts,
                 int depth = 0, const ArchInfo& arch );

// Path-fact-independent three-valued condition proof: 1 = always true,
// -1 = always false, 0 = unknown. Only pure integer expression trees are
// considered; loads, opaque values, intrinsics, CSR accesses, and FP nodes
// yield 0.
int evalBoolExprInvariant(const ExprPtr& e, const ArchInfo& arch, int depth = 0);

inline constexpr uint32_t SLOT_REG_BASE = 0x100;

inline constexpr int FRAME_BUDGET = 1024;

uint32_t slotReg(int offset, const ArchInfo& arch = rv32Arch());

bool spAdjustOf(const ExprPtr& v, int64_t& c, const ArchInfo& arch = rv32Arch());

bool spOffsetOf(const ExprPtr& addr, int64_t delta, int64_t& offset, const ArchInfo& arch = rv32Arch());

bool fpOffsetOf(const ExprPtr& addr, uint32_t fpReg, int64_t fpOff,
                int64_t& offset, const ArchInfo& arch = rv32Arch());

bool parseSwitchBound(const ExprPtr& cond, const ExprPtr& idx, int64_t& count, bool& trueInRange, const ArchInfo& arch = rv32Arch());
// Canonicalize lazy-flags boolean guard algebra (x64 cmp/eflags shapes)
// into one unsigned/equality comparison over a consistent operand pair;
// nullptr when the shape is not recognized. detail_recovery.cpp.
ExprPtr normalizeUnsignedGuardCmp(const ExprPtr& cond);

// Removes zero-extension wrappers whose operand width is no wider than
// the extension target (notably ZeroExt64(Extract32(x))). This is used
// only for range-proof expression identity; it is not a structural
// SIMD/Concat lane-layout width decision.
ExprPtr stripRedundantZeroExt(const ExprPtr& e);
ExprPtr canonIdxCmpOp(const ExprPtr& e);

void splitSwitchIndex(const ExprPtr& idx, ExprPtr& value, int64_t& delta, const ArchInfo& arch = rv32Arch());

bool switchIndexFresh(const ExprPtr& e, const std::vector<Stmt>& winA,
                      size_t aBegin, const std::vector<Stmt>* winB,
                      size_t bBegin, const ArchInfo& arch = rv32Arch());

struct TableDispatch {
    bool offsetTable = false;  // entries are offsets added to `anchor`
    Addr anchor = 0;
    Addr base = 0;             // byte address of table slot 0
    ExprPtr idx;               // raw table index expression
    uint32_t entryBytes = 4;   // bytes per table entry (4 or word size)
    // Entries are SIGN-extended offsets (the x86-64 movslq PIC-table
    // idiom, or a bare sign-extending load such as RV64 lw/AArch64 ldrsw):
    // readTableWord zero-extends, so consumers must sign-extend
    // entryBytes-wide slots before the anchor add — negative offsets
    // (backward jumps) are common and zero-extension would wrap them
    // past the top of memory.
    bool signEntries = false;
};

std::optional<uint64_t> readTableWord(const ProgramView& elf, Addr addr,
                                      uint32_t width);

bool matchTableAddr(const ExprPtr& addr, Addr& base, ExprPtr& idx,
                    uint32_t entryBytes, const ArchInfo& arch = rv32Arch());

bool classifyTableTarget(const ExprPtr& target, TableDispatch& td, const ArchInfo& arch = rv32Arch());

BinOp boundSwapCmp(BinOp op, const ArchInfo& arch = rv32Arch());

BinOp boundNegateCmp(BinOp op, const ArchInfo& arch = rv32Arch());

enum class BoundSpace : uint8_t { kIndex, kValue };

struct RawBound {
    BoundSpace space = BoundSpace::kIndex;
    BinOp op = BinOp::Eq;
    int64_t imm = 0;
    bool point = false;
};

bool isIntCompare(BinOp op, const ArchInfo& arch = rv32Arch());

bool collectBounds(const ExprPtr& cond, bool truth, const ExprPtr& idxRaw,
                   const ExprPtr& indexExpr, const ExprPtr& value,
                   std::vector<RawBound>& out, const ArchInfo& arch = rv32Arch());

bool boundsToIndexRange(const std::vector<RawBound>& bounds, int64_t delta,
                        int64_t& idxLo, int64_t& idxHi, const ArchInfo& arch = rv32Arch());

struct ResolvedIndex {
    ExprPtr expr;
    int seg = -1;
    size_t stmt = 0;
};

ResolvedIndex resolveSwitchIndex(const ExprPtr& idxRaw,
                               const std::vector<const std::vector<Stmt>*>& order, const ArchInfo& arch = rv32Arch());

struct GuardStep {
    BasicBlock* block = nullptr;
    bool continueOnTaken = false;  // the edge toward the dispatch is term.target
    Addr other = 0;                // the default-side successor address
};

bool collectGuardChain(Function& fn, BasicBlock& dispatch,
                       const std::unordered_map<Addr, int>& blockAt,
                       std::vector<GuardStep>& guards, Addr& defaultAddr, const ArchInfo& arch = rv32Arch());

// ScalarTy covers the full data-width ladder. I32/U32 name the 32-bit
// scalars on every arch; I64/U64 are the register-width scalars produced
// only on 64-bit targets (wordBitWidth = arch.addrBits).
enum class ScalarTy { Unknown, I8, U8, I16, U16, I32, U32, I64, U64 };

const char* scalarName(ScalarTy t, const ArchInfo& arch = rv32Arch());

enum class CandKind { Narrow, I32, U32, I64, U64, Wild, Copy };

struct Cand {
    CandKind kind = CandKind::I32;
    ScalarTy narrow = ScalarTy::I32;  // for Narrow
    uint32_t copySrc = 0;             // for Copy
    int64_t imm = 0;                  // for Wild (Imm)
    bool hasImm = false;
};

Cand classifyDef(const ExprPtr& v, const ArchInfo& arch = rv32Arch());

ScalarTy scalarTyFromName(const std::string& name, const ArchInfo& arch = rv32Arch());

Cand scalarTyToCand(ScalarTy s, const ArchInfo& arch = rv32Arch());

bool immFits(ScalarTy t, int64_t v, const ArchInfo& arch = rv32Arch());

struct UseInfo {
    bool addrExact = false;   // read as the whole Load/Store address
    bool other = false;       // any other read
    unsigned reads = 0;       // value-position Reg reads (copy sources count)
    bool signedUse = false;   // read inside a signed-sensitive operand
    bool unsignedUse = false; // read inside an unsigned-semantic operand
    bool signedCastUse = false;  // read inside a Sar/MulH* operand (the
                                 // emitter wraps it in an explicit cast, but
                                 // the operand is still signed-interpreted)
    unsigned addrWidthMask = 0;  // bit `1 << width` per address-access width
    unsigned idxReads = 0;       // value reads as the index operand of a
                                 // `base + index` address (`*(p + i)`)
};

void scanAddrRoot(const ExprPtr& e, std::unordered_map<uint32_t, UseInfo>& uses,
                  int width = 0, const ArchInfo& arch = rv32Arch());

void scanExprUses(const ExprPtr& e, bool signedCtx,
                  std::unordered_map<uint32_t, UseInfo>& uses,
                  bool unsignedCtx = false, bool signedCastCtx = false, const ArchInfo& arch = rv32Arch());

bool scanAddrExpr(const ExprPtr& e, std::vector<uint32_t>& bases,
                  std::unordered_map<uint32_t, UseInfo>& uses, int width,
                  int depth = 0, const ArchInfo& arch = rv32Arch());

void scanAddrRoot(const ExprPtr& e, std::unordered_map<uint32_t, UseInfo>& uses,
                  int width, const ArchInfo& arch );

void scanStmtUses(const Stmt& stmt, std::unordered_map<uint32_t, UseInfo>& uses, const ArchInfo& arch = rv32Arch());

enum class PairState : uint8_t { Unk, Eq, A, B };

PairState pairMeet(PairState x, PairState y, const ArchInfo& arch = rv32Arch());

bool pseudoPairMergeSafe(const Function& fn, uint32_t A, uint32_t B, const ArchInfo& arch = rv32Arch());

ExprPtr foldConstDataLoad(const ExprPtr& e, const ProgramView& elf, int depth = 0,
                          ObjectAccessWidths* widths = nullptr, const ArchInfo& arch = rv32Arch());

inline constexpr uint32_t CSE_REG_BASE = 0x1000;

inline constexpr int CSE_MIN_COST = 3;

inline constexpr int CSE_MAX_ROUNDS = 64;

ExprPtr cseReplace(const ExprPtr& e, const ExprPtr& target, uint32_t temp, int depth = 0, const ArchInfo& arch = rv32Arch());

int cseCount(const ExprPtr& e, const ExprPtr& target, int depth = 0, const ArchInfo& arch = rv32Arch());

void cseCollect(const ExprPtr& e, std::vector<ExprPtr>& out, int depth = 0, const ArchInfo& arch = rv32Arch());

void cseForest(std::vector<ExprPtr>& forest, std::vector<Stmt>& temps, uint32_t& nextTemp, const ArchInfo& arch = rv32Arch());

inline constexpr int XG_MAX_CANDIDATES = 48;

void xcseCollectForests(const Function& fn, std::vector<ExprPtr>& nodes, const ArchInfo& arch = rv32Arch());

std::vector<ExprPtr> xcseCandidates(const Function& fn, const ArchInfo& arch = rv32Arch());

using XcseAvail = std::vector<int32_t>;  // candidate -> bound register, -1 = none

void xcseKillReg(XcseAvail& avail, const std::vector<std::unordered_set<uint32_t>>& reads,
                 uint32_t reg, const ArchInfo& arch = rv32Arch());

void xcseKillClobbered(XcseAvail& avail,
                       const std::vector<std::unordered_set<uint32_t>>& reads, const ArchInfo& arch = rv32Arch());

void xcseStep(const Stmt& stmt, const ExprPtr& matchValue, XcseAvail& avail,
              const std::vector<ExprPtr>& cand,
              const std::vector<std::unordered_set<uint32_t>>& reads, const ArchInfo& arch = rv32Arch());

XcseAvail xcseTransfer(const BasicBlock& block, const XcseAvail& in,
                       const std::vector<ExprPtr>& cand,
                       const std::vector<std::unordered_set<uint32_t>>& reads, const ArchInfo& arch = rv32Arch());

ExprPtr xcseRewrite(const ExprPtr& e, const XcseAvail& avail,
                    const std::vector<ExprPtr>& cand, int depth = 0, const ArchInfo& arch = rv32Arch());

uint32_t nextFreeTmpReg(const Function& fn, const ArchInfo& arch = rv32Arch());

// Rust niche-enum naming (src/passes/rust_types.cpp): rewrites entries of
// `types` (an inferRegTypes result) in place. Pointer-typed registers
// tested against null become "Option<&<pointee>>" (the shared
// Option<&T>/NonNull/Box/fn niche layout from dc::rustEnumLayouts());
// int8_t/uint8_t registers tested against niche value 2 become
// "Option<bool>". Called only when the binary fingerprinted as Rust.
void applyRustEnumNames(const Function& fn,
                        std::unordered_map<uint32_t, std::string>& types,
                        const ArchInfo& arch = rv32Arch());

bool evalConst(const ExprPtr& e, const std::unordered_map<uint32_t, uint32_t>& env,
               uint32_t& out, const ArchInfo& arch = rv32Arch());

bool evalLeafCall(const Function& callee, const std::vector<ExprPtr>& args,
                  uint32_t& out, const ArchInfo& arch = rv32Arch());

ExprPtr substRegEnv(const ExprPtr& e,
                    const std::unordered_map<uint32_t, ExprPtr>& env, const ArchInfo& arch = rv32Arch());

ExprPtr substRegEnvTainted(
    const ExprPtr& e, const std::unordered_map<uint32_t, ExprPtr>& env, const ArchInfo& arch = rv32Arch());

std::unordered_map<uint32_t, ExprPtr> exprEnvFromStmts(
    const std::vector<Stmt>& stmts, const ArchInfo& arch = rv32Arch());

bool evalLeafExpr(const Function& callee, const std::vector<ExprPtr>& args,
                  ExprPtr& out, std::set<uint32_t>& dsts, const ArchInfo& arch = rv32Arch());

ExprPtr negatePathCond(const ExprPtr& e, const ArchInfo& arch = rv32Arch());

bool evalLeafExprMB(const Function& callee, const std::vector<ExprPtr>& args,
                    ExprPtr& out, std::set<uint32_t>& dsts, const ArchInfo& arch = rv32Arch());

void propagateEntryConsts(Function& fn, const ArchInfo& arch );

using CallTargetSet = std::vector<Addr>;

using CallTargetEnv = std::unordered_map<uint32_t, CallTargetSet>;

// Mutable-memory value-set slot: one recorded store at a byte address.
// `width` is the store width in bytes; `vals` is the may-set of the full
// stored value (not truncated). Loads resolve against a slot only on an
// exact (addr, width) match — narrower/wider reads of a written range are
// conservatively unknown rather than shifted out of a partial overlap.
struct CallTargetMemSlot {
    uint32_t width = 0;
    CallTargetSet vals;
    bool operator==(const CallTargetMemSlot& o) const {
        return width == o.width && vals == o.vals;
    }
};
using CallTargetMemEnv = std::unordered_map<Addr, CallTargetMemSlot>;

inline constexpr size_t kMaxCallTargetSet = 64;

bool mergeCallTargetSets(CallTargetSet& a, const CallTargetSet& b, const ArchInfo& arch = rv32Arch());

// Memory-aware extension: when `mem`/`elf` are given, a Load whose address
// evaluates to a singleton resolves to (a) the tracked mutable slot on an
// exact (addr, width) match — the most recent write wins over any image
// content — or (b) the bytes the image carries there when the range is
// proven read-only file-backed data (ProgramView::isReadOnlyData — the
// same soundness gate constant folding already uses). Bytes assemble
// little-endian, matching readTableWord and every in-tree evaluator. The
// signExt flag sign-extends the narrow value into the set entries; width
// is capped at 8 bytes (wide vector loads never form code targets).
// Without memory context loads remain unprovable, exactly as before.
bool evalCallTargetSet(const ExprPtr& e, const CallTargetEnv& env,
                       CallTargetSet& out, const ArchInfo& arch = rv32Arch(),
                       const ProgramView* elf = nullptr,
                       const CallTargetMemEnv* mem = nullptr);

bool callTableMaskBound(const ExprPtr& e, int64_t& m, const ArchInfo& arch = rv32Arch());

bool evalTableCallTargets(const ExprPtr& value, const CallTargetEnv& env,
                          const std::unordered_map<uint32_t, ExprPtr>& defs,
                          const ProgramView& elf, CallTargetSet& out, const ArchInfo& arch = rv32Arch());

bool trivialInlineShape(const Function& callee, std::set<uint32_t>& dsts, const ArchInfo& arch = rv32Arch());

uint32_t nextFreeTmpReg(const Function& fn, const ArchInfo& arch );

bool buildInlineBody(const Function& callee, const Stmt& call, bool keepA0,
                     uint32_t& nextTmp, std::vector<Stmt>& out, const ArchInfo& arch = rv32Arch());

ExprPtr makeRawBin(BinOp op, ExprPtr lhs, ExprPtr rhs, const ArchInfo& arch = rv32Arch());

bool matchSarDivPow2(const ExprPtr& e, ExprPtr& dividend, int& k, const ArchInfo& arch = rv32Arch());

struct DivRemDef {
    ExprPtr value;
    int stmtIndex = -1;  // -1 for exprs evaluated inline at the use point
};

std::pair<ExprPtr, int> resolveDivRemDef(const ExprPtr& e,
                                         const std::unordered_map<uint32_t, DivRemDef>& defs, const ArchInfo& arch = rv32Arch());

bool divRemGapSafe(const ExprPtr& dividend, int defIdx, int useIdx,
                   const std::vector<Stmt>& stmts, const ArchInfo& arch = rv32Arch());

ExprPtr foldDivRemExpr(const ExprPtr& e,
                       const std::unordered_map<uint32_t, DivRemDef>& defs,
                       int useIdx, const std::vector<Stmt>& stmts, int depth, const ArchInfo& arch = rv32Arch());

// ---------------------------------------------------------------------------
// RulePool rule implementations (see the RulePool contract in
// dc/passes.hpp). Each returns the replacement ExprPtr or nullptr when the
// pattern does not match; they are the shared bodies used BOTH by
// defaultRulePool() and by the legacy ad-hoc call sites being migrated, so
// the two paths cannot diverge.
// ---------------------------------------------------------------------------

// `(x << k) + x` (either operand order, k in [1,4])  ==>  `x * (2^k + 1)`.
// Migrated from recoverArithIdioms' inline Add match. The multiplier is
// never a power of two, so Expr::makeBin keeps the Mul node.
ExprPtr ruleMulShiftAdd(const ExprPtr& e, const ArchInfo& arch = rv32Arch());

// `(x + ((x >>s 31) & (2^k - 1))) >>s k`  ==>  raw `Div(x, 2^k)`.
// Migrated from foldDivRemExpr's matchSarDivPow2 call site; the result is
// a RAW Div node (makeRawBin) — Expr::makeBin would re-expand it into the
// shift idiom this rule exists to undo.
ExprPtr ruleSarDivPow2ToDiv(const ExprPtr& e, const ArchInfo& arch = rv32Arch());

// `x - ((x /s 2^k) << k)`  ==>  raw `x %s 2^k`. The inline-quotient half of
// foldDivRemExpr's rem match (register-hidden quotients stay ad-hoc).
ExprPtr ruleSubDivRemPow2(const ExprPtr& e, const ArchInfo& arch = rv32Arch());

// Boolean factorization `outer(inner(x,a), inner(x,b))` ==>
// `inner(x, outer(a,b))` for (Or,And), (And,Or), (Xor,And), (And,And),
// (Or,Or); the duplicated common operand must be pure.
ExprPtr ruleBoolFactor(const ExprPtr& e, const ArchInfo& arch = rv32Arch());

// `x % x` / `x %u x`  ==>  `0` (RV32M rem-by-zero yields the dividend,
// which is 0 exactly when x == 0). Requires a pure operand.
ExprPtr ruleRemSelf(const ExprPtr& e, const ArchInfo& arch = rv32Arch());

// Redundant extension pairs `ZeroExt(ZeroExt(x,a),b)` /
// `SignExt(SignExt(x,a),b)` with b >= a  ==>  `ZeroExt(x,b)` /
// `SignExt(x,b)`. Mixed sign/zero pairs and narrowing outers rejected.
ExprPtr ruleExtCollapse(const ExprPtr& e, const ArchInfo& arch = rv32Arch());

// Bit-slice algebra over the IR v2 node kinds (Extract/Concat/ZeroExt/
// SignExt); see the rule bodies in src/passes/arith.cpp for the exact
// window/purity conditions each enforces.
ExprPtr ruleSliceIdentity(const ExprPtr& e, const ArchInfo& arch = rv32Arch());
ExprPtr ruleExtMixed(const ExprPtr& e, const ArchInfo& arch = rv32Arch());
ExprPtr ruleExtractCompose(const ExprPtr& e, const ArchInfo& arch = rv32Arch());
ExprPtr ruleExtractExt(const ExprPtr& e, const ArchInfo& arch = rv32Arch());
ExprPtr ruleConcatExtract(const ExprPtr& e, const ArchInfo& arch = rv32Arch());

// Applies `pool` to every ExprPtr field of every statement and terminator
// in `fn` (Assign.value, Store.addr/value, Call.callee/args; term.cond,
// targetExpr, retVal, switchIndex, tailArgs). Expression positions only —
// no statement/CFG structure is touched.
void rewriteFunctionExprs(Function& fn, const RulePool& pool,
                          const ArchInfo& arch = rv32Arch());

std::vector<int> geRpo(const std::vector<std::vector<int>>& adj, int entry,
                         int n, const ArchInfo& arch = rv32Arch());

std::vector<int> geDom(const std::vector<std::vector<int>>& preds, int entry,
                         const std::vector<int>& rpo, const ArchInfo& arch = rv32Arch());

bool isFrameSlotReg(uint32_t r, const ArchInfo& arch = rv32Arch());

bool constInitValue(const ExprPtr& e, uint32_t& out, const ArchInfo& arch = rv32Arch());

struct ConstCand {
    int group = -1;
    int64_t off = 0;
    uint32_t width = 0;
    uint32_t value = 0;
    uint32_t dst = 0;    // group 0: the slot pseudo-register
    ExprPtr base;        // group 1: shared address root expression
    size_t stmt = 0;     // statement index inside the block
};

bool classifyConstStore(const Stmt& s, ConstCand& c, const ArchInfo& arch = rv32Arch());

bool constCandCompatible(const ConstCand& a, const ConstCand& b, const ArchInfo& arch = rv32Arch());

struct ConstDomInfo {
    std::vector<int> idom;
    std::vector<char> reach;
    bool ok = false;
};

ConstDomInfo constDomInfo(const Function& fn, const ArchInfo& arch = rv32Arch());

bool constDominates(const ConstDomInfo& d, int a, int b, const ArchInfo& arch = rv32Arch());

void collectStmtRegReads(const Stmt& s, std::unordered_set<uint32_t>& reads, const ArchInfo& arch = rv32Arch());

void collectTermRegReads(const Terminator& t, std::unordered_set<uint32_t>& reads, const ArchInfo& arch = rv32Arch());

bool slotRegionSafe(const Function& fn, const ConstDomInfo& dom, int runBlock,
                    size_t firstStmt, const std::vector<uint32_t>& dsts, const ArchInfo& arch = rv32Arch());

void collectConstRegions(const Function& fn, const ConstDomInfo& dom,
                         const ProgramView& elf, int bi,
                         std::vector<ConstCand>& elems,
                         std::vector<ConstInitRegion>& out, const ArchInfo& arch = rv32Arch());

// Runtime escape hatch for controlled performance comparisons and for
// especially oversubscribed machines. The filter is semantics-preserving,
// so the default is enabled (bitmask 3). DC_SMT_SAMPLE_FILTER=0 restores
// the original always-ask-Z3 cost model; bits 1/2 select arithmetic and
// opaque-predicate filtering.
inline bool parseEnvUint(const char* name, unsigned& out) {
#ifdef _MSC_VER
    char* buf = nullptr;
    size_t len = 0;
    if (_dupenv_s(&buf, &len, name) != 0 || !buf) return false;
    bool ok = false;
    if (buf[0]) {
        char* end = nullptr;
        const unsigned long v = std::strtoul(buf, &end, 10);
        if (end && *end == '\0') {
            out = static_cast<unsigned>(v);
            ok = true;
        }
    }
    std::free(buf);
    return ok;
#else
    const char* s = std::getenv(name);
    if (!s || !*s) return false;
    char* end = nullptr;
    const unsigned long v = std::strtoul(s, &end, 10);
    if (!end || *end != '\0') return false;
    out = static_cast<unsigned>(v);
    return true;
#endif
}

inline bool concreteSampleFilterEnabled(unsigned part) {
    static const unsigned mask = [] {
        unsigned v = 3u;
        return parseEnvUint("DC_SMT_SAMPLE_FILTER", v) ? v : 3u;
    }();
    return (mask & part) != 0;
}

// Concrete-sample refutation for the uniform-width bitvector fragment
// used by solverDeobfuscateFunction. Returns true only when concrete
// inputs satisfying every path predicate (with its edge polarity) were
// found for both truth values of `cond`; such witnesses make every
// constant-value proof impossible. Unsupported expressions or insufficient
// samples return false and leave the solver path unchanged.
bool concreteBoolBothSatisfiable(
    const ExprPtr& cond,
    const std::vector<std::pair<ExprPtr, bool>>& path = {},
    unsigned word = 32);

// DC_SMT_TIMEOUT_MS overrides every solver pass's per-check wall-clock
// budget (each pass keeps its own k*TimeoutMs fallback, ~100ms). The
// override exists so oversubscribed machines — e.g. ctest -j on a busy
// box — don't flake proof-dependent tests: a trivially-provable query can
// exceed 100ms wall-clock under load and flip a pass to its conservative
// no-fold path. Unset/invalid/0 keeps the pass default. Read once.
inline unsigned solverTimeoutMs(unsigned fallbackMs) {
    static const unsigned overrideMs = [] {
        unsigned v = 0u;
        return (parseEnvUint("DC_SMT_TIMEOUT_MS", v) && v > 0 && v <= 60000u)
                   ? v
                   : 0u;
    }();
    return overrideMs ? overrideMs : fallbackMs;
}

}  // namespace detail

// dc-scope helpers shared between passes.cpp and the other pass TUs.
uint64_t selfInverseKey(const Stmt& s, const ArchInfo& arch = rv32Arch());
ExprPtr substRegReads(const ExprPtr& e, uint32_t reg, const ExprPtr& repl,
                    int& count, int depth = 0, const ArchInfo& arch = rv32Arch());
void foldReturnValues(BasicBlock& block, const ArchInfo& arch = rv32Arch());

}  // namespace dc
