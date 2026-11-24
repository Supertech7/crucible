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
#include <functional>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace dc {
namespace detail {

int exprCost(const ExprPtr& e, int depth = 0);

void countVersionUses(const ExprPtr& e, int block, int stmtIdx, const SsaForm& ssa,
                      std::unordered_map<uint32_t, int>& counts,
                      std::unordered_set<uint32_t>* unresolved = nullptr,
                      std::vector<std::tuple<uint32_t, int, uint32_t>>* clobberReads = nullptr,
                      int depth = 0);

void countStmtUses(const Stmt& stmt, int block, int stmtIdx, const SsaForm& ssa,
                   std::unordered_map<uint32_t, int>& counts,
                   std::unordered_set<uint32_t>* unresolved = nullptr,
                   std::vector<std::tuple<uint32_t, int, uint32_t>>* clobberReads = nullptr);

ExprPtr substituteSsa(const ExprPtr& expr, int block, int stmtIdx, const SsaForm& ssa,
                      const std::unordered_map<uint32_t, int>* useCounts = nullptr,
                      const std::vector<char>* memBarriers = nullptr,
                      int depth = 0);

std::pair<ExprPtr, int64_t> addrBaseOffset(const ExprPtr& e, int depth = 0);

struct MemFact {
    ExprPtr addr;
    int64_t offset = 0;
    ExprPtr value;
    uint32_t width = 4;
};

void factReads(const MemFact& f, std::unordered_set<uint32_t>& out);

bool sameFact(const MemFact& a, const MemFact& b);

bool sameFacts(const std::vector<MemFact>& a, const std::vector<MemFact>& b);

ExprPtr extractStoredBytes(const ExprPtr& stored, int64_t byteOff, uint32_t width,
                           bool signExt);

ExprPtr concatFactsForLoad(const ExprPtr& root, int64_t loff, uint32_t lw,
                           const std::vector<MemFact>& facts);

ExprPtr extendLoadedValue(ExprPtr v, uint32_t width, bool signExt);

ExprPtr forwardLoadsWithFacts(const ExprPtr& e, const std::vector<MemFact>& facts,
                              int depth = 0);

void killFactReads(std::vector<MemFact>& facts, uint32_t dst);

bool storeFactDisjoint(const MemFact& f, const ExprPtr& root, int64_t off,
                       int64_t width);

void applyStoreFact(std::vector<MemFact>& facts, const ExprPtr& addr, const ExprPtr& value,
                    uint32_t width, uint32_t fpSize = 0, bool recordFact = true);

void transferStoreFacts(const BasicBlock& block, std::vector<MemFact>& facts);

std::vector<MemFact> meetFacts(const std::vector<const std::vector<MemFact>*>& sets);

void forwardStoresAcrossBlocks(Function& fn);

bool frameBaseOffset(const ExprPtr& addr, uint32_t base, int64_t& off);

struct ArgSave {
    int idx;        // a0..a7 -> 0..7
    int64_t off;    // slot offset (or pseudo-slot depth for promoted frames)
};

bool hasArgSaveRun(const std::vector<ArgSave>& saves);

bool detectVarArgs(const Function& fn);

bool exprFpResult(const ExprPtr& e, int depth = 0);

enum class RetClass { Int, Fp, Unknown };

RetClass classifyExit(const BasicBlock& block);

inline constexpr uint32_t kParamLiveAll = 0xFFFF;  // a0..a7 | fa0..fa7

int paramUseBit(uint32_t r);

uint32_t paramUseReg(int bit);

void collectAddrReads(const ExprPtr& e, std::unordered_set<uint32_t>& out,
                      int depth = 0);

void valueReadsOf(const ExprPtr& e, std::unordered_set<uint32_t>& out);

void stmtUseContexts(const Stmt& s, std::unordered_set<uint32_t>& addr,
                     std::unordered_set<uint32_t>& esc);

void termUseContexts(const Terminator& t, std::unordered_set<uint32_t>& addr,
                     std::unordered_set<uint32_t>& esc);

void propagateEntryConsts(Function& fn);

struct LoadFact {
    ExprPtr addr;
    uint32_t width = 0;
    bool signExt = true;
    uint32_t fpSize = 0;  // nonzero = FP-typed load (flw/fld)
    uint32_t dst = 0;
    std::unordered_set<uint32_t> addrReads;
};

ExprPtr dedupLoads(const ExprPtr& e, const std::vector<LoadFact>& facts,
                   int depth = 0);

void eliminateRedundantLoads(Function& fn);

void mergeIdenticalReturns(Function& fn);

bool sdivBiasMatch(const ExprPtr& bias, const ExprPtr& x, int64_t k);

bool sdivAddMatch(const ExprPtr& e, ExprPtr& xOut, int64_t k);

bool sdivPow2Match(const ExprPtr& e, ExprPtr& xOut, int64_t& kOut);

ExprPtr makeRawDivPow2(const ExprPtr& x, int64_t k);

std::vector<std::set<uint32_t>> liveOutSets(const Function& fn);

int countRegReads(const ExprPtr& e, uint32_t r);

int countStmtRegReads(const Stmt& stmt, uint32_t r);

bool stmtImplicitRegRead(const Stmt& stmt, uint32_t r);

ExprPtr replaceRegReads(const ExprPtr& e, uint32_t r, const ExprPtr& repl);

void replaceStmtRegRead(Stmt& stmt, uint32_t r, const ExprPtr& repl);

void replaceTermRegRead(Terminator& term, uint32_t r, const ExprPtr& repl);

int countTermRegReads(const Terminator& term, uint32_t r);

std::vector<std::set<uint32_t>> liveOutSets(const Function& fn);

void inlineSelfRefAssigns(Function& fn);

using PathFact = std::pair<BinOp, int64_t>;  // (comparison, immediate)

using RegFacts = std::map<uint32_t, std::set<PathFact>>;

BinOp negateCmp(BinOp op);

BinOp swapCmp(BinOp op);

bool isSignedCmp(BinOp op);

void condFacts(const ExprPtr& e, bool polarity,
               std::vector<std::tuple<uint32_t, BinOp, int64_t>>& out);

void edgeFacts(const Terminator& term, int succId,
               const std::unordered_map<uint32_t, int>& blockAt,
               std::vector<std::tuple<uint32_t, BinOp, int64_t>>& out);

std::optional<RegFacts> transferFacts(const std::optional<RegFacts>& in,
                                      const BasicBlock& block);

int evalRegCmp(uint32_t r, BinOp op, int64_t k, const RegFacts& facts);

bool isBoolExpr(const ExprPtr& e);

bool syscallClobbers(uint32_t r);

int evalBoolExpr(const ExprPtr& e, const BasicBlock& b, const RegFacts& facts,
                 int depth);

int evalLocalBoolDef(uint32_t reg, const BasicBlock& b, const RegFacts& facts,
                     int depth);

int evalBoolExpr(const ExprPtr& e, const BasicBlock& b, const RegFacts& facts,
                 int depth = 0);

inline constexpr uint32_t SLOT_REG_BASE = 0x100;

inline constexpr int FRAME_BUDGET = 1024;

uint32_t slotReg(int offset);

bool spAdjustOf(const ExprPtr& v, int64_t& c);

bool spOffsetOf(const ExprPtr& addr, int64_t delta, int64_t& offset);

bool fpOffsetOf(const ExprPtr& addr, uint32_t fpReg, int64_t fpOff,
                int64_t& offset);

bool parseSwitchBound(const ExprPtr& cond, const ExprPtr& idx, int64_t& count, bool& trueInRange);

void splitSwitchIndex(const ExprPtr& idx, ExprPtr& value, int64_t& delta);

bool switchIndexFresh(const ExprPtr& e, const std::vector<Stmt>& winA,
                      size_t aBegin, const std::vector<Stmt>* winB,
                      size_t bBegin);

struct TableDispatch {
    bool offsetTable = false;  // entries are offsets added to `anchor`
    uint32_t anchor = 0;
    uint32_t base = 0;         // byte address of table slot 0
    ExprPtr idx;               // raw table index expression
};

bool matchTableAddr(const ExprPtr& addr, uint32_t& base, ExprPtr& idx);

bool classifyTableTarget(const ExprPtr& target, TableDispatch& td);

BinOp boundSwapCmp(BinOp op);

BinOp boundNegateCmp(BinOp op);

enum class BoundSpace : uint8_t { kIndex, kValue };

struct RawBound {
    BoundSpace space = BoundSpace::kIndex;
    BinOp op = BinOp::Eq;
    int64_t imm = 0;
    bool point = false;
};

bool isIntCompare(BinOp op);

bool collectBounds(const ExprPtr& cond, bool truth, const ExprPtr& idxRaw,
                   const ExprPtr& indexExpr, const ExprPtr& value,
                   std::vector<RawBound>& out);

bool boundsToIndexRange(const std::vector<RawBound>& bounds, int64_t delta,
                        int64_t& idxLo, int64_t& idxHi);

struct ResolvedIndex {
    ExprPtr expr;
    int seg = -1;
    size_t stmt = 0;
};

ResolvedIndex resolveSwitchIndex(const ExprPtr& idxRaw,
                               const std::vector<const std::vector<Stmt>*>& order);

struct GuardStep {
    BasicBlock* block = nullptr;
    bool continueOnTaken = false;  // the edge toward the dispatch is term.target
    uint32_t other = 0;            // the default-side successor address
};

bool collectGuardChain(Function& fn, BasicBlock& dispatch,
                       const std::unordered_map<uint32_t, int>& blockAt,
                       std::vector<GuardStep>& guards, uint32_t& defaultAddr);

enum class ScalarTy { Unknown, I8, U8, I16, U16, I32, U32 };

const char* scalarName(ScalarTy t);

enum class CandKind { Narrow, I32, U32, Wild, Copy };

struct Cand {
    CandKind kind = CandKind::I32;
    ScalarTy narrow = ScalarTy::I32;  // for Narrow
    uint32_t copySrc = 0;             // for Copy
    int64_t imm = 0;                  // for Wild (Imm)
    bool hasImm = false;
};

Cand classifyDef(const ExprPtr& v);

ScalarTy scalarTyFromName(const std::string& name);

Cand scalarTyToCand(ScalarTy s);

bool immFits(ScalarTy t, int64_t v);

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
                  int width = 0);

void scanExprUses(const ExprPtr& e, bool signedCtx,
                  std::unordered_map<uint32_t, UseInfo>& uses,
                  bool unsignedCtx = false, bool signedCastCtx = false);

bool scanAddrExpr(const ExprPtr& e, std::vector<uint32_t>& bases,
                  std::unordered_map<uint32_t, UseInfo>& uses, int width,
                  int depth = 0);

void scanAddrRoot(const ExprPtr& e, std::unordered_map<uint32_t, UseInfo>& uses,
                  int width);

void scanStmtUses(const Stmt& stmt, std::unordered_map<uint32_t, UseInfo>& uses);

enum class PairState : uint8_t { Unk, Eq, A, B };

PairState pairMeet(PairState x, PairState y);

bool pseudoPairMergeSafe(const Function& fn, uint32_t A, uint32_t B);

ExprPtr foldConstDataLoad(const ExprPtr& e, const ElfFile& elf, int depth = 0,
                          ObjectAccessWidths* widths = nullptr);

inline constexpr uint32_t CSE_REG_BASE = 0x1000;

inline constexpr int CSE_MIN_COST = 3;

inline constexpr int CSE_MAX_ROUNDS = 64;

ExprPtr cseReplace(const ExprPtr& e, const ExprPtr& target, uint32_t temp, int depth = 0);

int cseCount(const ExprPtr& e, const ExprPtr& target, int depth = 0);

void cseCollect(const ExprPtr& e, std::vector<ExprPtr>& out, int depth = 0);

void cseForest(std::vector<ExprPtr>& forest, std::vector<Stmt>& temps, uint32_t& nextTemp);

inline constexpr int XG_MAX_CANDIDATES = 48;

void xcseCollectForests(const Function& fn, std::vector<ExprPtr>& nodes);

std::vector<ExprPtr> xcseCandidates(const Function& fn);

using XcseAvail = std::vector<int32_t>;  // candidate -> bound register, -1 = none

void xcseKillReg(XcseAvail& avail, const std::vector<std::unordered_set<uint32_t>>& reads,
                 uint32_t reg);

void xcseKillClobbered(XcseAvail& avail,
                       const std::vector<std::unordered_set<uint32_t>>& reads);

void xcseStep(const Stmt& stmt, const ExprPtr& matchValue, XcseAvail& avail,
              const std::vector<ExprPtr>& cand,
              const std::vector<std::unordered_set<uint32_t>>& reads);

XcseAvail xcseTransfer(const BasicBlock& block, const XcseAvail& in,
                       const std::vector<ExprPtr>& cand,
                       const std::vector<std::unordered_set<uint32_t>>& reads);

ExprPtr xcseRewrite(const ExprPtr& e, const XcseAvail& avail,
                    const std::vector<ExprPtr>& cand, int depth = 0);

uint32_t nextFreeTmpReg(const Function& fn);

bool evalConst(const ExprPtr& e, const std::unordered_map<uint32_t, uint32_t>& env,
               uint32_t& out);

bool evalLeafCall(const Function& callee, const std::vector<ExprPtr>& args,
                  uint32_t& out);

ExprPtr substRegEnv(const ExprPtr& e,
                    const std::unordered_map<uint32_t, ExprPtr>& env);

ExprPtr substRegEnvTainted(
    const ExprPtr& e, const std::unordered_map<uint32_t, ExprPtr>& env);

std::unordered_map<uint32_t, ExprPtr> exprEnvFromStmts(
    const std::vector<Stmt>& stmts);

bool evalLeafExpr(const Function& callee, const std::vector<ExprPtr>& args,
                  ExprPtr& out, std::set<uint32_t>& dsts);

ExprPtr negatePathCond(const ExprPtr& e);

bool evalLeafExprMB(const Function& callee, const std::vector<ExprPtr>& args,
                    ExprPtr& out, std::set<uint32_t>& dsts);

void propagateEntryConsts(Function& fn);

using CallTargetSet = std::vector<uint32_t>;

using CallTargetEnv = std::unordered_map<uint32_t, CallTargetSet>;

inline constexpr size_t kMaxCallTargetSet = 64;

bool mergeCallTargetSets(CallTargetSet& a, const CallTargetSet& b);

bool evalCallTargetSet(const ExprPtr& e, const CallTargetEnv& env,
                       CallTargetSet& out);

bool callTableMaskBound(const ExprPtr& e, int64_t& m);

bool evalTableCallTargets(const ExprPtr& value, const CallTargetEnv& env,
                          const std::unordered_map<uint32_t, ExprPtr>& defs,
                          const ElfFile& elf, CallTargetSet& out);

bool trivialInlineShape(const Function& callee, std::set<uint32_t>& dsts);

uint32_t nextFreeTmpReg(const Function& fn);

bool buildInlineBody(const Function& callee, const Stmt& call, bool keepA0,
                     uint32_t& nextTmp, std::vector<Stmt>& out);

ExprPtr makeRawBin(BinOp op, ExprPtr lhs, ExprPtr rhs);

bool matchSarDivPow2(const ExprPtr& e, ExprPtr& dividend, int& k);

struct DivRemDef {
    ExprPtr value;
    int stmtIndex = -1;  // -1 for exprs evaluated inline at the use point
};

std::pair<ExprPtr, int> resolveDivRemDef(const ExprPtr& e,
                                         const std::unordered_map<uint32_t, DivRemDef>& defs);

bool divRemGapSafe(const ExprPtr& dividend, int defIdx, int useIdx,
                   const std::vector<Stmt>& stmts);

ExprPtr foldDivRemExpr(const ExprPtr& e,
                       const std::unordered_map<uint32_t, DivRemDef>& defs,
                       int useIdx, const std::vector<Stmt>& stmts, int depth);

std::vector<int> geRpo(const std::vector<std::vector<int>>& adj, int entry,
                         int n);

std::vector<int> geDom(const std::vector<std::vector<int>>& preds, int entry,
                         const std::vector<int>& rpo);

bool isFrameSlotReg(uint32_t r);

bool constInitValue(const ExprPtr& e, uint32_t& out);

struct ConstCand {
    int group = -1;
    int64_t off = 0;
    uint32_t width = 0;
    uint32_t value = 0;
    uint32_t dst = 0;    // group 0: the slot pseudo-register
    ExprPtr base;        // group 1: shared address root expression
    size_t stmt = 0;     // statement index inside the block
};

bool classifyConstStore(const Stmt& s, ConstCand& c);

bool constCandCompatible(const ConstCand& a, const ConstCand& b);

struct ConstDomInfo {
    std::vector<int> idom;
    std::vector<char> reach;
    bool ok = false;
};

ConstDomInfo constDomInfo(const Function& fn);

bool constDominates(const ConstDomInfo& d, int a, int b);

void collectStmtRegReads(const Stmt& s, std::unordered_set<uint32_t>& reads);

void collectTermRegReads(const Terminator& t, std::unordered_set<uint32_t>& reads);

bool slotRegionSafe(const Function& fn, const ConstDomInfo& dom, int runBlock,
                    size_t firstStmt, const std::vector<uint32_t>& dsts);

void collectConstRegions(const Function& fn, const ConstDomInfo& dom,
                         const ElfFile& elf, int bi,
                         std::vector<ConstCand>& elems,
                         std::vector<ConstInitRegion>& out);

}  // namespace detail

// dc-scope helpers shared between passes.cpp and the other pass TUs.
uint64_t selfInverseKey(const Stmt& s);
ExprPtr substRegReads(const ExprPtr& e, uint32_t reg, const ExprPtr& repl,
                    int& count, int depth = 0);
void foldReturnValues(BasicBlock& block);

}  // namespace dc
