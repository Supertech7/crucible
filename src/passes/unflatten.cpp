#include "passes_internal.hpp"

#include <limits>

namespace dc {
using namespace detail;

namespace {

// ---------------------------------------------------------------------------
// Control-flow unflattening (OLLVM-style state-machine dispatch).
//
// Recognized shapes (both side-effect-free dispatchers):
//  * Compare chain: a head block plus up to kMaxChain-1 successors, each a
//    statement-free CondJump testing the SAME register against an immediate
//    (`R == k` / `R != k`, optionally under `!` and `== 0` / `!= 0`
//    wrappers). The "equal" edge is the arm for state k; the "unequal" edge
//    continues the chain. The last block's unequal edge is the default.
//  * Recovered jump table: an IndirectJump terminator with isSwitch whose
//    switchIndex is a bare register — switchCases/switchDefault give the
//    state->target map directly.
//
// Rewrite (per-edge, independently sound): for every Jump predecessor P of a
// dispatcher head where P's last definition of the state register is a
// compile-time constant V (evalConst, no clobbering stmt afterwards), the
// dispatcher would route V to a fixed target T. Retargeting P's Jump to T
// skips only statement-free dispatcher blocks that read nothing but the
// state register, with the register provably holding V on entry to T — the
// same value the dispatcher path delivered. Edges that cannot be proven are
// left untouched, so a partial result is still correct.
// ---------------------------------------------------------------------------

inline constexpr int kMaxChainLen = 64;   // dispatcher blocks per chain
inline constexpr int kMaxDispatchers = 32; // recognized dispatchers per fn
inline constexpr int kMaxCondDepth = 8;    // wrapper nesting in matchStateCond
// Register id that cannot be a real architectural register on any
// supported target (used as the "no state reg yet" sentinel — reg 0 is a
// valid GPR on some backends, so it cannot double as the sentinel).
inline constexpr uint32_t kNoReg =
    std::numeric_limits<uint32_t>::max();

struct StateDispatch {
    Addr head = 0;                          // dispatcher head block start
    uint32_t reg = kNoReg;                  // state register
    // state value -> target (1st wins). Keys are normalized to the arch
    // word width: low 32 bits on 32-bit targets, full 64-bit pattern on
    // 64-bit targets — matching how the dispatcher compare evaluates.
    std::unordered_map<uint64_t, Addr> arms;
    Addr def = 0;                           // default target addr (0 = none)
};

// Normalize a compared/switched constant to the machine word width: the
// 32-bit targets wrap immediates to 32 bits; 64-bit targets compare the
// full int64 pattern.
inline uint64_t normStateKey(int64_t v, const ArchInfo& arch) {
    return wordBits(arch) > 32 ? static_cast<uint64_t>(v)
                               : static_cast<uint64_t>(static_cast<uint32_t>(v));
}

// Matches `reg == imm` / `reg != imm` under LogNot and `(cmp) == 0` /
// `(cmp) != 0` wrappers. On success: reg = state register, imm = compared
// raw immediate, eqTrue = "cond true implies reg == imm". The value side
// must be a bare Reg read so the state is a single register.
bool matchStateCond(const ExprPtr& c, uint32_t& reg, int64_t& imm,
                    bool& eqTrue, int depth, const ArchInfo& arch) {
    if (!c || depth > kMaxCondDepth) return false;
    if (c->kind == Expr::Kind::Un && c->unOp == UnOp::LogNot) {
        if (!matchStateCond(c->lhs, reg, imm, eqTrue, depth + 1, arch))
            return false;
        eqTrue = !eqTrue;
        return true;
    }
    if (c->kind != Expr::Kind::Bin ||
        (c->binOp != BinOp::Eq && c->binOp != BinOp::Ne))
        return false;
    const ExprPtr* immSide = nullptr;
    const ExprPtr* valSide = nullptr;
    if (c->rhs && c->rhs->kind == Expr::Kind::Imm) {
        immSide = &c->rhs;
        valSide = &c->lhs;
    } else if (c->lhs && c->lhs->kind == Expr::Kind::Imm) {
        immSide = &c->lhs;
        valSide = &c->rhs;
    } else {
        return false;
    }
    if (!*valSide) return false;
    const ExprPtr& v = *valSide;
    if (v->kind == Expr::Kind::Reg) {
        if (v->reg == arch.conv.zeroReg) return false;
        reg = v->reg;
        imm = (*immSide)->imm;
        eqTrue = (c->binOp == BinOp::Eq);
        return true;
    }
    // `(inner cmp) == 0` / `!= 0` truthiness wrapper around another test.
    if ((*immSide)->imm != 0) return false;
    if (!matchStateCond(v, reg, imm, eqTrue, depth + 1, arch)) return false;
    // `inner == 0` true  <=>  inner false  => equality relation flips;
    // `inner != 0` true  <=>  inner true   => relation preserved.
    if (c->binOp == BinOp::Eq) eqTrue = !eqTrue;
    return true;
}

// Cheap probe: is `addr` a statement-free CondJump on the same state reg?
bool isChainLink(const Function& fn,
                 const std::unordered_map<Addr, int>& blockAt, Addr addr,
                 uint32_t reg, const ArchInfo& arch) {
    const auto it = blockAt.find(addr);
    if (it == blockAt.end()) return false;
    const BasicBlock& b = fn.blocks[it->second];
    if (b.term.kind != TermKind::CondJump || !b.stmts.empty()) return false;
    uint32_t r = 0;
    int64_t imm = 0;
    bool eq = false;
    return matchStateCond(b.term.cond, r, imm, eq, 0, arch) && r == reg;
}

// Builds the state->target map for the compare chain headed at `head`.
// Returns false on any structural ambiguity (mixed registers, chain loops,
// degenerate edges); the caller then treats the block as a non-dispatcher.
bool buildCompareDispatch(const Function& fn,
                          const std::unordered_map<Addr, int>& blockAt,
                          const BasicBlock& head, StateDispatch& d,
                          const ArchInfo& arch) {
    d.head = head.start;
    d.reg = kNoReg;
    d.arms.clear();
    d.def = 0;
    std::unordered_set<Addr> seen;
    seen.insert(head.start);
    Addr cur = head.start;
    for (int step = 0; step < kMaxChainLen; ++step) {
        const auto it = blockAt.find(cur);
        if (it == blockAt.end()) return false;
        const BasicBlock& b = fn.blocks[it->second];
        if (b.term.kind != TermKind::CondJump || !b.stmts.empty() ||
            !b.term.cond)
            return false;
        uint32_t r = 0;
        int64_t imm = 0;
        bool eq = false;
        if (!matchStateCond(b.term.cond, r, imm, eq, 0, arch)) return false;
        if (d.reg == kNoReg) d.reg = r;
        else if (r != d.reg) return false;
        if (b.term.target == 0 || b.term.fallthrough == 0) return false;
        const Addr eqAddr = eq ? b.term.target : b.term.fallthrough;
        const Addr otAddr = eq ? b.term.fallthrough : b.term.target;
        if (eqAddr == 0 || otAddr == 0) return false;
        // First matching arm wins: the chain is evaluated in order, so an
        // earlier duplicate constant already claimed the value.
        d.arms.emplace(normStateKey(imm, arch), eqAddr);
        if (isChainLink(fn, blockAt, otAddr, d.reg, arch)) {
            if (!seen.insert(otAddr).second) return false;  // loop: bail
            cur = otAddr;
            continue;
        }
        d.def = otAddr;
        return true;
    }
    return false;  // chain longer than the cap
}

// Switch-table dispatcher: `isSwitch` terminator indexed by a bare register.
bool buildSwitchDispatch(const BasicBlock& b, StateDispatch& d,
                         const ArchInfo& arch) {
    if (b.term.kind != TermKind::IndirectJump || !b.term.isSwitch ||
        !b.term.switchIndex || !b.stmts.empty())
        return false;
    const ExprPtr& idx = b.term.switchIndex;
    if (idx->kind != Expr::Kind::Reg || idx->reg == arch.conv.zeroReg)
        return false;
    d.head = b.start;
    d.reg = idx->reg;
    d.arms.clear();
    for (const auto& c : b.term.switchCases)
        d.arms.emplace(normStateKey(c.first, arch), c.second);
    d.def = b.term.switchDefault;
    return !d.arms.empty();
}

}  // namespace

bool tryUnflattenFunction(Function& fn, const ArchInfo& arch) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n < 3) return false;

    std::unordered_map<Addr, int> blockAt;   // start addr -> position
    for (int i = 0; i < n; ++i) blockAt[fn.blocks[i].start] = i;

    // Jump predecessors per target: a dispatcher is only worth recording
    // when at least one Jump edge could be threaded through it.
    std::unordered_map<Addr, int> jumpPreds;
    for (const auto& b : fn.blocks)
        if (b.term.kind == TermKind::Jump && b.term.target != 0)
            ++jumpPreds[b.term.target];

    std::vector<StateDispatch> dispatchers;
    for (int i = 0; i < n && dispatchers.size() < kMaxDispatchers; ++i) {
        const BasicBlock& b = fn.blocks[i];
        // Dispatcher blocks must be statement-free: the rewrite skips them,
        // so any side effect or state-register write inside would be lost.
        if (b.term.kind == TermKind::CondJump && b.stmts.empty()) {
            StateDispatch d;
            if (buildCompareDispatch(fn, blockAt, b, d, arch) &&
                d.reg != kNoReg && !d.arms.empty() && jumpPreds.count(d.head))
                dispatchers.push_back(std::move(d));
        } else if (b.term.kind == TermKind::IndirectJump && b.term.isSwitch &&
                   b.stmts.empty() && jumpPreds.count(b.start)) {
            StateDispatch d;
            if (buildSwitchDispatch(b, d, arch))
                dispatchers.push_back(std::move(d));
        }
    }
    if (dispatchers.empty()) return false;

    const std::unordered_map<uint32_t, uint32_t> emptyEnv;
    bool changed = false;
    for (auto& p : fn.blocks) {
        if (p.term.kind != TermKind::Jump || p.term.target == 0) continue;
        const StateDispatch* disp = nullptr;
        for (const auto& d : dispatchers) {
            if (d.head == p.term.target) { disp = &d; break; }
        }
        if (!disp) continue;

        // Last definition of the state register in P must be a constant.
        int defIdx = -1;
        for (int i = 0; i < static_cast<int>(p.stmts.size()); ++i) {
            const Stmt& s = p.stmts[i];
            if (s.kind == StmtKind::Assign && s.dst == disp->reg) defIdx = i;
        }
        if (defIdx < 0) continue;
        // evalConst models 32-bit wrap semantics exactly, so it is only a
        // valid proof on 32-bit targets. On 64-bit targets the state
        // write must be a bare Imm so the full 64-bit pattern is known.
        uint64_t key = 0;
        if (wordBits(arch) > 32) {
            const ExprPtr& v = p.stmts[defIdx].value;
            if (!v || v->kind != Expr::Kind::Imm) continue;
            key = normStateKey(v->imm, arch);
        } else {
            uint32_t value = 0;
            if (!evalConst(p.stmts[defIdx].value, emptyEnv, value, arch))
                continue;
            key = value;
        }
        // No statement after the def may clobber the register (calls and
        // syscalls redefine caller-saved regs; Assign dst==reg cannot occur
        // after defIdx by construction).
        bool clobbered = false;
        for (int i = defIdx + 1; i < static_cast<int>(p.stmts.size()) && !clobbered; ++i) {
            std::unordered_set<uint32_t> defs;
            collectStmtDefs(p.stmts[i], defs, arch);
            clobbered = defs.count(disp->reg) != 0;
        }
        if (clobbered) continue;

        // Route the proven state value exactly as the dispatcher would.
        const auto ait = disp->arms.find(key);
        const Addr target = ait != disp->arms.end() ? ait->second : disp->def;
        if (target == 0 || target == p.term.target) continue;
        const auto tit = blockAt.find(target);
        if (tit == blockAt.end()) continue;

        p.term.target = target;
        p.succ.clear();
        p.succ.push_back(fn.blocks[tit->second].id);
        changed = true;
    }
    return changed;
}

}  // namespace dc
