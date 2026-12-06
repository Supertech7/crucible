#include "passes_internal.hpp"
#include "dc/perf.hpp"

namespace dc {
using namespace detail;


// Cross-statement/subexpression CSE: pure subexpressions (cost >= 3)
// occurring in at least two value positions function-wide are replaced by
// the register that most recently defined them, provided availability
// (every path agrees on the same bound register, with redefinition and
// call/syscall clobbers killing bindings) reaches the use. Complements the
// intra-statement pass, which only extracts duplicates within one
// statement's forest.
void eliminateCrossBlockCse(Function& fn, const ArchInfo& arch) {
    PERF_SCOPE(dc::perf::xblockCse);
    const std::vector<ExprPtr> cand = xcseCandidates(fn, arch);
    if (cand.empty()) return;
    const int n = static_cast<int>(fn.blocks.size());
    const int c = static_cast<int>(cand.size());

    std::vector<std::unordered_set<uint32_t>> reads(c);
    for (int i = 0; i < c; ++i) {
        std::unordered_set<uint32_t> rs;
        collectReads(cand[i], rs);
        reads[i] = std::move(rs);
    }

    // succ holds block ids; map them to vector positions.
    std::unordered_map<int, int> idToIdx;
    for (int i = 0; i < n; ++i) idToIdx[fn.blocks[i].id] = i;
    std::vector<std::vector<int>> preds(n);
    for (int i = 0; i < n; ++i)
        for (int s : fn.blocks[i].succ) {
            auto it = idToIdx.find(s);
            if (it != idToIdx.end()) preds[it->second].push_back(i);
        }

    const XcseAvail empty(c, -1);
    std::vector<XcseAvail> in(n, empty), out(n, empty);
    bool changed = true;
    for (int iter = 0; iter < 32 && changed; ++iter) {
        changed = false;
        for (int b = 0; b < n; ++b) {
            XcseAvail bin(c, -1);
            if (b != fn.entry && !preds[b].empty()) {
                bin = out[preds[b][0]];
                for (size_t p = 1; p < preds[b].size(); ++p) {
                    const XcseAvail& o = out[preds[b][p]];
                    for (int i = 0; i < c; ++i)
                        if (bin[i] != o[i]) bin[i] = -1;
                }
            }
            XcseAvail bout = xcseTransfer(fn.blocks[b], bin, cand, reads, arch);
            if (bin != in[b] || bout != out[b]) {
                in[b] = std::move(bin);
                out[b] = std::move(bout);
                changed = true;
            }
        }
    }

    // If the fixpoint did not converge within the iteration cap, in[]/out[]
    // may hold stale bindings that no longer reflect all-paths agreement —
    // rewriting with them could substitute a register that does not hold
    // the candidate value on every path. Bail out conservatively.
    if (changed) return;

    // Rewrite pass: replay availability per block, substituting bound
    // registers for candidate subexpressions in value positions.
    for (int b = 0; b < n; ++b) {
        BasicBlock& block = fn.blocks[b];
        XcseAvail avail = in[b];
        for (auto& stmt : block.stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign: {
                    ExprPtr orig = stmt.value;
                    stmt.value = xcseRewrite(stmt.value, avail, cand);
                    xcseStep(stmt, orig, avail, cand, reads, arch);
                    break;
                }
                case StmtKind::Store:
                    stmt.value = xcseRewrite(stmt.value, avail, cand);
                    stmt.mask = xcseRewrite(stmt.mask, avail, cand);
                    break;
                case StmtKind::Call:
                    stmt.cond = xcseRewrite(stmt.cond, avail, cand);
                    for (auto& arg : stmt.args) arg = xcseRewrite(arg, avail, cand);
                    xcseStep(stmt, nullptr, avail, cand, reads, arch);
                    break;
                case StmtKind::Syscall:
                    xcseStep(stmt, nullptr, avail, cand, reads, arch);
                    break;
                default:
                    break;
            }
        }
        if (block.term.cond) block.term.cond = xcseRewrite(block.term.cond, avail, cand);
        if (block.term.retVal) block.term.retVal = xcseRewrite(block.term.retVal, avail, cand);
    }
}


// Intra-statement common-subexpression elimination: repeated pure
// subexpressions (cost >= 3, at least two occurrences) inside a single
// statement's value positions are extracted into tmp_N temporaries emitted
// immediately before it. Load/store addresses, call callees, and
// terminator targets are deliberately untouched. Run as the last IR
// transform, right before emission.
void eliminateCommonSubexprs(Function& fn, const ArchInfo& arch) {
    PERF_SCOPE(dc::perf::cse);
    // Start above any tmp_N temporaries already present (e.g. ones planted
    // by inlineTrivialCallees) — the 0x1000+ range is shared and unscanned.
    uint32_t nextTemp = nextFreeTmpReg(fn, arch);
    for (auto& block : fn.blocks) {
        std::vector<Stmt> out;
        out.reserve(block.stmts.size());
        for (auto& stmt : block.stmts) {
            std::vector<Stmt> temps;
            std::vector<ExprPtr> forest;
            switch (stmt.kind) {
                case StmtKind::Assign:
                    forest.push_back(stmt.value);
                    break;
                case StmtKind::Store:
                    forest.push_back(stmt.value);  // addr keeps its shape
                    break;
                case StmtKind::Call:
                    forest = stmt.args;
                    break;
                case StmtKind::Syscall:
                    break;
            }
            if (!forest.empty()) {
                cseForest(forest, temps, nextTemp, arch);
                switch (stmt.kind) {
                    case StmtKind::Assign:
                        stmt.value = forest[0];
                        break;
                    case StmtKind::Store:
                        stmt.value = forest[0];
                        break;
                    case StmtKind::Call:
                        stmt.args = forest;
                        break;
                    default:
                        break;
                }
            }
            // The call condition is a value position too — CSE its
            // subexpressions with temps emitted before the statement.
            if (stmt.kind == StmtKind::Call && stmt.cond) {
                std::vector<ExprPtr> cf{stmt.cond};
                cseForest(cf, temps, nextTemp, arch);
                stmt.cond = cf[0];
            }
            for (auto& t : temps) out.push_back(std::move(t));
            out.push_back(std::move(stmt));
        }
        // The terminator condition is a value position too; its temps go
        // at the end of the block, still before the branch.
        std::vector<Stmt> termTemps;
        if (block.term.retVal) {
            std::vector<ExprPtr> forest{block.term.retVal};
            cseForest(forest, termTemps, nextTemp, arch);
            block.term.retVal = forest[0];
        }
        if (block.term.cond) {
            std::vector<ExprPtr> forest{block.term.cond};
            cseForest(forest, termTemps, nextTemp, arch);
            block.term.cond = forest[0];
        }
        for (auto& t : termTemps) out.push_back(std::move(t));
        block.stmts = std::move(out);
    }
}

}  // namespace dc
