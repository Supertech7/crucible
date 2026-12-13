// BSim-lite tests (Phase 6 WS2 first slice): feature extraction from
// lifted Function/BasicBlock IR (normalized disasm tokens, call
// targets, string refs), exact-hash matching, anchor-seeded LCS
// scoring, direction classification, ordering invariance, cross-arch
// rejection, and empty-input handling. Self-contained — normalization
// runs on hand-written disassembly text, no backend or ELF fixture
// needed. See CMakeLists.txt EOF block.

#include "dc/bsim.hpp"
#include "dc/bsim_index.hpp"

#include "dc/ir.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

namespace {

int failures = 0;

#define CHECK(condition, ...)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,           \
                         __LINE__, #condition);                                   \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

using dc::ArchId;
using dc::FuncFeature;
using dc::Match;
using dc::MatchDirection;

// ------------------------------------------------------------------
// Helpers: build lifted Functions with hand-written disassembly.
// ------------------------------------------------------------------

dc::Function makeFn(const char* name, uint64_t addr,
                    std::vector<std::string> insns) {
    dc::Function fn;
    fn.name = name;
    fn.address = addr;
    fn.size = insns.size() * 4;
    dc::BasicBlock bb;
    bb.id = 0;
    bb.start = addr;
    bb.end = addr + fn.size;
    bb.disasm = std::move(insns);
    fn.blocks.push_back(std::move(bb));
    return fn;
}

// A 10-instruction "leaf-ish" body: prologue, load/op/store work,
// epilogue, ret. Register/immediate spellings vary between variants —
// normalization masks them to identical shape tokens.
std::vector<std::string> bodyA() {
    return {
        "addi sp, sp, -16",   "sw ra, 12(sp)",   "lw a0, 0(a0)",
        "add a0, a0, a1",     "mul a0, a0, a2",  "sub a1, a1, a3",
        "sw a0, 4(a1)",       "lw ra, 12(sp)",   "addi sp, sp, 16",
        "ret",
    };
}

// Same logic, different register spellings only (immediates kept
// identical so the immediate-bucket codes match too) -> identical
// normalized tokens.
std::vector<std::string> bodyB() {
    return {
        "addi sp, sp, -16",   "sw t0, 12(sp)",    "lw a2, 0(a2)",
        "add a2, a2, a3",     "mul a2, a2, a4",   "sub a5, a5, a6",
        "sw a2, 4(a5)",       "lw t0, 12(sp)",    "addi sp, sp, 16",
        "ret",
    };
}

// Mostly the same stream with the last two instructions replaced —
// an LCS (non-exact) match candidate.
std::vector<std::string> bodyMutant() {
    std::vector<std::string> v = bodyA();
    v[8] = "lw s0, 8(sp)";
    v[9] = "jalr zero, 0(ra)";
    return v;
}

// Completely different logic: FP-heavy arithmetic + different control.
std::vector<std::string> bodyOther() {
    return {
        "flw fa0, 0(a0)",   "fmul.s fa0, fa0, fa1",
        "fadd.s fa0, fa0, fa2", "fsw fa0, 0(a1)",
        "lw a0, 0(a1)",     "bne a0, a2, 0x2040",
        "addi a0, a0, 1",   "jal ra, 0x3000",
        "ret",             "nop",
    };
}

// First four instructions identical to bodyA (shared 3-token anchor
// windows), then an unrelated logic tail: LCS = 4 of 10 -> Dice 0.4,
// below the default minScore of 0.5. Surfaces only as a miss. The tail
// deliberately shares no token run with bodyOther (qc must stay
// completely unanchored).
std::vector<std::string> bodyHalf() {
    const std::vector<std::string> base = bodyA();
    std::vector<std::string> v(base.begin(), base.begin() + 4);
    v.insert(v.end(),
             {"slli a0, a0, 3", "srli a1, a1, 5",
              "and a0, a0, a1", "or a2, a2, a3",
              "xor a3, a3, a4", "sltu a4, a4, a5"});
    return v;
}

FuncFeature featOf(const dc::Function& fn, ArchId arch = ArchId::RV32,
                   const dc::BsimExtractOptions& opt = {}) {
    return dc::featureFromFunction(fn, arch, opt);
}

const Match* findMatch(const std::vector<Match>& ms, size_t q,
                       size_t c) {
    for (const Match& m : ms)
        if (m.queryIndex == q && m.candidateIndex == c) return &m;
    return nullptr;
}

// ------------------------------------------------------------------
// Feature extraction
// ------------------------------------------------------------------
void testFeatureExtraction() {
    dc::Function fn = makeFn("extract_me", 0x4000, bodyA());

    // Add a direct call stmt + a store through a discovered string.
    dc::Stmt call = dc::Stmt::makeCall(dc::Expr::makeImm(0x9000), {});
    call.insnAddr = 0x4010;
    dc::Stmt st = dc::Stmt::makeStore(dc::Expr::makeImm(0x5000),
                                      dc::Expr::makeImm(7), 4);
    st.insnAddr = 0x4020;
    fn.blocks[0].stmts.push_back(call);
    fn.blocks[0].stmts.push_back(st);

    dc::BsimStrings strs = {{0x5000, "hello world"}};
    dc::BsimExtractOptions opt;
    opt.strings = &strs;
    FuncFeature f = featOf(fn, ArchId::RV32, opt);

    CHECK(f.name == "extract_me");
    CHECK(f.arch == ArchId::RV32);
    CHECK(f.insnCount == 10);
    CHECK(f.tokens.size() == 10);
    CHECK(!f.tokens.empty());
    CHECK(f.tokens[0] == "addi|r32,r32,-is");
    CHECK(f.tokens[9] == "ret");
    CHECK(f.sizeBytes == 40);
    CHECK(f.exactHash != 0);

    CHECK(f.callTargets.size() == 1);
    CHECK(f.callTargets[0] == 0x9000);
    CHECK(f.stringRefs.size() == 1);
    CHECK(f.stringRefs[0] == 0x5000);

    // Without the string table, stringRefs stays empty but callTargets
    // are still harvested.
    FuncFeature f2 = featOf(fn);
    CHECK(f2.stringRefs.empty());
    CHECK(f2.callTargets.size() == 1);
}

// Identical token streams (different names/addresses/register
// spellings) must share the exact hash and match at score 1.0.
void testIdenticalAndRenamed() {
    dc::Function a = makeFn("func_a", 0x1000, bodyA());
    dc::Function b = makeFn("func_b", 0x8000, bodyB());  // same shapes

    FuncFeature fa = featOf(a);
    FuncFeature fb = featOf(b);
    CHECK(fa.tokens == fb.tokens);
    CHECK(fa.exactHash == fb.exactHash);
    CHECK(fa.name != fb.name);

    auto ms = dc::matchFunctions({fa}, {fb});
    CHECK(ms.size() == 1);
    if (ms.empty()) return;
    CHECK(ms[0].score == 1.0);
    CHECK(ms[0].exact);
    CHECK(ms[0].direction == MatchDirection::kBoth);
    CHECK(ms[0].recall == 1.0);
    CHECK(ms[0].coverage == 1.0);
}

// A near-copy with a mutated tail scores high via LCS but is NOT exact.
void testMutationScoresHigh() {
    FuncFeature q = featOf(makeFn("q", 0x1000, bodyA()));
    FuncFeature c = featOf(makeFn("c", 0x2000, bodyMutant()));
    auto ms = dc::matchFunctions({q}, {c});
    CHECK(ms.size() == 1);
    if (ms.empty()) return;
    CHECK(!ms[0].exact);
    CHECK(ms[0].score > 0.7);
    CHECK(ms[0].score < 1.0);
    CHECK(ms[0].direction == MatchDirection::kBoth);
}

// Disjoint logic must not match (score floor filters it out).
void testDifferentLogicLow() {
    FuncFeature q = featOf(makeFn("q", 0x1000, bodyA()));
    FuncFeature c = featOf(makeFn("c", 0x2000, bodyOther()));
    auto ms = dc::matchFunctions({q}, {c});
    for (const Match& m : ms)
        CHECK(m.score < 0.5);
    // With default minScore=0.5 there should be no match at all.
    CHECK(ms.empty());
}

// matchFunctions is symmetric in pairing: reordering inputs permutes
// indices but preserves the (query-name -> candidate-name, score) set.
void testOrderingInvariance() {
    FuncFeature a = featOf(makeFn("alpha", 0x1000, bodyA()));
    FuncFeature b = featOf(makeFn("beta", 0x2000, bodyMutant()));
    FuncFeature c = featOf(makeFn("gamma", 0x3000, bodyB()));
    FuncFeature d = featOf(makeFn("delta", 0x4000, bodyOther()));

    std::vector<FuncFeature> qs1 = {a, b};
    std::vector<FuncFeature> cs1 = {c, d};
    std::vector<FuncFeature> qs2 = {b, a};
    std::vector<FuncFeature> cs2 = {d, c};

    auto m1 = dc::matchFunctions(qs1, cs1);
    auto m2 = dc::matchFunctions(qs2, cs2);

    auto key = [](const std::vector<FuncFeature>& qs,
                  const std::vector<FuncFeature>& cs, const Match& m) {
        return std::make_pair(qs[m.queryIndex].name,
                              cs[m.candidateIndex].name);
    };
    std::vector<std::pair<std::string, std::string>> s1, s2;
    for (const Match& m : m1) s1.push_back(key(qs1, cs1, m));
    for (const Match& m : m2) s2.push_back(key(qs2, cs2, m));
    std::sort(s1.begin(), s1.end());
    std::sort(s2.begin(), s2.end());
    CHECK(s1 == s2);
    CHECK(!s1.empty());
    // alpha/beta both resemble gamma (same shapes); delta is unrelated.
    for (const auto& [qn, cn] : s1) CHECK(cn == "gamma");
}

void testEmptyInputs() {
    FuncFeature f = featOf(makeFn("f", 0x1000, bodyA()));
    CHECK(dc::matchFunctions({}, {}).empty());
    CHECK(dc::matchFunctions({f}, {}).empty());
    CHECK(dc::matchFunctions({}, {f}).empty());
    // Features with no disassembly produce no tokens and never match.
    dc::Function emptyFn;
    emptyFn.name = "empty";
    FuncFeature ef = featOf(emptyFn);
    CHECK(ef.tokens.empty());
    CHECK(dc::matchFunctions({ef}, {f}).empty());
    CHECK(dc::matchFunctions({f}, {ef}).empty());
}

// Containment direction: a 6-insn prefix of a 14-insn function gives
// recall=1.0, coverage<0.5 -> kForward; swapped -> kReverse.
void testDirection() {
    const std::vector<std::string> base = bodyA();
    std::vector<std::string> prefix(base.begin(), base.begin() + 6);
    std::vector<std::string> longBody = prefix;
    longBody.insert(longBody.end(),
                    {"flw fa0, 0(a0)", "fmul.s fa0, fa0, fa1",
                     "fadd.s fa0, fa0, fa2", "fsw fa0, 8(a1)",
                     "lw a0, 4(a1)", "bne a0, a2, 0x2050",
                     "addi a0, a0, 3", "jal ra, 0x3100"});
    FuncFeature q = featOf(makeFn("short", 0x1000, prefix));
    FuncFeature c = featOf(makeFn("long", 0x2000, longBody));

    auto fwd = dc::matchFunctions({q}, {c});
    CHECK(fwd.size() == 1);
    if (!fwd.empty()) {
        CHECK(fwd[0].direction == MatchDirection::kForward);
        CHECK(fwd[0].recall == 1.0);
        CHECK(fwd[0].coverage < 0.5);
        CHECK(fwd[0].score > 0.5);
    }
    auto rev = dc::matchFunctions({c}, {q});
    CHECK(rev.size() == 1);
    if (!rev.empty())
        CHECK(rev[0].direction == MatchDirection::kReverse);
}

// Cross-arch pairs never match even with identical token text.
void testCrossArch() {
    FuncFeature q = featOf(makeFn("q", 0x1000, bodyA()), ArchId::RV32);
    FuncFeature c = featOf(makeFn("c", 0x2000, bodyA()), ArchId::X64);
    CHECK(dc::matchFunctions({q}, {c}).empty());
}

// minTokens floor: a 2-insn non-identical pair is filtered; identical
// 2-insn streams still match via the exact-hash bypass.
void testMinTokens() {
    std::vector<std::string> two = {"add a0, a1, a2", "ret"};
    std::vector<std::string> twoMut = {"sub a0, a1, a2", "ret"};
    FuncFeature q = featOf(makeFn("q", 0x1000, two));
    FuncFeature same = featOf(makeFn("s", 0x2000, two));
    FuncFeature diff = featOf(makeFn("d", 0x3000, twoMut));

    auto ms = dc::matchFunctions({q}, {same, diff});
    CHECK(ms.size() == 1);
    if (!ms.empty()) CHECK(ms[0].candidateIndex == 0 && ms[0].exact);

    // With the token floor lowered AND 1-token anchors, the differing
    // pair verifies via the shared "ret" token: lcs=1, dice=0.5.
    dc::BsimMatchOptions opt;
    opt.minTokens = 1;
    opt.anchorLen = 1;
    auto ms2 = dc::matchFunctions({q}, {diff}, opt);
    CHECK(ms2.size() == 1);
    if (!ms2.empty()) {
        CHECK(!ms2[0].exact);
        CHECK(ms2[0].score >= 0.5);
    }
}

// summarizeMatches aggregates coverage: distinct matched query/candidate
// indices, exact count, best/mean score, and the 0.1-wide histogram.
void testMatchStats() {
    FuncFeature a = featOf(makeFn("alpha", 0x1000, bodyA()));
    FuncFeature b = featOf(makeFn("beta", 0x2000, bodyMutant()));
    FuncFeature c = featOf(makeFn("gamma", 0x3000, bodyB()));
    FuncFeature d = featOf(makeFn("delta", 0x4000, bodyOther()));

    std::vector<FuncFeature> qs = {a, b, d};
    std::vector<FuncFeature> cs = {c};
    auto ms = dc::matchFunctions(qs, cs);
    dc::MatchStats st = dc::summarizeMatches(qs, cs, ms);

    CHECK(st.queries == 3);
    CHECK(st.candidates == 1);
    CHECK(st.matchCount == ms.size());
    CHECK(!ms.empty());
    // alpha and beta both share gamma's token stream shapes; delta
    // (bodyOther) never matches.
    CHECK(st.matchedQueries == 2);
    CHECK(st.queries - st.matchedQueries == 1);
    CHECK(st.matchedCandidates == 1);
    CHECK(st.candidates - st.matchedCandidates == 0);
    // alpha's tokens equal gamma's -> one exact match at score 1.0.
    CHECK(st.exactCount >= 1);
    CHECK(st.bestScore == 1.0);
    CHECK(st.meanScore > 0.0 && st.meanScore <= 1.0);
    size_t histSum = 0;
    for (size_t n : st.histogram) histSum += n;
    CHECK(histSum == ms.size());
    CHECK(st.histogram[9] >= 1);  // the score-1.0 exact match

    // Coverage fractions + direction breakdown.
    CHECK(st.queryCoverage == 2.0 / 3.0);
    CHECK(st.candidateCoverage == 1.0);
    size_t dirSum = 0;
    for (size_t n : st.directionCount) dirSum += n;
    CHECK(dirSum == ms.size());
    CHECK(st.directionCount[static_cast<size_t>(MatchDirection::kBoth)] +
              st.directionCount[static_cast<size_t>(MatchDirection::kForward)] +
              st.directionCount[static_cast<size_t>(MatchDirection::kReverse)] ==
          ms.size());

    // Empty inputs: coverage fractions stay 0 (no div-by-zero).
    dc::MatchStats empty = dc::summarizeMatches({}, {}, {});
    CHECK(empty.queryCoverage == 0.0 && empty.candidateCoverage == 0.0);
    for (size_t n : empty.directionCount) CHECK(n == 0);
    CHECK(empty.queries == 0 && empty.candidates == 0);
    CHECK(empty.matchCount == 0 && empty.matchedQueries == 0);
    CHECK(empty.matchedCandidates == 0 && empty.exactCount == 0);
    CHECK(empty.bestScore == 0.0 && empty.meanScore == 0.0);
    for (size_t n : empty.histogram) CHECK(n == 0);
}

// Closest-miss collection: below-threshold anchor-verified pairs are
// reported per query (best score wins), sorted score-desc, and never
// collide with emitted matches.
void testMisses() {
    FuncFeature qa = featOf(makeFn("qa", 0x1000, bodyA()));
    FuncFeature qb = featOf(makeFn("qb", 0x2000, bodyHalf()));
    FuncFeature qc = featOf(makeFn("qc", 0x3000, bodyOther()));
    FuncFeature ca = featOf(makeFn("ca", 0x4000, bodyA()));
    FuncFeature cb = featOf(makeFn("cb", 0x5000, bodyHalf()));

    std::vector<FuncFeature> qs = {qa, qb, qc};
    std::vector<FuncFeature> cs = {ca, cb};
    std::vector<Match> misses;
    auto ms = dc::matchFunctions(qs, cs, {}, &misses);

    // Matches: qa<->ca and qb<->cb are exact 1.0 pairs.
    CHECK(ms.size() == 2);
    for (const Match& m : ms) CHECK(m.exact && m.score == 1.0);

    // Misses: qa->cb and qb->ca both score ~0.4 (shared prefix, Dice
    // below minScore). qc (bodyOther) shares no 3-token window with
    // either candidate, so it yields no miss entry.
    CHECK(misses.size() == 2);
    for (const Match& m : misses) {
        CHECK(!m.exact);
        CHECK(m.score < 0.5);
        CHECK(m.score > 0.3);
    }
    // Sorted by score desc; both misses have equal scores so order is
    // by queryIndex.
    CHECK(misses[0].queryIndex == 0 && misses[0].candidateIndex == 1);
    CHECK(misses[1].queryIndex == 1 && misses[1].candidateIndex == 0);

    // A query whose ONLY candidate is an exact match produces no miss.
    std::vector<Match> none;
    dc::matchFunctions({qa}, {ca}, {}, &none);
    CHECK(none.empty());

    // Omitting the out-param keeps the old call shape working.
    CHECK(dc::matchFunctions(qs, cs).size() == 2);
}

// maxResults caps output; score-desc ordering is deterministic.
void testCaps() {
    FuncFeature q = featOf(makeFn("q", 0x1000, bodyA()));
    std::vector<FuncFeature> cs;
    for (int i = 0; i < 8; ++i)
        cs.push_back(featOf(makeFn(("c" + std::to_string(i)).c_str(),
                                   0x2000 + i * 0x100, bodyB())));
    dc::BsimMatchOptions opt;
    opt.maxResults = 3;
    auto ms = dc::matchFunctions({q}, cs, opt);
    CHECK(ms.size() == 3);
    for (size_t i = 1; i < ms.size(); ++i)
        CHECK(ms[i - 1].score >= ms[i].score);
}

// BsimIndex: MinHash/LSH top-K retrieval over FuncFeature-derived
// feature sets — identical streams score 1.0, mutants outrank unrelated
// bodies, remove() drops entries, and queries are deterministic.
void testBsimIndex() {
    dc::BsimIndex idx;
    idx.insertFunc(10, featOf(makeFn("alpha", 0x1000, bodyA())));
    idx.insertFunc(20, featOf(makeFn("beta", 0x2000, bodyB())));   // same tokens
    idx.insertFunc(30, featOf(makeFn("gamma", 0x3000, bodyMutant())));
    idx.insertFunc(40, featOf(makeFn("delta", 0x4000, bodyOther())));
    CHECK(idx.size() == 4);

    // Query with a feature set that was never inserted (same shapes).
    // LSH recall is probabilistic for non-identical sets, but identical
    // feature sets share every band key, so the two identical-token
    // entries are guaranteed candidates at score 1.0.
    FuncFeature q = featOf(makeFn("query", 0x9000, bodyA()));
    auto hits = idx.queryFunc(q, 4);
    CHECK(hits.size() >= 2);
    if (hits.size() < 2) return;
    CHECK(hits[0].score == 1.0);
    CHECK(hits[0].id == 10);
    CHECK(hits[1].score == 1.0);
    CHECK(hits[1].id == 20);
    // Any further hits are score-ordered; the unrelated body can only
    // appear with a low score.
    for (size_t i = 2; i < hits.size(); ++i) {
        CHECK(hits[i - 1].score >= hits[i].score);
        if (hits[i].id == 40) CHECK(hits[i].score < 0.6);
    }

    // Sorted by (score desc, id asc) and deterministic across calls.
    for (size_t i = 1; i < hits.size(); ++i) {
        CHECK(hits[i - 1].score > hits[i].score ||
              (hits[i - 1].score == hits[i].score &&
               hits[i - 1].id < hits[i].id));
    }
    auto again = idx.queryFunc(q, 4);
    CHECK(again.size() == hits.size());
    for (size_t i = 0; i < hits.size(); ++i) {
        CHECK(again[i].id == hits[i].id);
        CHECK(again[i].score == hits[i].score);
    }

    // remove() drops the entry from future queries.
    CHECK(idx.remove(20));
    CHECK(idx.size() == 3);
    auto after = idx.queryFunc(q, 4);
    for (const dc::BsimHit& h : after) CHECK(h.id != 20);
    CHECK(!idx.remove(999));

    // Empty inputs never produce hits.
    CHECK(idx.query({}, 4).empty());
    dc::Function emptyFn;
    emptyFn.name = "empty";
    CHECK(idx.queryFunc(featOf(emptyFn), 4).empty());
}

// scoreFunctionPair: the pairwise verification half of index-driven
// matching — identical streams score exact 1.0, mutants score high
// non-exact, cross-arch/below-floor pairs are rejected, and sub-floor
// scores are still returned for closest-miss reporting.
void testScoreFunctionPair() {
    FuncFeature qa = featOf(makeFn("qa", 0x1000, bodyA()));
    FuncFeature qb = featOf(makeFn("qb", 0x2000, bodyB()));    // same tokens
    FuncFeature qc = featOf(makeFn("qc", 0x3000, bodyMutant()));
    FuncFeature qd = featOf(makeFn("qd", 0x4000, bodyOther()));
    FuncFeature qx = featOf(makeFn("qx", 0x5000, bodyA()), ArchId::X64);

    dc::BsimMatchOptions opt;  // defaults: minScore 0.5, minTokens 3
    dc::Match m;

    CHECK(dc::scoreFunctionPair(qa, qb, opt, m));
    CHECK(m.exact);
    CHECK(m.score == 1.0 && m.recall == 1.0 && m.coverage == 1.0);
    CHECK(m.direction == MatchDirection::kBoth);

    CHECK(dc::scoreFunctionPair(qa, qc, opt, m));
    CHECK(!m.exact);
    CHECK(m.score > 0.7 && m.score < 1.0);

    // Unrelated logic: either incomparable (lcs 0) or far below floor.
    if (dc::scoreFunctionPair(qa, qd, opt, m)) CHECK(m.score < 0.5);

    // Cross-arch pairs are never comparable.
    CHECK(!dc::scoreFunctionPair(qa, qx, opt, m));

    // minTokens floor blocks short non-identical pairs (exact bypasses).
    FuncFeature two = featOf(makeFn("two", 0x6000, {"add a0, a1, a2", "ret"}));
    FuncFeature twoMut =
        featOf(makeFn("twom", 0x7000, {"sub a0, a1, a2", "ret"}));
    CHECK(!dc::scoreFunctionPair(two, twoMut, opt, m));

    // A lowered floor lets the same pair score (and stay sub-1.0).
    dc::BsimMatchOptions loose;
    loose.minTokens = 1;
    loose.anchorLen = 1;
    CHECK(dc::scoreFunctionPair(two, twoMut, loose, m));
    CHECK(!m.exact && m.score < 1.0);
}

}  // namespace

int main() {
    testFeatureExtraction();
    testIdenticalAndRenamed();
    testMutationScoresHigh();
    testDifferentLogicLow();
    testOrderingInvariance();
    testEmptyInputs();
    testDirection();
    testCrossArch();
    testMinTokens();
    testMatchStats();
    testMisses();
    testCaps();
    testBsimIndex();
    testScoreFunctionPair();

    if (failures == 0) {
        std::printf("bsim tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "bsim tests: %d check(s) failed\n", failures);
    return 1;
}
