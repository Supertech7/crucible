// Binary similarity / function matching — "BSim-lite" (BUILD_PLAN
// Phase 6 first slice, WS2). See include/dc/bsim.hpp for the design
// contract. Feature extraction normalizes each block's formatted
// disassembly through sig.hpp's PUBLIC normalizeInsnText() (immediates
// and addresses are masked to shape buckets there); matching is an
// exact-hash pre-pass plus anchor-seeded LCS verification — the same
// algorithmic shape as sig.cpp's signature matcher, reimplemented
// here over whole-function feature vectors so the two slices stay
// independent.

#include "dc/bsim.hpp"

#include "dc/ir.hpp"  // Function/BasicBlock/Stmt/Expr/Terminator
#include "dc/sig.hpp" // normalizeInsnText (public API)

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace dc {
namespace {

// FNV-1a 64 — same constants as sig.cpp's corpus hashing (kept local so
// this module does not depend on sig.cpp internals).
uint64_t fnv1a64(const void* data, size_t len, uint64_t h) {
    const auto* p = static_cast<const uint8_t*>(data);
    for (size_t i = 0; i < len; ++i) {
        h ^= p[i];
        h *= 1099511628211ull;
    }
    return h;
}
uint64_t fnv1a64(std::string_view s, uint64_t h) {
    return fnv1a64(s.data(), s.size(), h);
}

// Hash of one anchor window: window length byte + each token hash, so
// keys for different window lengths can never collide.
uint64_t hashWindow(const uint64_t* toks, size_t n) {
    uint64_t h = 1469598103934665603ull;
    h ^= static_cast<uint8_t>(n);
    h *= 1099511628211ull;
    for (size_t i = 0; i < n; ++i) {
        const uint8_t* p = reinterpret_cast<const uint8_t*>(&toks[i]);
        for (size_t b = 0; b < sizeof(uint64_t); ++b) {
            h ^= p[b];
            h *= 1099511628211ull;
        }
    }
    return h;
}

uint64_t hashToken(std::string_view tok) {
    return fnv1a64(tok, 1469598103934665603ull);
}

// Exact-stream hash: FNV-1a chained over every token's bytes plus a
// separator, so ["ab","c"] and ["a","bc"] cannot collide.
uint64_t exactStreamHash(const std::vector<std::string>& tokens) {
    uint64_t h = 1469598103934665603ull;
    for (const std::string& t : tokens) {
        h = fnv1a64(t, h);
        h ^= 0xffu;
        h *= 1099511628211ull;
    }
    return h;
}

// LCS length over u64 token hashes. Two rolling rows; O(n*m) time,
// O(m) space. Inputs are capped by the caller.
size_t lcsLen(const std::vector<uint64_t>& a, const std::vector<uint64_t>& b) {
    if (a.empty() || b.empty()) return 0;
    const std::vector<uint64_t>& x = a.size() <= b.size() ? a : b;
    const std::vector<uint64_t>& y = a.size() <= b.size() ? b : a;
    std::vector<uint32_t> prev(y.size() + 1, 0), cur(y.size() + 1, 0);
    for (size_t i = 1; i <= x.size(); ++i) {
        for (size_t j = 1; j <= y.size(); ++j) {
            if (x[i - 1] == y[j - 1])
                cur[j] = prev[j - 1] + 1;
            else
                cur[j] = std::max(prev[j], cur[j - 1]);
        }
        std::swap(prev, cur);
    }
    return prev[y.size()];
}

void pushUnique(std::vector<Addr>& v, Addr a) {
    if (a == 0) return;
    if (std::find(v.begin(), v.end(), a) == v.end()) v.push_back(a);
}

// Recursively collect every Imm leaf address in `e` that is a plausible
// absolute reference (>= 0x1000 — small constants are immediates, not
// pointers). Used for string-ref harvesting; call targets are handled
// separately from the Call stmt's callee.
void collectRefImms(const ExprPtr& e, std::vector<Addr>& out) {
    if (!e) return;
    if (e->kind == Expr::Kind::Imm) {
        const int64_t v = e->imm;
        if (v >= 0x1000 && v <= INT64_MAX)
            pushUnique(out, static_cast<Addr>(v));
        return;
    }
    collectRefImms(e->lhs, out);
    collectRefImms(e->rhs, out);
    collectRefImms(e->selElse, out);
    for (const ExprPtr& a : e->args) collectRefImms(a, out);
}

MatchDirection classifyDirection(double recall, double coverage,
                                 double minScore) {
    const bool r = recall >= minScore;
    const bool c = coverage >= minScore;
    if (r && !c) return MatchDirection::kForward;
    if (c && !r) return MatchDirection::kReverse;
    return MatchDirection::kBoth;
}

struct Prepared {
    const FuncFeature* f = nullptr;
    size_t index = 0;
    std::vector<uint64_t> toks;   // capped token hashes
    size_t effLen = 0;            // toks.size()
};

}  // namespace

// ---------------------------------------------------------------------------
// Feature extraction
// ---------------------------------------------------------------------------

FuncFeature featureFromFunction(const Function& fn, ArchId arch,
                                const BsimExtractOptions& opt) {
    FuncFeature feat;
    feat.name = fn.name;
    feat.arch = arch;
    feat.sizeBytes = static_cast<size_t>(fn.size);

    // String table lookup: sorted unique addresses for binary search.
    std::vector<Addr> strAddrs;
    if (opt.strings) {
        strAddrs.reserve(opt.strings->size());
        for (const auto& [addr, text] : *opt.strings) {
            (void)text;
            if (addr != 0) strAddrs.push_back(addr);
        }
        std::sort(strAddrs.begin(), strAddrs.end());
        strAddrs.erase(std::unique(strAddrs.begin(), strAddrs.end()),
                       strAddrs.end());
    }
    auto isStringAddr = [&](Addr a) {
        return !strAddrs.empty() &&
               std::binary_search(strAddrs.begin(), strAddrs.end(), a);
    };

    size_t harvested = 0;
    const size_t cap = opt.maxInsns;  // 0 = unlimited
    for (const BasicBlock& bb : fn.blocks) {
        for (const std::string& text : bb.disasm) {
            if (cap != 0 && harvested >= cap) break;
            ++harvested;
            ++feat.insnCount;
            std::string tok = normalizeInsnText(arch, text);
            if (tok.empty()) continue;
            feat.tokens.push_back(std::move(tok));
        }
        if (cap != 0 && harvested >= cap) break;
    }

    // IR-side refs: call targets from Call stmts / TailCall terminators,
    // string refs from absolute memory addresses in the string table.
    for (const BasicBlock& bb : fn.blocks) {
        for (const Stmt& st : bb.stmts) {
            if (st.kind == StmtKind::Call && st.callee &&
                st.callee->kind == Expr::Kind::Imm && st.callee->imm > 0) {
                pushUnique(feat.callTargets,
                           static_cast<Addr>(st.callee->imm));
            }
            // String refs: absolute addresses inside load/store/call
            // operand expressions that name a discovered string.
            std::vector<Addr> refs;
            if (st.kind == StmtKind::Store) {
                collectRefImms(st.addr, refs);
                collectRefImms(st.value, refs);
            } else if (st.kind == StmtKind::Assign) {
                collectRefImms(st.value, refs);
            } else if (st.kind == StmtKind::Call) {
                collectRefImms(st.cond, refs);
                for (const ExprPtr& a : st.args) collectRefImms(a, refs);
            }
            for (Addr a : refs)
                if (isStringAddr(a)) pushUnique(feat.stringRefs, a);
        }
        const Terminator& t = bb.term;
        if (t.kind == TermKind::TailCall && t.target != 0)
            pushUnique(feat.callTargets, t.target);
        // Branch targets (Jump/CondJump/TailCall) are code addresses,
        // never string refs; CondJump/IndirectJump condition exprs are
        // pure register/immediate arithmetic in this slice.
    }

    feat.exactHash = exactStreamHash(feat.tokens);
    std::sort(feat.callTargets.begin(), feat.callTargets.end());
    std::sort(feat.stringRefs.begin(), feat.stringRefs.end());
    return feat;
}

std::vector<FuncFeature> featuresFromFunctions(
    const std::vector<Function>& fns, ArchId arch,
    const BsimExtractOptions& opt) {
    std::vector<FuncFeature> out;
    out.reserve(fns.size());
    for (const Function& fn : fns)
        out.push_back(featureFromFunction(fn, arch, opt));
    return out;
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

// Cap on tokens fed to LCS per side — bounds the O(n*m) verification.
// Features longer than this are truncated to a stable prefix (same
// policy as sig.cpp's effective-length cap).
constexpr size_t kMaxLcsTokens = 1024;

std::vector<Match> matchFunctions(
    const std::vector<FuncFeature>& queries,
    const std::vector<FuncFeature>& candidates,
    const BsimMatchOptions& opt, std::vector<Match>* misses) {
    std::vector<Match> matches;
    if (queries.empty() || candidates.empty()) return matches;

    // ---- prepare: token hashes + effective (LCS-capped) lengths ----
    auto prepare = [](const FuncFeature& f, size_t idx, Prepared& p) {
        p.f = &f;
        p.index = idx;
        p.toks.reserve(std::min(f.tokens.size(), kMaxLcsTokens));
        for (size_t i = 0; i < f.tokens.size() && i < kMaxLcsTokens; ++i)
            p.toks.push_back(hashToken(f.tokens[i]));
        p.effLen = p.toks.size();
    };

    std::vector<Prepared> qs, cs;
    qs.reserve(queries.size());
    cs.reserve(candidates.size());
    for (size_t i = 0; i < queries.size(); ++i) {
        Prepared p;
        prepare(queries[i], i, p);
        qs.push_back(std::move(p));
    }
    for (size_t j = 0; j < candidates.size(); ++j) {
        Prepared p;
        prepare(candidates[j], j, p);
        cs.push_back(std::move(p));
    }

    // Best below-threshold candidate per query ("closest miss"), filled
    // during pass-2 verification and emitted only when the caller asked
    // for it. One comparison per verification — no extra LCS work.
    std::vector<Match> qMiss(qs.size());
    std::vector<uint8_t> hasMiss(qs.size(), 0);

    // Dedupe key -> best match index (exact beats LCS, then higher score).
    std::unordered_map<uint64_t, size_t> best;
    best.reserve(queries.size() * 4);
    auto keyOf = [](size_t q, size_t c) {
        return (static_cast<uint64_t>(q) << 32) | static_cast<uint64_t>(c);
    };
    auto emit = [&](Match&& m) {
        const uint64_t k = keyOf(m.queryIndex, m.candidateIndex);
        auto it = best.find(k);
        if (it == best.end()) {
            best.emplace(k, matches.size());
            matches.push_back(std::move(m));
            return;
        }
        Match& cur = matches[it->second];
        // Prefer the exact-hash record; otherwise keep the higher score.
        if (cur.exact) return;
        if (!m.exact && m.score <= cur.score) return;
        cur = std::move(m);
    };

    // ---- pass 1: exact-hash pre-pass ----
    if (opt.useExactHash) {
        std::unordered_map<uint64_t, std::vector<size_t>> byHash;
        byHash.reserve(candidates.size() * 2);
        for (size_t j = 0; j < cs.size(); ++j)
            byHash[cs[j].f->exactHash].push_back(j);
        for (size_t i = 0; i < qs.size(); ++i) {
            const FuncFeature& q = *qs[i].f;
            auto it = byHash.find(q.exactHash);
            if (it == byHash.end()) continue;
            for (size_t j : it->second) {
                const FuncFeature& c = *cs[j].f;
                if (c.arch != q.arch) continue;
                // Hash equality is necessary, not sufficient: verify the
                // token streams really are identical (collision guard).
                if (c.tokens != q.tokens) continue;
                // Exact-hash pairs bypass minTokens (documented in
                // bsim.hpp): identical streams are unambiguous even
                // when short.
                Match m;
                m.queryIndex = i;
                m.candidateIndex = j;
                m.score = 1.0;
                m.recall = 1.0;
                m.coverage = 1.0;
                m.direction = MatchDirection::kBoth;
                m.exact = true;
                emit(std::move(m));
            }
        }
    }

    // ---- pass 2: anchor-seeded LCS ----
    // Index candidates by hashes of w_c = min(anchorLen, effLen)-token
    // windows. Candidates shorter than anchorLen contribute their whole
    // sequence as a single window (same policy as sig.cpp).
    const size_t anchorLen = opt.anchorLen == 0 ? 3 : opt.anchorLen;
    std::unordered_map<uint64_t, std::vector<uint32_t>> index;
    index.reserve(cs.size() * 4);
    for (size_t j = 0; j < cs.size(); ++j) {
        const size_t n = cs[j].effLen;
        if (n == 0) continue;
        if (opt.minTokens != 0 && n < opt.minTokens) continue;
        const size_t w = std::min(anchorLen, n);
        if (n <= w) {
            index[hashWindow(cs[j].toks.data(), n)].push_back(
                static_cast<uint32_t>(j));
        } else {
            for (size_t i = 0; i + w <= n; ++i)
                index[hashWindow(cs[j].toks.data() + i, w)]
                    .push_back(static_cast<uint32_t>(j));
        }
    }
    if (!index.empty()) {
        std::vector<uint32_t> seen(cs.size(), 0);
        uint32_t stamp = 0;
        unsigned verifications = 0;

        for (size_t i = 0; i < qs.size(); ++i) {
            const Prepared& q = qs[i];
            const size_t n = q.effLen;
            if (n == 0) continue;
            if (opt.minTokens != 0 && n < opt.minTokens) continue;
            const FuncFeature& qf = *q.f;

            const size_t w = std::min(anchorLen, n);
            ++stamp;
            std::vector<uint32_t> cand;
            if (n <= w) {
                auto it = index.find(hashWindow(q.toks.data(), n));
                if (it != index.end())
                    for (uint32_t j : it->second)
                        if (seen[j] != stamp) {
                            seen[j] = stamp;
                            cand.push_back(j);
                        }
            } else {
                for (size_t k = 0; k + w <= n; ++k) {
                    auto it = index.find(hashWindow(q.toks.data() + k, w));
                    if (it == index.end()) continue;
                    for (uint32_t j : it->second)
                        if (seen[j] != stamp) {
                            seen[j] = stamp;
                            cand.push_back(j);
                        }
                }
            }
            if (cand.empty()) continue;

            for (uint32_t j32 : cand) {
                if (verifications >= opt.maxVerifications) break;
                ++verifications;
                const Prepared& c = cs[j32];
                const FuncFeature& cf = *c.f;
                if (cf.arch != qf.arch) continue;
                // Skip pairs already emitted by the exact pass.
                if (opt.useExactHash && cf.exactHash == qf.exactHash &&
                    cf.tokens == qf.tokens)
                    continue;

                const size_t lcs = lcsLen(q.toks, c.toks);
                if (lcs == 0) continue;
                const double recall =
                    static_cast<double>(lcs) / static_cast<double>(n);
                const double coverage =
                    static_cast<double>(lcs) / static_cast<double>(c.effLen);
                const double score =
                    2.0 * static_cast<double>(lcs) /
                    static_cast<double>(n + c.effLen);
                const auto direction =
                    classifyDirection(recall, coverage, opt.minScore);
                if (score < opt.minScore) {
                    // Closest-miss bookkeeping: keep the highest-scoring
                    // below-threshold pair per query (ties -> lowest
                    // candidate index for determinism).
                    Match& mm = qMiss[i];
                    if (!hasMiss[i] || score > mm.score ||
                        (score == mm.score &&
                         j32 < mm.candidateIndex)) {
                        mm.queryIndex = i;
                        mm.candidateIndex = j32;
                        mm.score = score;
                        mm.recall = recall;
                        mm.coverage = coverage;
                        mm.direction = direction;
                        mm.exact = false;
                        hasMiss[i] = 1;
                    }
                    continue;
                }

                Match m;
                m.queryIndex = i;
                m.candidateIndex = j32;
                m.score = score;
                m.recall = recall;
                m.coverage = coverage;
                m.direction = direction;
                m.exact = false;
                emit(std::move(m));
            }
            if (verifications >= opt.maxVerifications) break;
        }
    }

    // Deterministic order: best score first, then stable indices.
    std::sort(matches.begin(), matches.end(),
              [](const Match& a, const Match& b) {
                  if (a.score != b.score) return a.score > b.score;
                  if (a.queryIndex != b.queryIndex)
                      return a.queryIndex < b.queryIndex;
                  return a.candidateIndex < b.candidateIndex;
              });
    if (matches.size() > opt.maxResults) matches.resize(opt.maxResults);

    if (misses) {
        misses->clear();
        misses->reserve(qs.size());
        for (size_t i = 0; i < qs.size(); ++i)
            if (hasMiss[i]) misses->push_back(std::move(qMiss[i]));
        // Same ordering contract as the match list: best score first.
        std::sort(misses->begin(), misses->end(),
                  [](const Match& a, const Match& b) {
                      if (a.score != b.score) return a.score > b.score;
                      return a.queryIndex < b.queryIndex;
                  });
    }
    return matches;
}

// ---------------------------------------------------------------------------
// Pairwise scoring (index-driven matching, --diff-lsh)
// ---------------------------------------------------------------------------

bool scoreFunctionPair(const FuncFeature& q, const FuncFeature& c,
                       const BsimMatchOptions& opt, Match& out) {
    out = Match{};
    if (q.arch != c.arch) return false;

    // Exact-hash shortcut — identical policy to matchFunctions pass 1:
    // hash equality is necessary but not sufficient, so the token
    // streams themselves must compare equal. Bypasses minTokens.
    if (opt.useExactHash && q.exactHash == c.exactHash &&
        q.tokens == c.tokens) {
        out.score = 1.0;
        out.recall = 1.0;
        out.coverage = 1.0;
        out.direction = MatchDirection::kBoth;
        out.exact = true;
        return true;
    }

    // Same effective lengths and token cap as matchFunctions pass 2.
    const size_t qn = std::min(q.tokens.size(), kMaxLcsTokens);
    const size_t cn = std::min(c.tokens.size(), kMaxLcsTokens);
    if (qn == 0 || cn == 0) return false;
    if (opt.minTokens != 0 &&
        (qn < opt.minTokens || cn < opt.minTokens))
        return false;

    std::vector<uint64_t> qt, ct;
    qt.reserve(qn);
    ct.reserve(cn);
    for (size_t i = 0; i < qn; ++i) qt.push_back(hashToken(q.tokens[i]));
    for (size_t i = 0; i < cn; ++i) ct.push_back(hashToken(c.tokens[i]));

    const size_t lcs = lcsLen(qt, ct);
    if (lcs == 0) return false;

    const double recall = static_cast<double>(lcs) / static_cast<double>(qn);
    const double coverage =
        static_cast<double>(lcs) / static_cast<double>(cn);
    out.score = 2.0 * static_cast<double>(lcs) /
                static_cast<double>(qn + cn);
    out.recall = recall;
    out.coverage = coverage;
    out.direction = classifyDirection(recall, coverage, opt.minScore);
    out.exact = false;
    return true;
}

// ---------------------------------------------------------------------------
// Match statistics
// ---------------------------------------------------------------------------

MatchStats summarizeMatches(const std::vector<FuncFeature>& queries,
                            const std::vector<FuncFeature>& candidates,
                            const std::vector<Match>& matches) {
    MatchStats s;
    s.queries = queries.size();
    s.candidates = candidates.size();
    s.matchCount = matches.size();
    if (matches.empty()) return s;

    // Stamp arrays mark which feature indices appear in the match set;
    // indices are already bounded by the caller's vectors.
    std::vector<uint8_t> qSeen(queries.size(), 0);
    std::vector<uint8_t> cSeen(candidates.size(), 0);
    double sum = 0.0;
    for (const Match& m : matches) {
        if (m.queryIndex < qSeen.size()) qSeen[m.queryIndex] = 1;
        if (m.candidateIndex < cSeen.size()) cSeen[m.candidateIndex] = 1;
        if (m.exact) ++s.exactCount;
        const size_t d = static_cast<size_t>(m.direction);
        if (d < s.directionCount.size()) ++s.directionCount[d];
        if (m.score > s.bestScore) s.bestScore = m.score;
        sum += m.score;
        size_t bin = static_cast<size_t>(m.score * 10.0);
        if (bin > 9) bin = 9;
        ++s.histogram[bin];
    }
    for (uint8_t v : qSeen) s.matchedQueries += v;
    for (uint8_t v : cSeen) s.matchedCandidates += v;
    s.meanScore = sum / static_cast<double>(matches.size());
    if (!queries.empty())
        s.queryCoverage =
            static_cast<double>(s.matchedQueries) /
            static_cast<double>(queries.size());
    if (!candidates.empty())
        s.candidateCoverage =
            static_cast<double>(s.matchedCandidates) /
            static_cast<double>(candidates.size());
    return s;
}

}  // namespace dc
