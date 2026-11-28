#pragma once

// Binary similarity / function matching — "BSim-lite" (BUILD_PLAN
// Phase 6 first slice, WS2). Given two sets of normalized function
// features, matchFunctions() finds cross-binary pairs with a
// 0..1 similarity score. This is the companion to sig.cpp's
// FLIRT-style signature matcher: signatures are exact-prefix
// fingerprints, while features are whole-function shape sequences
// scored by anchor-seeded LCS alignment, so renamed/reordered/
// slightly-mutated functions still match.
//
// Feature model (FuncFeature):
//   * tokens    — one normalized "mnemonic|operand-shape" string per
//                 machine instruction, produced by feeding the
//                 backend-formatted disassembly text (BasicBlock::disasm)
//                 through sig.hpp's public normalizeInsnText().
//                 Immediates/addresses are already masked to shape
//                 buckets there, so the same source compiled at a
//                 different base address yields identical tokens.
//   * callTargets / stringRefs — absolute targets harvested from the
//                 lifted IR (Call stmt callees, load/store address
//                 expressions that land on a discovered string).
//   * exactHash — FNV-1a over the token sequence; identical token
//                 streams short-circuit to score 1.0 without LCS.
//
// Matching (matchFunctions):
//   * exact-hash pre-pass pairs features with identical token streams;
//   * remaining pairs are found via an anchor index over the candidate
//     set (hashes of k-token windows, k=3 by default) — only candidates
//     sharing at least one anchor window are verified, never the naive
//     queries x candidates x tokens product;
//   * verification is a classic LCS length over token hashes; the
//     score is the Dice coefficient 2*lcs/(na+nb), with recall
//     (lcs/na) and coverage (lcs/nb) recorded alongside;
//   * Match::direction classifies containment: kBoth (mutual match),
//     kForward (the query is a sub-sequence of the candidate — high
//     recall, low coverage) or kReverse (the candidate is contained in
//     the query).
//
// Scope notes: this slice matches whole-function token sequences only.
// Basic-block-level / fuzzy CFG matching, mnemonic-only modes, and
// type-aware scoring are future work. matchFunctions is deterministic:
// output is sorted by (queryIndex, candidateIndex) and capped by
// BsimMatchOptions.

#include "dc/arch.hpp"  // ArchId, Addr

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace dc {

struct Function;  // dc/ir.hpp — extractor works on the lifted IR form.

// Optional discovered-string table for stringRefs extraction: pairs of
// (address, text). Any absolute load/store/call address that lands on
// a table entry's address records that address in stringRefs. Pass
// nullptr (the default) to skip string-ref harvesting.
using BsimStrings = std::vector<std::pair<Addr, std::string>>;

// Normalized view of one function, arch-tagged so cross-arch pairs are
// never compared (tokens from different ISAs are meaningless together).
struct FuncFeature {
    std::string name;                 // symbol name or "sub_<hex>"
    ArchId arch = ArchId::RV32;
    std::vector<std::string> tokens;  // normalized insn sequence
    size_t insnCount = 0;             // machine instructions seen
    size_t sizeBytes = 0;             // fn.size (may be 0)
    uint64_t exactHash = 0;           // FNV-1a over token sequence
    std::vector<Addr> callTargets;    // direct call-target addresses
    std::vector<Addr> stringRefs;     // discovered-string addresses
};

struct BsimExtractOptions {
    // Cap on normalized tokens harvested per function (decode-order).
    // 0 = unlimited (still bounded by the function's insn count).
    size_t maxInsns = 512;
    // When non-null, absolute memory/call addresses matching an entry
    // populate stringRefs.
    const BsimStrings* strings = nullptr;
};

// Which way a match "contains" the other. See matchFunctions docs.
enum class MatchDirection : uint8_t {
    kBoth = 0,     // mutual: recall and coverage both clear minScore
    kForward = 1,  // query contained in candidate (recall high, coverage low)
    kReverse = 2,  // candidate contained in query (coverage high, recall low)
};

struct Match {
    size_t queryIndex = 0;      // index into the queries vector
    size_t candidateIndex = 0;  // index into the candidates vector
    double score = 0;           // Dice similarity in [0,1]
    double recall = 0;          // lcs / query tokens
    double coverage = 0;        // lcs / candidate tokens
    MatchDirection direction = MatchDirection::kBoth;
    bool exact = false;         // identical token stream (hash pre-pass)
};

struct BsimMatchOptions {
    // Minimum Dice score for an emitted match.
    double minScore = 0.5;
    // Skip features with fewer normalized tokens than this (short
    // sequences are collision-prone). 0 disables the floor; exact-hash
    // pairs bypass it.
    size_t minTokens = 3;
    // Anchor window length for the candidate index. Sequences shorter
    // than this are indexed by their whole sequence instead.
    size_t anchorLen = 3;
    // Hard cap on LCS verifications across the whole run — bounds the
    // worst case when anchors collide (e.g. prologue-only windows).
    unsigned maxVerifications = 200000;
    // Cap on total emitted matches (sorted best-first before the cut).
    size_t maxResults = 256;
    // Exact-hash pre-pass: identical token streams score 1.0 without
    // anchoring or LCS.
    bool useExactHash = true;
};

// Extract a FuncFeature from a lifted Function. Tokens come from each
// block's `disasm` strings (the formatted machine instructions recorded
// during CFG construction), normalized via normalizeInsnText(arch, ...)
// — the same normalizer sig.cpp uses, so immediates/addresses are
// masked to shape buckets and base-address differences vanish.
// callTargets are harvested from StmtKind::Call callees that are Imm
// expressions plus TermKind::TailCall targets; stringRefs from
// absolute load/store addresses found in opt.strings.
// The function name defaults to fn.name; empty when unset.
FuncFeature featureFromFunction(const Function& fn, ArchId arch,
                                const BsimExtractOptions& opt = {});

// Convenience: extract features for every function in `fns`.
std::vector<FuncFeature> featuresFromFunctions(
    const std::vector<Function>& fns, ArchId arch,
    const BsimExtractOptions& opt = {});

// Match every query feature against every candidate feature.
// Cross-arch pairs are never compared. Output is deterministic: sorted
// by (score desc, queryIndex, candidateIndex) then truncated to
// opt.maxResults. Empty inputs yield an empty vector (not an error).
//
// `misses`, when non-null, receives the best BELOW-THRESHOLD candidate
// per query — the "closest miss" analysis behind --diff's unmatched
// report. For each query that had at least one anchor-verified
// candidate, the highest-scoring pair with score < opt.minScore is
// recorded (pairs already emitted as matches or exact hits never
// appear; queries whose candidates share no anchor window yield no
// entry). Misses are sorted by (score desc, queryIndex) and at most
// queries.size() entries are produced.
std::vector<Match> matchFunctions(
    const std::vector<FuncFeature>& queries,
    const std::vector<FuncFeature>& candidates,
    const BsimMatchOptions& opt = {},
    std::vector<Match>* misses = nullptr);

// Scores ONE query/candidate pair with the same model matchFunctions
// uses: the exact-hash shortcut (identical token streams -> score 1.0,
// exact=true, bypassing minTokens) and otherwise the anchor-pass-2
// verification — token hashes capped at kMaxLcsTokens, the minTokens
// floor, LCS length, Dice score, recall/coverage, and direction
// classified against opt.minScore. Returns false when the pair is not
// comparable (arch mismatch, below the token floor, or lcs == 0).
// On success `out` carries score/recall/coverage/direction/exact but
// NOT queryIndex/candidateIndex (the caller owns pair identity) — and
// the score may be below opt.minScore; filtering is the caller's job
// (closest-miss reporting needs the sub-threshold scores). This is the
// verification half of an index-driven matcher: BsimIndex
// (bsim_index.hpp) supplies candidate pairs, this supplies the score.
bool scoreFunctionPair(const FuncFeature& q, const FuncFeature& c,
                       const BsimMatchOptions& opt, Match& out);

// Aggregate statistics over a matchFunctions() result set — used by the
// --diff report (and any other consumer) to summarize matched vs
// unmatched coverage without re-walking the match vector. Pure function
// of its arguments; does not re-run matching.
struct MatchStats {
    size_t queries = 0;             // queries.size()
    size_t candidates = 0;          // candidates.size()
    size_t matchCount = 0;          // matches.size()
    // Distinct queryIndex / candidateIndex values appearing in matches
    // (one function can appear in several matches).
    size_t matchedQueries = 0;
    size_t matchedCandidates = 0;
    // matches.size() - matchedQueries / - matchedCandidates are the
    // unmatched counts.
    size_t exactCount = 0;          // matches flagged exact (hash pass)
    double bestScore = 0.0;         // highest match score (0 if empty)
    double meanScore = 0.0;         // arithmetic mean over matches
    // Coverage as fractions of the input sets (0.0 when the
    // corresponding side is empty): matchedQueries / queries and
    // matchedCandidates / candidates.
    double queryCoverage = 0.0;
    double candidateCoverage = 0.0;
    // Per-direction match counts, indexed by MatchDirection
    // (kBoth / kForward / kReverse).
    std::array<size_t, 3> directionCount{};
    // Score histogram: histogram[i] counts matches with score in
    // [i/10, (i+1)/10); index 9 also collects score == 1.0.
    std::array<size_t, 10> histogram{};
};

MatchStats summarizeMatches(const std::vector<FuncFeature>& queries,
                            const std::vector<FuncFeature>& candidates,
                            const std::vector<Match>& matches);

}  // namespace dc
