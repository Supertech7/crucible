#pragma once

// Structural binary-similarity index — MinHash/LSH over function feature
// sets (BUILD_PLAN Phase 6, BSim deliverable: "MinHash/LSH for
// sub-second top-K structural queries across different compilers,
// optimization levels, and architectures").
//
// This is the indexing companion to bsim.hpp's matchFunctions():
// matchFunctions() is an exact O(queries x candidates) LCS matcher over
// normalized token sequences; BsimIndex scales candidate retrieval to
// corpus sizes (tens of thousands of functions) by turning each
// function's feature set into a fixed-size MinHash signature and
// bucketing signatures into LSH bands, so a query only verifies the
// handful of functions sharing a band hash.
//
// Feature model — featuresFromFuncFeature() derives a SET of 64-bit
// feature hashes from an existing FuncFeature (bsim.hpp):
//   * 'S' shingles — FNV-1a hashes of every length-4 window over the
//     normalized token-hash stream (position-independent multiset;
//     mnemonic+operand-shape shingles survive register renaming and
//     reordering, while immediates/addresses are already masked to
//     shape buckets by normalizeInsnText).
//   * 'N' size bucket — log2 bucket of insnCount (coarse length prior).
//   * 'C' call-count bucket — log2 bucket of callTargets.size(); call
//     TARGET addresses are deliberately not hashed (absolute addresses
//     differ across binaries/compilers, which is exactly what this
//     index is meant to see through).
//   * 'T' tail — hash of the last two token hashes, so functions whose
//     bodies are identical but truncated differ.
// The set is sorted+uniqued and deterministically subsampled to
// options.maxFeatures. Callers that already have their own feature
// universe (e.g. canonicalized DFG expression hashes, CFG degree
// motifs from a future IR-v2 pass) can bypass this entirely: every
// insert/query overload accepts a raw std::vector<uint64_t> of feature
// hashes. Feature hashes MUST be produced by a stable hash of
// architecture-independent quantities — the index itself is
// arch-agnostic and will happily compare RV32 tokens against ARM64
// ones; partitioning by arch is the caller's job (FuncFeature::arch
// exists for that).
//
// MinHash — signatureLen independent permutations (default 128), each
// implemented as splitmix64-style mixing of (featureHash ^ permSeed[i])
// with permSeeds drawn from a FIXED-seed splitmix64 stream (no rand(),
// fully deterministic across runs/platforms). Signature entry i is the
// minimum mixed value over the feature set — the classic MinHash
// estimator: P(sig_i equal) = Jaccard similarity of the two sets.
//
// LSH banding — signatureLen / rowsPerBand bands (default 128/8 = 16
// bands of 8 rows). Each band's row values are FNV-mixed into one
// 64-bit band key; (bandKey -> posting list of ids) is the index.
// Two functions with Jaccard s share a band with probability
// 1-(1-s^rowsPerBand)^bandCount — the standard S-curve; at the default
// 16x8 the knee sits near s ~ 0.55-0.6, matching bsim.hpp's
// minScore = 0.5 default.
//
// Query — query()/queryFunc() compute the query signature, union the
// posting lists of its bands (deduped, deterministically sorted and
// capped at options.maxCandidates), then verify each candidate by
// counting signature-row agreements (integer arithmetic, no floats).
// Estimated Jaccard = agreement / signatureLen. Results are sorted by
// (score desc, id asc) — fully deterministic — and truncated to k.
//
// Complexity: insert/remove are O(|features| * signatureLen +
// bandCount * postingListLength); query is O(|features| *
// signatureLen + candidates * signatureLen + C log C) where C is the
// union of band posting lists (bounded by maxCandidates). Memory is
// O(entries * (signatureLen + bandCount) + total postings).
//
// Slice-1 scope: in-memory only. Persistence (the BUILD_PLAN's
// "local SQLite" option) is deliberately deferred — BsimIndex::
// signature() exposes the raw signature vector so a later slice can
// serialize (id, signature, bandKeys) rows without recomputing
// features. remove() exists for index maintenance; there is no
// update-in-place (re-insert the same id to replace).

#include "dc/bsim.hpp"  // FuncFeature — the existing feature type

#include <cstdint>
#include <unordered_map>
#include <vector>

namespace dc {

// One verified candidate hit from BsimIndex::query().
struct BsimHit {
    uint64_t id = 0;        // the id passed to insert()
    uint32_t agreement = 0; // MinHash rows equal to the query's
    double score = 0.0;     // agreement / signatureLen (Jaccard estimate)
};

struct BsimIndexOptions {
    // Number of MinHash permutations = signature width. Larger values
    // tighten the Jaccard estimate (stddev ~ sqrt(s(1-s)/signatureLen)).
    // 128 is the documented default; any value >= bandCount works, but
    // signatureLen % rowsPerBand should be 0 for even bands — the
    // constructor falls back to rowsPerBand=1 (per-row bands) when the
    // division is inexact.
    size_t signatureLen = 128;
    // Rows per LSH band. bandCount = signatureLen / rowsPerBand.
    // Larger rowsPerBand = fewer, stricter bands (higher precision,
    // lower recall); smaller = more candidate collisions.
    size_t rowsPerBand = 8;
    // Fixed seed for the permutation stream. Changing it reshuffles
    // signatures but not correctness; keep it constant so persisted
    // signatures stay comparable across builds.
    uint64_t seed = 0x9e3779b97f4a7c15ull;
    // Cap on feature hashes kept per function after dedup (deterministic
    // evenly-spaced subsample). Bounds insert/query cost on huge
    // functions; 0 = unlimited.
    size_t maxFeatures = 8192;
    // Cap on verified candidates per query (posting-list union is
    // sorted by id and truncated before verification — deterministic).
    size_t maxCandidates = 4096;
};

class BsimIndex {
public:
    explicit BsimIndex(const BsimIndexOptions& opt = {});

    // Insert or replace a function's features under `id`. An existing
    // id is removed first, so re-inserting is an update. Empty feature
    // sets are stored but never band-indexed (they cannot be meaningfully
    // compared; queries with empty sets return no hits).
    void insert(uint64_t id, const std::vector<uint64_t>& featureHashes);
    // Convenience: derive feature hashes from a FuncFeature and insert.
    void insertFunc(uint64_t id, const FuncFeature& feat);

    // Remove a function by id. Returns true if it was present.
    bool remove(uint64_t id);

    void clear();
    size_t size() const { return entries_.size(); }

    // Top-K structural matches for a raw feature-hash set, best-first.
    // Returns at most k hits; empty input yields an empty vector.
    // score is the MinHash Jaccard estimate in [0,1]; agreement is the
    // raw row-equality count (score == agreement / signatureLen).
    std::vector<BsimHit> query(const std::vector<uint64_t>& featureHashes,
                               size_t k) const;
    // Convenience: derive feature hashes from a FuncFeature and query.
    std::vector<BsimHit> queryFunc(const FuncFeature& feat, size_t k) const;

    // Compute the MinHash signature for a feature-hash set WITHOUT
    // inserting — exposed for tests, debugging, and the future SQLite
    // persistence slice (signature + id is the durable record).
    // Returns signatureLen uint64 values; empty input -> empty vector.
    std::vector<uint64_t> signature(
        const std::vector<uint64_t>& featureHashes) const;

    const BsimIndexOptions& options() const { return opt_; }
    size_t signatureLen() const { return opt_.signatureLen; }
    size_t bandCount() const { return bandCount_; }
    size_t rowsPerBand() const { return rowsPerBand_; }

private:
    struct Entry {
        std::vector<uint64_t> sig;        // signatureLen values
        std::vector<uint64_t> bandKeys;   // unique band hashes
    };

    BsimIndexOptions opt_;
    size_t rowsPerBand_ = 0;
    size_t bandCount_ = 0;
    std::vector<uint64_t> permSeeds_;    // signatureLen permutation seeds
    // id -> entry. bandKey -> posting list of ids (each id appears at
    // most once per band because bandKeys are deduped at insert).
    std::unordered_map<uint64_t, Entry> entries_;
    std::unordered_map<uint64_t, std::vector<uint64_t>> bands_;
};

// Derive the feature-hash set for a FuncFeature (see header docs for
// the feature tags). Deterministic; honors opt.maxFeatures subsampling.
// Also used internally by insertFunc/queryFunc.
std::vector<uint64_t> featuresFromFuncFeature(
    const FuncFeature& feat, const BsimIndexOptions& opt = {});

}  // namespace dc
