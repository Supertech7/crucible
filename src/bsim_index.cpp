// Structural binary-similarity index — MinHash/LSH (BUILD_PLAN Phase 6,
// BSim slice). See include/dc/bsim_index.hpp for the design contract.
// This module consumes the EXISTING bsim.hpp FuncFeature (normalized
// insn tokens + call/string refs) and derives an architecture-
// independent feature-hash set from it; it does not re-lift IR and does
// not duplicate bsim.cpp's extraction. All hashing is integer-only and
// seeded from fixed constants — no rand(), no floats in the index
// path, fully deterministic across runs and platforms.

#include "dc/bsim_index.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace dc {
namespace {

constexpr uint64_t kFnvOffset = 1469598103934665603ull;
constexpr uint64_t kFnvPrime = 1099511628211ull;
constexpr uint64_t kGolden = 0x9e3779b97f4a7c15ull;

uint64_t fnv1a64(const void* data, size_t len, uint64_t h) {
    const auto* p = static_cast<const uint8_t*>(data);
    for (size_t i = 0; i < len; ++i) {
        h ^= p[i];
        h *= kFnvPrime;
    }
    return h;
}

// splitmix64 finalizer — used both for permutation seeds and as the
// per-feature mixer. Deterministic, no state, no rand().
uint64_t mix64(uint64_t z) {
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

// splitmix64 stream step for the fixed-seed permutation table.
uint64_t nextSplitmix(uint64_t& state) {
    state += kGolden;
    return mix64(state);
}

// FNV-1a over a run of u64 token hashes (window shingles). Byte-wise
// so it does not depend on struct layout or endianness of the mixing.
uint64_t hashTokenWindow(const uint64_t* toks, size_t n) {
    uint64_t h = kFnvOffset;
    for (size_t i = 0; i < n; ++i) {
        const uint8_t* p = reinterpret_cast<const uint8_t*>(&toks[i]);
        for (size_t b = 0; b < sizeof(uint64_t); ++b) {
            h ^= p[b];
            h *= kFnvPrime;
        }
    }
    return h;
}

uint64_t hashTokenString(std::string_view s) {
    return fnv1a64(s.data(), s.size(), kFnvOffset);
}

// log2-ish bucket: 0 for 0, else floor(log2(x)) + 1. Keeps the feature
// set small while preserving order-of-magnitude information.
uint64_t log2Bucket(uint64_t x) {
    uint64_t b = 0;
    while (x != 0) {
        x >>= 1;
        ++b;
    }
    return b;
}

// Tag a payload hash into a distinct feature domain. The tag occupies
// the top byte pre-mix; mix64 then spreads it, so different tags yield
// (with overwhelming probability) disjoint feature values.
uint64_t tagFeature(char tag, uint64_t payload) {
    return mix64(payload + (static_cast<uint64_t>(static_cast<uint8_t>(tag))
                            << 56));
}

// MinHash permutation evaluation: min over the feature set of
// mix64(feature ^ permSeed[i]). Called once per signature slot.
uint64_t minHashForPerm(const std::vector<uint64_t>& feats, uint64_t seed) {
    uint64_t best = ~0ull;
    for (uint64_t x : feats) {
        const uint64_t v = mix64(x ^ seed);
        if (v < best) best = v;
    }
    return best;
}

// FNV-mix a band index + its row values into one 64-bit band key.
uint64_t bandKeyOf(const uint64_t* sig, size_t rows, size_t band) {
    uint64_t h = kFnvOffset ^ (static_cast<uint64_t>(band) * kFnvPrime);
    for (size_t r = 0; r < rows; ++r) {
        const uint8_t* p = reinterpret_cast<const uint8_t*>(&sig[r]);
        for (size_t b = 0; b < sizeof(uint64_t); ++b) {
            h ^= p[b];
            h *= kFnvPrime;
        }
    }
    return h;
}

}  // namespace

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

BsimIndex::BsimIndex(const BsimIndexOptions& opt) : opt_(opt) {
    // Normalize degenerate options deterministically.
    if (opt_.signatureLen == 0) opt_.signatureLen = 128;
    if (opt_.rowsPerBand == 0) opt_.rowsPerBand = 1;
    if (opt_.rowsPerBand > opt_.signatureLen)
        opt_.rowsPerBand = opt_.signatureLen;

    // bandCount = floor(signatureLen / rowsPerBand); rowsPerBand_ is the
    // effective rows actually used for banding (leftover signature rows
    // still participate in scoring but not in band keys — documented).
    bandCount_ = opt_.signatureLen / opt_.rowsPerBand;
    if (bandCount_ == 0) bandCount_ = 1;
    rowsPerBand_ = opt_.signatureLen / bandCount_;

    permSeeds_.resize(opt_.signatureLen);
    uint64_t state = opt_.seed;
    for (uint64_t& s : permSeeds_) s = nextSplitmix(state);
}

// ---------------------------------------------------------------------------
// Feature derivation (FuncFeature -> feature-hash set)
// ---------------------------------------------------------------------------

std::vector<uint64_t> featuresFromFuncFeature(
    const FuncFeature& feat, const BsimIndexOptions& opt) {
    // Token hashes, capped so pathological functions cannot blow up the
    // shingle loop. normalizeInsnText already masked immediates/addresses
    // to shape buckets upstream (bsim.cpp), so these are arch-portable.
    const size_t maxToks = opt.maxFeatures == 0 ? 16384 : opt.maxFeatures;
    std::vector<uint64_t> toks;
    toks.reserve(std::min(feat.tokens.size(), maxToks));
    for (size_t i = 0; i < feat.tokens.size() && i < maxToks; ++i)
        toks.push_back(hashTokenString(feat.tokens[i]));

    std::vector<uint64_t> feats;
    feats.reserve(toks.size() + 8);

    const size_t n = toks.size();
    if (n != 0) {
        // Length-4 shingles at every position. For n < 4 the single
        // whole-sequence window is emitted instead (w = min(4, n)).
        const size_t w = n < 4 ? n : 4;
        for (size_t i = 0; i + w <= n; ++i)
            feats.push_back(tagFeature('S', hashTokenWindow(toks.data() + i, w)));

        // Whole-sequence hash: identical streams share this feature even
        // if shingle subsampling later drops individual windows.
        feats.push_back(tagFeature('W', feat.exactHash));

        // Tail context: last two token hashes — distinguishes functions
        // with identical prefixes but different endings.
        if (n >= 2) {
            uint64_t tail = kFnvOffset;
            const uint8_t* p = reinterpret_cast<const uint8_t*>(&toks[n - 2]);
            for (size_t b = 0; b < 2 * sizeof(uint64_t); ++b) {
                tail ^= p[b];
                tail *= kFnvPrime;
            }
            feats.push_back(tagFeature('T', tail));
        }
    }

    // Coarse structural buckets — order-of-magnitude features that
    // survive optimization-level differences.
    feats.push_back(tagFeature('N', log2Bucket(feat.insnCount)));
    // Call TARGET addresses are intentionally excluded: absolute
    // addresses differ across binaries, which is what this index is
    // meant to see through. Only the call arity (count) is structural.
    feats.push_back(tagFeature('C', log2Bucket(feat.callTargets.size())));
    feats.push_back(tagFeature('R', log2Bucket(feat.stringRefs.size())));

    std::sort(feats.begin(), feats.end());
    feats.erase(std::unique(feats.begin(), feats.end()), feats.end());

    // Deterministic evenly-spaced subsample when over the cap.
    const size_t cap = opt.maxFeatures;
    if (cap != 0 && feats.size() > cap) {
        const size_t stride = (feats.size() + cap - 1) / cap;
        std::vector<uint64_t> kept;
        kept.reserve((feats.size() + stride - 1) / stride);
        for (size_t i = 0; i < feats.size(); i += stride)
            kept.push_back(feats[i]);
        feats.swap(kept);
    }
    return feats;
}

// ---------------------------------------------------------------------------
// MinHash signature
// ---------------------------------------------------------------------------

std::vector<uint64_t> BsimIndex::signature(
    const std::vector<uint64_t>& featureHashes) const {
    if (featureHashes.empty()) return {};
    std::vector<uint64_t> sig(opt_.signatureLen);
    for (size_t i = 0; i < opt_.signatureLen; ++i)
        sig[i] = minHashForPerm(featureHashes, permSeeds_[i]);
    return sig;
}

namespace {

// Band keys for a signature; bandCount_ x rowsPerBand_ leading rows are
// used (leftover rows, when signatureLen % rowsPerBand != 0 in the
// user's raw option, still count toward the agreement score).
std::vector<uint64_t> computeBandKeys(const BsimIndex& idx,
                                      const std::vector<uint64_t>& sig) {
    const size_t rows = idx.rowsPerBand();
    const size_t bands = idx.bandCount();
    const size_t used = rows * bands;
    if (sig.size() < used) return {};
    std::vector<uint64_t> keys(bands);
    for (size_t b = 0; b < bands; ++b)
        keys[b] = bandKeyOf(sig.data() + b * rows, rows, b);
    std::sort(keys.begin(), keys.end());
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
    return keys;
}

}  // namespace

// ---------------------------------------------------------------------------
// Insert / remove / clear
// ---------------------------------------------------------------------------

void BsimIndex::insert(uint64_t id, const std::vector<uint64_t>& featureHashes) {
    if (entries_.find(id) != entries_.end()) remove(id);

    Entry e;
    e.sig = signature(featureHashes);
    if (!e.sig.empty()) e.bandKeys = computeBandKeys(*this, e.sig);
    entries_.emplace(id, std::move(e));

    auto it = entries_.find(id);
    for (uint64_t key : it->second.bandKeys)
        bands_[key].push_back(id);
}

void BsimIndex::insertFunc(uint64_t id, const FuncFeature& feat) {
    insert(id, featuresFromFuncFeature(feat, opt_));
}

bool BsimIndex::remove(uint64_t id) {
    auto it = entries_.find(id);
    if (it == entries_.end()) return false;
    for (uint64_t key : it->second.bandKeys) {
        auto bit = bands_.find(key);
        if (bit == bands_.end()) continue;
        std::vector<uint64_t>& posting = bit->second;
        auto pit = std::find(posting.begin(), posting.end(), id);
        if (pit != posting.end()) posting.erase(pit);
        if (posting.empty()) bands_.erase(bit);
    }
    entries_.erase(it);
    return true;
}

void BsimIndex::clear() {
    entries_.clear();
    bands_.clear();
}

// ---------------------------------------------------------------------------
// Query
// ---------------------------------------------------------------------------

std::vector<BsimHit> BsimIndex::query(
    const std::vector<uint64_t>& featureHashes, size_t k) const {
    std::vector<BsimHit> hits;
    if (k == 0 || featureHashes.empty()) return hits;

    const std::vector<uint64_t> sig = signature(featureHashes);
    if (sig.empty()) return hits;
    const std::vector<uint64_t> qKeys = computeBandKeys(*this, sig);
    if (qKeys.empty()) return hits;

    // Union the posting lists of every matching band.
    std::unordered_set<uint64_t> cand;
    for (uint64_t key : qKeys) {
        auto it = bands_.find(key);
        if (it == bands_.end()) continue;
        cand.insert(it->second.begin(), it->second.end());
    }
    if (cand.empty()) return hits;

    // Deterministic candidate order + hard cap before verification.
    std::vector<uint64_t> ids(cand.begin(), cand.end());
    std::sort(ids.begin(), ids.end());
    if (ids.size() > opt_.maxCandidates) ids.resize(opt_.maxCandidates);

    const size_t sigLen = sig.size();
    hits.reserve(ids.size());
    for (uint64_t id : ids) {
        auto it = entries_.find(id);
        if (it == entries_.end() || it->second.sig.size() != sigLen)
            continue;
        const std::vector<uint64_t>& esig = it->second.sig;
        uint32_t agree = 0;
        for (size_t i = 0; i < sigLen; ++i)
            agree += (sig[i] == esig[i]) ? 1u : 0u;
        if (agree == 0) continue;
        BsimHit h;
        h.id = id;
        h.agreement = agree;
        h.score = static_cast<double>(agree) / static_cast<double>(sigLen);
        hits.push_back(h);
    }

    // Best-first, ties by ascending id — deterministic.
    std::sort(hits.begin(), hits.end(),
              [](const BsimHit& a, const BsimHit& b) {
                  if (a.score != b.score) return a.score > b.score;
                  return a.id < b.id;
              });
    if (hits.size() > k) hits.resize(k);
    return hits;
}

std::vector<BsimHit> BsimIndex::queryFunc(const FuncFeature& feat,
                                          size_t k) const {
    return query(featuresFromFuncFeature(feat, opt_), k);
}

}  // namespace dc
