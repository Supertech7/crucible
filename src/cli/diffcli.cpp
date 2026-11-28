// --diff A B: binary-similarity report over the BSim-lite engine
// (include/dc/bsim.hpp, src/bsim.cpp). Each operand loads through the
// normal input paths — the ELF32 pipeline first (ElfFile::load /
// --raw), falling back to the generic BinaryImage loader so ELF64/PE/
// Mach-O/IHex/S-Record/raw operands work too; --image forces the
// generic loader for BOTH sides (matching runImagePipeline's reduced
// feature set).
//
// Per side: collect the function list (defined symbols, else Go
// pclntab / traversal discovery, else the bare entry point — the same
// fallback chain as buildContext/runImagePipeline), lift each selected
// function with buildFunction(), and extract a FuncFeature via
// featureFromFunction() (normalized disasm tokens + call/string refs).
// The feature set is bounded to the --diff-limit largest functions by
// symbol size so the run stays cheap on big images. matchFunctions()
// output is already deterministic (score desc, then indices); the
// report prints one row per match.
//
// Fidelity notes: features come from the RAW lifted IR (buildFunction
// only — no simplify/recoverFrame passes), which is what bsim's token
// model expects (bb.disasm is populated during CFG construction). The
// decompile-time passes would fold/rewrite instructions and change the
// token stream, so they are deliberately not run here.

#include "cli_internal.hpp"

#include "dc/arch_backend.hpp"  // x64Backend/arm64Backend self-registration
#include "dc/bsim.hpp"
#include "dc/bsim_index.hpp"
#include "dc/image.hpp"

#include <algorithm>
#include <unordered_map>

namespace dc {
namespace clidetail {
namespace {

struct DiffSide {
    std::optional<dc::ElfFile> elf;
    std::optional<dc::BinaryImage> img;
    std::unique_ptr<dc::ImageProgramView> view;  // img mode only
    dc::ElfSymbol fallback;                      // storage for entry-only
    std::vector<dc::ElfSymbol> discovered;       // storage for stripped
    const dc::ProgramView* pv = nullptr;
    dc::ArchId arch = dc::ArchId::RV32;
};

// Loads one --diff operand. ELF32 inputs go through ElfFile (the normal
// decompile path); on failure the generic BinaryImage dispatcher gets a
// turn so non-ELF32 formats still work. forceImage (--image) skips the
// ELF attempt entirely.
int loadDiffSide(const CliOptions& opt, const std::string& path,
                 bool forceImage, DiffSide& side) {
    if (!forceImage) {
        dc::Result<dc::ElfFile> elfRes =
            opt.rawBase ? dc::ElfFile::loadRaw(path, *opt.rawBase)
                        : dc::ElfFile::load(path);
        if (elfRes) {
            side.elf.emplace(std::move(elfRes.value));
            side.pv = &*side.elf;
            side.arch = side.elf->arch();
            return 0;
        }
        // Not an ELF32 (or unreadable as one): fall through to the
        // generic loader, which reports its own error if this also
        // fails.
    }
    dc::Result<dc::BinaryImage> imgRes;
    if (opt.rawBase) {
        dc::RawImageOptions rawOpts;
        rawOpts.base = *opt.rawBase;
        imgRes = dc::BinaryImage::loadRawImage(path, rawOpts);
    } else {
        imgRes = dc::BinaryImage::load(path);
    }
    if (!imgRes) {
        std::cerr << "error: --diff " << path << ": " << imgRes.error
                  << "\n";
        return 1;
    }
    side.img.emplace(std::move(imgRes.value));
    // dc_x86/dc_arm self-register from static initializers; touch the
    // singletons like runImagePipeline so those arches resolve through
    // backendFor().
    if (side.img->arch() == dc::ArchId::X64) (void)dc::x64Backend();
    if (side.img->arch() == dc::ArchId::AARCH64) (void)dc::arm64Backend();
    side.view = std::make_unique<dc::ImageProgramView>(*side.img);
    side.pv = side.view.get();
    side.arch = side.img->arch();
    return 0;
}

// Function list for one side: defined symbols, else Go pclntab /
// traversal discovery, else the bare entry point — the same fallback
// chain as buildContext (ELF) / runImagePipeline (--image).
void collectDiffFunctions(DiffSide& side,
                          std::vector<const dc::ElfSymbol*>& out) {
    out = side.pv->functions();
    if (out.empty()) {
        LanguageInfo lang = detectLanguage(*side.pv);
        if (lang.go) goPclnFunctions(*lang.go, side.discovered, *side.pv);
        if (side.discovered.empty()) {
            if (auto disc = dc::discoverFunctions(*side.pv); disc) {
                side.discovered = std::move(disc.value);
            }
        }
        // Register discovered symbols on the ELF view so buildFunction's
        // functionAt lookups (indirect-call resolution) see them —
        // ImageProgramView has no mutable registration (its
        // discoveredSymbols() is always empty by design).
        if (side.elf) {
            for (const auto& sym : side.discovered)
                side.elf->addDiscoveredSymbol(sym);
        }
        for (const auto& sym : side.discovered) out.push_back(&sym);
        if (out.empty()) {
            side.fallback.name = "entry";
            side.fallback.value = side.pv->entry();
            side.fallback.size = 0;
            out.push_back(&side.fallback);
        }
    }
}

// Lifts and features the largest `limit` functions (by symbol size,
// ties by address — deterministic). Returns the FuncFeature vector;
// `addrs` receives the parallel function addresses for the report.
std::vector<dc::FuncFeature> extractDiffFeatures(
    const DiffSide& side, const std::vector<const dc::ElfSymbol*>& syms,
    size_t limit, std::vector<dc::Addr>& addrs) {
    std::vector<const dc::ElfSymbol*> sel = syms;
    std::stable_sort(sel.begin(), sel.end(),
                     [](const dc::ElfSymbol* a, const dc::ElfSymbol* b) {
                         if (a->size != b->size) return a->size > b->size;
                         return a->value < b->value;
                     });
    if (sel.size() > limit) sel.resize(limit);

    dc::BsimStrings strings;
    strings.reserve(side.pv->strings().size());
    for (const auto& s : side.pv->strings())
        strings.emplace_back(s.addr, s.text);
    dc::BsimExtractOptions xopt;
    xopt.strings = &strings;

    std::vector<dc::FuncFeature> feats;
    feats.reserve(sel.size());
    addrs.reserve(sel.size());
    for (const dc::ElfSymbol* sym : sel) {
        auto fn = dc::buildFunction(*side.pv, *sym);
        if (!fn) continue;  // unbuildable extents just drop out
        dc::FuncFeature f = dc::featureFromFunction(*fn, side.arch, xopt);
        if (f.name.empty()) f.name = sym->name;
        addrs.push_back(fn->address);
        feats.push_back(std::move(f));
    }
    return feats;
}

// --diff-lsh matching: BsimIndex (MinHash/LSH) over the candidate
// features generates candidate pairs; each is verified with
// scoreFunctionPair — the same LCS/Dice model matchFunctions uses, so
// emitted Match rows are identical in shape. Identical feature sets
// share every LSH band, so exact matches are never lost; pairs sharing
// no band are never verified — that recall trade-off is the point of
// the flag (sub-second candidate retrieval on large images). Output
// ordering/capping/misses mirror matchFunctions' contract.
std::vector<dc::Match> diffLshMatches(
    const std::vector<dc::FuncFeature>& queries,
    const std::vector<dc::FuncFeature>& candidates,
    const dc::BsimMatchOptions& opt, std::vector<dc::Match>* misses) {
    std::vector<dc::Match> matches;

    // Exact-hash pre-pass — identical policy to matchFunctions pass 1.
    // Runs before LSH retrieval so degenerate features (empty or tiny
    // token streams the index never bands) still pair at score 1.0, and
    // so identical pairs are emitted exactly once (the LSH loop below
    // skips scoreFunctionPair results flagged exact).
    if (opt.useExactHash) {
        std::unordered_map<uint64_t, std::vector<size_t>> byHash;
        byHash.reserve(candidates.size() * 2);
        for (size_t j = 0; j < candidates.size(); ++j)
            byHash[candidates[j].exactHash].push_back(j);
        for (size_t i = 0; i < queries.size(); ++i) {
            auto it = byHash.find(queries[i].exactHash);
            if (it == byHash.end()) continue;
            for (size_t j : it->second) {
                if (candidates[j].arch != queries[i].arch) continue;
                if (candidates[j].tokens != queries[i].tokens) continue;
                dc::Match m;
                m.queryIndex = i;
                m.candidateIndex = j;
                m.score = 1.0;
                m.recall = 1.0;
                m.coverage = 1.0;
                m.direction = dc::MatchDirection::kBoth;
                m.exact = true;
                matches.push_back(std::move(m));
            }
        }
    }

    dc::BsimIndex idx;
    for (size_t j = 0; j < candidates.size(); ++j)
        idx.insertFunc(static_cast<uint64_t>(j), candidates[j]);

    std::vector<dc::Match> qMiss(queries.size());
    std::vector<uint8_t> hasMiss(queries.size(), 0);
    unsigned verifications = 0;
    for (size_t i = 0; i < queries.size(); ++i) {
        // k = candidates.size() retrieves every band-sharing entry
        // (each id appears once); hits arrive MinHash-score ordered, so
        // the verification budget spends itself on the best candidates
        // first when the posting union overflows maxCandidates.
        const auto hits = idx.queryFunc(queries[i], candidates.size());
        for (const dc::BsimHit& h : hits) {
            if (verifications >= opt.maxVerifications) break;
            ++verifications;
            const size_t j = static_cast<size_t>(h.id);
            if (j >= candidates.size()) continue;
            dc::Match m;
            if (!dc::scoreFunctionPair(queries[i], candidates[j], opt, m))
                continue;
            if (m.exact) continue;  // already emitted by the pre-pass
            m.queryIndex = i;
            m.candidateIndex = j;
            if (m.score < opt.minScore) {
                dc::Match& mm = qMiss[i];
                if (!hasMiss[i] || m.score > mm.score ||
                    (m.score == mm.score && j < mm.candidateIndex)) {
                    mm = m;
                    hasMiss[i] = 1;
                }
                continue;
            }
            matches.push_back(std::move(m));
        }
        if (verifications >= opt.maxVerifications) break;
    }

    std::sort(matches.begin(), matches.end(),
              [](const dc::Match& a, const dc::Match& b) {
                  if (a.score != b.score) return a.score > b.score;
                  if (a.queryIndex != b.queryIndex)
                      return a.queryIndex < b.queryIndex;
                  return a.candidateIndex < b.candidateIndex;
              });
    if (matches.size() > opt.maxResults) matches.resize(opt.maxResults);

    if (misses) {
        misses->clear();
        misses->reserve(queries.size());
        for (size_t i = 0; i < queries.size(); ++i)
            if (hasMiss[i]) misses->push_back(std::move(qMiss[i]));
        std::sort(misses->begin(), misses->end(),
                  [](const dc::Match& a, const dc::Match& b) {
                      if (a.score != b.score) return a.score > b.score;
                      return a.queryIndex < b.queryIndex;
                  });
    }
    return matches;
}

const char* directionName(dc::MatchDirection d) {
    switch (d) {
        case dc::MatchDirection::kForward: return "forward";
        case dc::MatchDirection::kReverse: return "reverse";
        default: return "both";
    }
}

// Minimal JSON string escaper for --diff-json (names/paths are arbitrary
// symbol strings; control chars and quotes/backslashes must not break
// the document).
std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", c);
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

// One fixed-precision number for JSON (scores are already [0,1] doubles;
// snprintf keeps them short and locale-free).
std::string jsonNum(double v) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "%.6f", v);
    return buf;
}

// Misses belonging to queries with NO emitted match, in the
// score-sorted order matchFunctions produced. A query that matched
// anything is not a miss even when it also had below-threshold
// candidates.
std::vector<const dc::Match*> unmatchedMisses(
    const std::vector<dc::Match>& matches,
    const std::vector<dc::Match>& misses, size_t queryCount) {
    std::vector<uint8_t> qMatched(queryCount, 0);
    for (const dc::Match& m : matches)
        if (m.queryIndex < qMatched.size()) qMatched[m.queryIndex] = 1;
    std::vector<const dc::Match*> out;
    out.reserve(misses.size());
    for (const dc::Match& m : misses)
        if (m.queryIndex >= qMatched.size() || !qMatched[m.queryIndex])
            out.push_back(&m);
    return out;
}

// Machine-readable --diff report: one JSON object with per-side metadata,
// the match rows, the closest-miss rows for unmatched queries, and
// MatchStats coverage. Addresses are hex strings so 64-bit values
// survive JSON parsers intact.
void printDiffJson(const CliOptions& opt, const DiffSide& a,
                   const DiffSide& b, size_t limit,
                   const std::vector<dc::FuncFeature>& featsA,
                   const std::vector<dc::FuncFeature>& featsB,
                   const std::vector<dc::Addr>& addrsA,
                   const std::vector<dc::Addr>& addrsB,
                   const std::vector<dc::Match>& matches,
                   const std::vector<dc::Match>& misses) {
    const dc::MatchStats st =
        dc::summarizeMatches(featsA, featsB, matches);
    std::cout << "{\n";
    std::cout << "  \"tool\": \"riscv-decomp --diff\",\n";
    std::cout << "  \"a\": {\"path\": \"" << jsonEscape(opt.diffPathA)
              << "\", \"arch\": " << static_cast<int>(a.arch)
              << ", \"functions\": " << featsA.size() << "},\n";
    std::cout << "  \"b\": {\"path\": \"" << jsonEscape(opt.diffPathB)
              << "\", \"arch\": " << static_cast<int>(b.arch)
              << ", \"functions\": " << featsB.size() << "},\n";
    std::cout << "  \"minScore\": " << jsonNum(opt.diffMinScore)
              << ", \"limit\": " << limit
              << ", \"engine\": \"" << (opt.diffLsh ? "lsh" : "anchors")
              << "\",\n";
    std::cout << "  \"matches\": [\n";
    for (size_t i = 0; i < matches.size(); ++i) {
        const dc::Match& m = matches[i];
        const dc::FuncFeature& fa = featsA[m.queryIndex];
        const dc::FuncFeature& fb = featsB[m.candidateIndex];
        std::cout << "    {\"a\": \"" << hexAddr(addrsA[m.queryIndex])
                  << "\", \"aname\": \"" << jsonEscape(fa.name)
                  << "\", \"b\": \"" << hexAddr(addrsB[m.candidateIndex])
                  << "\", \"bname\": \"" << jsonEscape(fb.name)
                  << "\", \"score\": " << jsonNum(m.score)
                  << ", \"recall\": " << jsonNum(m.recall)
                  << ", \"coverage\": " << jsonNum(m.coverage)
                  << ", \"direction\": \"" << directionName(m.direction)
                  << "\", \"exact\": " << (m.exact ? "true" : "false")
                  << "}" << (i + 1 < matches.size() ? "," : "") << "\n";
    }
    std::cout << "  ],\n";
    // Closest misses: best below-threshold candidate per UNMATCHED
    // query (a query with any emitted match is not a miss). `misses`
    // arrives score-sorted from matchFunctions; cap the array so huge
    // stripped images cannot produce unbounded JSON.
    constexpr size_t kJsonMissCap = 32;
    const std::vector<const dc::Match*> allMisses =
        unmatchedMisses(matches, misses, featsA.size());
    const size_t missTotal = allMisses.size();
    const size_t missShownN =
        allMisses.size() < kJsonMissCap ? allMisses.size() : kJsonMissCap;
    std::cout << "  \"misses\": [\n";
    for (size_t i = 0; i < missShownN; ++i) {
        const dc::Match& m = *allMisses[i];
        const dc::FuncFeature& fa = featsA[m.queryIndex];
        const dc::FuncFeature& fb = featsB[m.candidateIndex];
        std::cout << "    {\"a\": \"" << hexAddr(addrsA[m.queryIndex])
                  << "\", \"aname\": \"" << jsonEscape(fa.name)
                  << "\", \"b\": \"" << hexAddr(addrsB[m.candidateIndex])
                  << "\", \"bname\": \"" << jsonEscape(fb.name)
                  << "\", \"score\": " << jsonNum(m.score)
                  << ", \"recall\": " << jsonNum(m.recall)
                  << ", \"coverage\": " << jsonNum(m.coverage)
                  << ", \"direction\": \"" << directionName(m.direction)
                  << "\"}" << (i + 1 < missShownN ? "," : "") << "\n";
    }
    std::cout << "  ],\n";
    std::cout << "  \"missCount\": " << missTotal << ",\n";
    std::cout << "  \"stats\": {\"queries\": " << st.queries
              << ", \"candidates\": " << st.candidates
              << ", \"matches\": " << st.matchCount
              << ", \"matchedQueries\": " << st.matchedQueries
              << ", \"unmatchedQueries\": " << (st.queries - st.matchedQueries)
              << ", \"matchedCandidates\": " << st.matchedCandidates
              << ", \"unmatchedCandidates\": " << (st.candidates - st.matchedCandidates)
              << ", \"exact\": " << st.exactCount
              << ", \"bestScore\": " << jsonNum(st.bestScore)
              << ", \"meanScore\": " << jsonNum(st.meanScore)
              << ", \"queryCoverage\": " << jsonNum(st.queryCoverage)
              << ", \"candidateCoverage\": "
              << jsonNum(st.candidateCoverage)
              << ", \"direction\": {\"both\": " << st.directionCount[0]
              << ", \"forward\": " << st.directionCount[1]
              << ", \"reverse\": " << st.directionCount[2] << "}"
              << ", \"histogram\": [";
    for (size_t i = 0; i < st.histogram.size(); ++i)
        std::cout << st.histogram[i] << (i + 1 < st.histogram.size() ? "," : "");
    std::cout << "]}\n}\n";
}

}  // namespace

int runDiff(const CliOptions& opt) {
    if (opt.diffPathA.empty() || opt.diffPathB.empty()) {
        std::cerr << "error: --diff requires two input files\n";
        return 2;
    }
    if (!opt.path.empty()) {
        std::cerr << "error: --diff takes its own A and B operands; "
                     "no positional input file\n";
        return 2;
    }

    DiffSide a, b;
    if (const int rc = loadDiffSide(opt, opt.diffPathA, opt.imageMode, a))
        return rc;
    if (const int rc = loadDiffSide(opt, opt.diffPathB, opt.imageMode, b))
        return rc;

    std::vector<const dc::ElfSymbol*> symsA, symsB;
    collectDiffFunctions(a, symsA);
    collectDiffFunctions(b, symsB);
    if (symsA.empty() || symsB.empty()) {
        std::cerr << "error: --diff: no functions found\n";
        return 1;
    }

    // --diff-limit 0 explicitly means "no cap" (default is 256).
    const size_t limit =
        opt.diffLimit == 0 ? static_cast<size_t>(-1) : opt.diffLimit;
    std::vector<dc::Addr> addrsA, addrsB;
    std::vector<dc::FuncFeature> featsA =
        extractDiffFeatures(a, symsA, limit, addrsA);
    std::vector<dc::FuncFeature> featsB =
        extractDiffFeatures(b, symsB, limit, addrsB);
    if (featsA.empty() || featsB.empty()) {
        std::cerr << "error: --diff: no functions could be lifted\n";
        return 1;
    }

    if (a.arch != b.arch) {
        std::cerr << "diff: arch mismatch (" << static_cast<int>(a.arch)
                  << " vs " << static_cast<int>(b.arch)
                  << ") — cross-arch pairs are never matched\n";
    }

    dc::BsimMatchOptions mopt;
    mopt.minScore = opt.diffMinScore;
    std::vector<dc::Match> misses;
    // --diff-lsh swaps the exhaustive anchor-index candidate generation
    // for BsimIndex band retrieval; pair scoring is identical either
    // way (scoreFunctionPair mirrors matchFunctions' verification).
    const std::vector<dc::Match> matches =
        opt.diffLsh ? diffLshMatches(featsA, featsB, mopt, &misses)
                    : dc::matchFunctions(featsA, featsB, mopt, &misses);
    const dc::MatchStats stats =
        dc::summarizeMatches(featsA, featsB, matches);

    if (opt.diffJson) {
        printDiffJson(opt, a, b, limit, featsA, featsB, addrsA, addrsB,
                      matches, misses);
    } else {
        for (const dc::Match& m : matches) {
            const dc::FuncFeature& fa = featsA[m.queryIndex];
            const dc::FuncFeature& fb = featsB[m.candidateIndex];
            std::cout << hexAddr(addrsA[m.queryIndex]) << " " << fa.name
                      << " <-> " << hexAddr(addrsB[m.candidateIndex]) << " "
                      << fb.name << "  score=" << std::fixed
                      << std::setprecision(3) << m.score
                      << " dir=" << directionName(m.direction)
                      << (m.exact ? " exact" : "") << "\n";
        }
    }
    std::cerr << "diff: " << opt.diffPathA << " (" << featsA.size()
              << " features) <-> " << opt.diffPathB << " ("
              << featsB.size() << " features)"
              << (opt.diffLsh ? " [lsh]" : "")
              << ": " << matches.size()
              << " matches (min-score=" << opt.diffMinScore
              << ", limit=" << limit << ")"
              << " [matched " << stats.matchedQueries << "/" << stats.queries
              << " queries (" << std::fixed << std::setprecision(1)
              << stats.queryCoverage * 100.0 << "%), "
              << stats.matchedCandidates << "/" << stats.candidates
              << " candidates (" << stats.candidateCoverage * 100.0
              << "%); exact=" << stats.exactCount
              << ", both=" << stats.directionCount[0]
              << ", fwd=" << stats.directionCount[1]
              << ", rev=" << stats.directionCount[2]
              << ", best=" << std::fixed << std::setprecision(3)
              << stats.bestScore << "]\n";

    // Closest-miss report: for each unmatched query, the best candidate
    // that fell below min-score — distinguishes "almost matched"
    // (renamed/recompiled variants worth a lower --min-score) from
    // "genuinely absent" functions. Capped so huge images stay terse.
    // (JSON mode already emitted its own capped misses array.)
    if (!opt.diffJson) {
        const std::vector<const dc::Match*> um =
            unmatchedMisses(matches, misses, featsA.size());
        if (!um.empty()) {
            std::cerr << "diff: closest misses (unmatched queries, "
                      << um.size() << " total, top "
                      << std::min<size_t>(um.size(), 8) << "):\n";
            for (size_t i = 0; i < um.size() && i < 8; ++i) {
                const dc::Match& m = *um[i];
                std::cerr << "  " << hexAddr(addrsA[m.queryIndex]) << " "
                          << featsA[m.queryIndex].name << " <-> "
                          << hexAddr(addrsB[m.candidateIndex]) << " "
                          << featsB[m.candidateIndex].name
                          << "  score=" << std::fixed << std::setprecision(3)
                          << m.score << " dir=" << directionName(m.direction)
                          << "\n";
            }
        }
    }
    return 0;
}

}  // namespace clidetail
}  // namespace dc
