// Signature corpus builder (see include/dc/sigdb.hpp). Composes over
// sig.hpp's exportSignatureRange — all decode/normalize/feature work
// stays in sig.cpp; this file owns candidate enumeration, extent
// hints, corpus merge/dedup, and text emission.

#include "dc/sigdb.hpp"

#include <fstream>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace dc {
namespace {

// Candidate enumeration shared with matchSignatures: defined function
// symbols plus traversal-discovered symbols, deduped by entry address
// (first wins).
std::vector<SigBuildTarget> viewTargets(const ProgramView& view,
                                        size_t maxFunctions) {
    std::vector<SigBuildTarget> out;
    std::unordered_set<Addr> seen;
    auto add = [&](Addr addr, const std::string& name, Addr size) {
        if (addr == 0 || !seen.insert(addr).second) return;
        if (maxFunctions != 0 && out.size() >= maxFunctions) return;
        out.push_back({addr, name, size});
    };
    for (const ElfSymbol* s : view.functions())
        add(s->value, s->name, s->size);
    for (const ElfSymbol& s : view.discoveredSymbols())
        add(s.value, s.name, s.size);
    return out;
}

Result<SigCorpus> buildSignaturesImpl(
    const ProgramView& view, std::vector<SigBuildTarget> targets,
    const SigBuildOptions& opt, SigBuildStats* stats) {
    SigBuildStats local;
    SigBuildStats& st = stats ? *stats : local;
    st = SigBuildStats{};

    SigExtractOptions ex;
    ex.maxInsns = opt.maxInsns;
    ex.stopAtReturn = opt.stopAtReturn;

    SigCorpus corpus;
    std::unordered_set<Addr> seenAddr;
    for (const SigBuildTarget& t : targets) {
        if (t.addr == 0 || !seenAddr.insert(t.addr).second) continue;
        const Addr end = t.size != 0 && t.addr + t.size > t.addr
                             ? t.addr + t.size
                             : 0;  // 0 -> exportSignatureRange derives
        auto sig = exportSignatureRange(view, t.addr, end, t.name, ex);
        if (!sig.ok) {
            ++st.failed;
            continue;
        }
        if (sig.value.tokens.size() < opt.minTokens) {
            ++st.skipped;
            continue;
        }
        corpus.sigs.push_back(std::move(sig.value));
        ++st.exported;
    }
    return Result<SigCorpus>::success(std::move(corpus));
}

// Merge key for exact-token dedup: arch + NUL-joined tokens (tokens
// never contain NUL or whitespace, so the join is unambiguous).
std::string tokenKey(const FuncSignature& s) {
    std::string k;
    k.push_back(static_cast<char>(s.arch));
    k.push_back('\x1f');
    for (const std::string& t : s.tokens) {
        k += t;
        k.push_back('\x1e');
    }
    return k;
}

// Name-conflict key: arch + name (names are whitespace-free in valid
// corpora; the unit separator keeps arch/name boundaries unambiguous).
std::string nameKey(const FuncSignature& s) {
    return std::to_string(static_cast<int>(s.arch)) + '\x1f' + s.name;
}

}  // namespace

Result<SigCorpus> buildSignatures(const ProgramView& view,
                                  const SigBuildOptions& opt,
                                  SigBuildStats* stats) {
    return buildSignaturesImpl(view, viewTargets(view, opt.maxFunctions),
                               opt, stats);
}

Result<SigCorpus> buildSignatures(const ProgramView& view,
                                  const std::vector<SigBuildTarget>& targets,
                                  const SigBuildOptions& opt,
                                  SigBuildStats* stats) {
    return buildSignaturesImpl(view, targets, opt, stats);
}

Result<SigCorpus> mergeCorpora(const SigCorpus& a, const SigCorpus& b,
                               const SigMergeOptions& opt) {
    // Pass 1: filter by minTokens, preserving corpus order (A then B).
    struct Entry {
        FuncSignature sig;
        int rank = 0;  // 0 = corpus A, 1 = corpus B
    };
    std::vector<Entry> entries;
    auto collect = [&](const SigCorpus& c, int rank) {
        for (const FuncSignature& s : c.sigs) {
            if (s.tokens.size() < opt.minTokens) continue;
            entries.push_back({s, rank});
        }
    };
    collect(a, 0);
    collect(b, 1);

    // Pass 2: exact-token dedup, first occurrence wins. Identical
    // shapes collapse before name resolution so a duplicate under a
    // different name cannot resurrect a displaced signature later.
    std::vector<Entry> deduped;
    deduped.reserve(entries.size());
    std::unordered_set<std::string> seenTok;
    seenTok.reserve(entries.size() * 2);
    for (Entry& e : entries) {
        if (!seenTok.insert(tokenKey(e.sig)).second) continue;
        deduped.push_back(std::move(e));
    }

    // Pass 3: resolve same-(arch,name) conflicts among the survivors.
    // Each name keeps the entry from the preferred corpus; within one
    // corpus the FIRST occurrence wins (strict rank comparison keeps
    // incumbents on ties).
    std::vector<Entry> named;
    named.reserve(deduped.size());
    std::unordered_map<std::string, size_t> namePos;  // key -> named idx
    namePos.reserve(deduped.size() * 2);
    for (Entry& e : deduped) {
        const std::string nk = nameKey(e.sig);
        auto it = namePos.find(nk);
        if (it == namePos.end()) {
            namePos.emplace(nk, named.size());
            named.push_back(std::move(e));
            continue;
        }
        Entry& cur = named[it->second];
        const bool takeNew = opt.preferSecond ? e.rank > cur.rank
                                              : e.rank < cur.rank;
        if (takeNew) cur = std::move(e);
    }

    SigCorpus out;
    out.sigs.reserve(named.size());
    for (Entry& e : named) out.sigs.push_back(std::move(e.sig));
    return Result<SigCorpus>::success(std::move(out));
}

Result<void> saveSigTextFile(const std::string& path,
                             const SigCorpus& corpus) {
    for (const FuncSignature& s : corpus.sigs) {
        if (s.name.empty() ||
            s.name.find_first_of(" \t\r\n") != std::string::npos)
            return Result<void>::failure(
                "sig text: name '" + s.name +
                "' contains whitespace or is empty");
    }
    const std::string text = sigCorpusToText(corpus);
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return Result<void>::failure("cannot write " + path);
    f.write(text.data(), static_cast<std::streamsize>(text.size()));
    if (!f) return Result<void>::failure("write failed: " + path);
    return Result<void>::success();
}

}  // namespace dc
