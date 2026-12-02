// --meta-export / --meta-import: Lumina-style function-metadata
// database (JSON lines, "dc-funcmeta" v1).
//
// The DB is a thin provenance wrapper over the .resig masked byte-pattern
// engine (dc/resig.hpp): each line carries one function's resig pattern
// (bytes + significance mask + CRC-16), its recovered name, source
// address/size, and arch id. Export runs dc::buildResig per function so
// the entries are byte-identical to what --sig/re-siggen produce;
// import rebuilds a ResigBundle and reuses the whole --sig match +
// fallback-rename path (matchSigCorpusAny/applySigHitNames/
// applySigHitNamesToDb), so name precedence is exactly the --sig rule:
// only synthesized sub_*/entry fallbacks are upgraded, every explicit
// naming channel wins.
//
// Format (one JSON object per line, dc::Json subset):
//   {"format":"dc-funcmeta","version":1}            <- header, line 1
//   {"name":"add","addr":"0x00001004","size":16,
//    "arch":0,"crc":4660,"pat":"<hex>","mask":"<hex>",
//    "types":"<hex>"}                          <- optional
// arch is the numeric dc::ArchId; addr is a "0x"-hex string (source
// provenance only — matching is position-independent); size is the
// source function extent in bytes (0 = unknown). pat/mask are lowercase
// hex of the resig pattern/significance mask. tails/features/tailRefs
// are NOT exported: tail references are positional within one bundle
// and meaningless across databases (documented limitation).
//
// "types" (v1 extension, additive — old records simply lack it and old
// readers ignore it) is lowercase hex of a functions.proto extras blob
// (dc::serializeFunctionExtras) carrying the function's recovered TYPE
// channels only: signature override, per-register struct layouts,
// register names, and frame slots. Source locations and line marks are
// deliberately not exported. The blob is bounded (<= 48 KiB decoded);
// records with no type channels omit the field entirely.
//
// Match semantics: matchResig's kept-byte agreement >= 0.90 with the
// CRC-16 prefilter — exact-pattern self-matches score 1.0. Ambiguity:
// when several DB entries match the same target address at the SAME
// top score with DIFFERENT names, the address is skipped entirely and
// counted (a weaker second match never vetoes a stronger unique best).
// No match is silent; per-address best-score-wins otherwise.

#include "cli_internal.hpp"

#include "dc/db.hpp"        // ReprojDb (runMetaExportFromDb)
#include "dc/rpcproto.hpp"  // Json/JsonParser/jsonDump

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace dc {
namespace clidetail {
namespace {

constexpr char kMetaFormat[] = "dc-funcmeta";
constexpr uint32_t kMetaVersion = 1;
constexpr size_t kMaxMetaEntries = 1u << 20;
constexpr size_t kMaxMetaPatLen = 4096;
constexpr size_t kMaxMetaNameLen = 1024;
// Decoded "types" payload cap (functions.proto extras blob). 48 KiB is
// generous — real per-function extras are hundreds of bytes.
constexpr size_t kMaxMetaTypesBytes = 48 * 1024;

std::string hexEncode(const std::vector<uint8_t>& v) {
    static const char* digs = "0123456789abcdef";
    std::string s;
    s.reserve(v.size() * 2);
    for (uint8_t b : v) {
        s += digs[b >> 4];
        s += digs[b & 0x0F];
    }
    return s;
}

bool hexDecode(const std::string& s, std::vector<uint8_t>& out) {
    if (s.size() % 2 != 0) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.clear();
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        const int hi = nib(s[i]), lo = nib(s[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

// Json Num or Str -> uint64 ("0x"-hex strings and decimal both parse).
bool jsonUint(const Json& j, uint64_t& v) {
    if (j.type == Json::Type::Num) {
        const std::string& raw =
            j.numRaw.empty() ? std::to_string(j.number) : j.numRaw;
        char* end = nullptr;
        v = std::strtoull(raw.c_str(), &end, 0);
        return end != raw.c_str();
    }
    if (j.type == Json::Type::Str) {
        char* end = nullptr;
        v = std::strtoull(j.str.c_str(), &end, 0);
        return end != j.str.c_str() && *end == '\0';
    }
    return false;
}

// Names worth carrying cross-binary: real recovered names only. The
// synthesized fallbacks ("entry", "sub_<hex>/<dec>", generated-namespace
// spellings) encode the SOURCE address — useless on another binary and
// skipped by every import-side rename gate anyway.
bool metaExportableName(const std::string& name, Addr addr) {
    if (name.empty()) return false;
    if (isSigFallbackName(name, addr)) return false;
    if (isGeneratedSymbolName(name) ||
        isGeneratedSymbolName(sanitizeName(name))) {
        return false;
    }
    return true;
}

// True when the extras carry at least one TYPE channel worth exporting
// (source locations / line marks are not type info and never seed).
bool extrasHasTypes(const FunctionExtras& e) {
    return e.sig.has_value() || !e.structs.empty() ||
           !e.regNames.empty() || !e.frameSlots.empty();
}

// "0x%llx" — same spelling db.cpp's editHex() uses for fn_type_ meta
// keys (kept local: dbemit.cpp's dbHex is anonymous-namespace).
std::string metaHexAddr(Addr addr) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%llx",
                  static_cast<unsigned long long>(addr));
    return buf;
}

// Collect the emit-channel type overrides for one address into the
// functions.proto extras shape (type channels only — loc/marks are
// never populated here).
FunctionExtras collectExportExtras(Addr addr, const MetaExportTypes& t) {
    FunctionExtras e;
    if (t.sig) {
        const auto it = t.sig->find(addr);
        if (it != t.sig->end()) e.sig = it->second;
    }
    if (t.structs) {
        const auto it = t.structs->find(addr);
        if (it != t.structs->end()) e.structs = it->second;
    }
    if (t.regNames) {
        const auto it = t.regNames->find(addr);
        if (it != t.regNames->end()) e.regNames = it->second;
    }
    if (t.frameSlots) {
        const auto it = t.frameSlots->find(addr);
        if (it != t.frameSlots->end()) e.frameSlots = it->second;
    }
    return e;
}

// Shared export tail: build one resig entry per target (single-target
// bundle calls keep entry<->target pairing exact — the multi-target
// buildResig overload skips failures, which would misalign the addr
// provenance records), then write the JSON-lines file. `typeSeeds`
// (optional) maps target address -> functions.proto-format extras;
// matching records gain a "types" hex field.
int exportMetaTargets(const std::string& outPath,
                      const ProgramView& view,
                      const std::vector<SigBuildTarget>& targets,
                      size_t nameSkipped,
                      const std::unordered_map<Addr, FunctionExtras>*
                          typeSeeds = nullptr) {
    ResigBuildOptions bopt;
    ResigBundle bundle;
    bundle.version = 2;
    std::vector<Addr> addrs;
    std::vector<uint64_t> sizes;
    size_t failed = 0;
    for (const SigBuildTarget& t : targets) {
        auto one = buildResig(view, std::vector<SigBuildTarget>{t}, bopt);
        if (!one || one->entries.empty()) {
            ++failed;
            continue;
        }
        bundle.entries.push_back(std::move(one->entries.front()));
        addrs.push_back(t.addr);
        sizes.push_back(t.size);
    }
    // tailRefs are positional within the source bundle only; drop them
    // (the codec would serialize kTailRefNone anyway and the JSON
    // format does not carry them at all).
    for (ResigEntry& e : bundle.entries) e.tailRefs.clear();

    std::ofstream out(outPath, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::cerr << "error: --meta-export " << outPath
                  << ": cannot write\n";
        return 1;
    }
    Json header = Json::objectV();
    header.set("format", Json::stringV(kMetaFormat));
    header.set("version", Json::numberV(kMetaVersion));
    out << jsonDump(header) << "\n";
    size_t typed = 0;
    for (size_t i = 0; i < bundle.entries.size(); ++i) {
        const ResigEntry& e = bundle.entries[i];
        Json row = Json::objectV();
        row.set("name", Json::stringV(e.name));
        char addrBuf[24];
        std::snprintf(addrBuf, sizeof(addrBuf), "0x%llx",
                      static_cast<unsigned long long>(addrs[i]));
        row.set("addr", Json::stringV(addrBuf));
        row.set("size", Json::numberV(static_cast<double>(sizes[i])));
        row.set("arch", Json::numberV(static_cast<double>(
                                     static_cast<uint8_t>(e.arch))));
        row.set("crc", Json::numberV(e.crc));
        row.set("pat", Json::stringV(hexEncode(e.bytes)));
        row.set("mask", Json::stringV(hexEncode(e.mask)));
        if (typeSeeds) {
            const auto it = typeSeeds->find(addrs[i]);
            if (it != typeSeeds->end() && extrasHasTypes(it->second)) {
                auto blob = serializeFunctionExtras(it->second);
                if (blob && blob->size() <= kMaxMetaTypesBytes) {
                    row.set("types", Json::stringV(hexEncode(*blob)));
                    ++typed;
                }
            }
        }
        out << jsonDump(row) << "\n";
    }
    if (!out) {
        std::cerr << "error: --meta-export " << outPath
                  << ": write failed\n";
        return 1;
    }
    std::cerr << "meta-export: " << outPath << ": "
              << bundle.entries.size() << " entries ("
              << targets.size() << " targets, " << nameSkipped
              << " name-skipped, " << failed << " build-failed, "
              << typed << " typed)\n";
    if (bundle.entries.empty()) {
        std::cerr << "warning: --meta-export " << outPath
                  << ": no signatures produced\n";
    }
    return 0;
}

}  // namespace

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

int runMetaExport(const CliOptions& opt, const ProgramView& view,
                  const std::vector<const ElfSymbol*>& functions,
                  const MetaExportTypes* types,
                  const std::unordered_map<Addr, std::string>*
                      nameOverrides) {
    if (opt.metaExportPath.empty()) return 0;
    std::vector<SigBuildTarget> targets;
    std::unordered_map<Addr, FunctionExtras> typeSeeds;
    std::unordered_set<Addr> seen;
    size_t nameSkipped = 0;
    for (const ElfSymbol* s : functions) {
        if (!s || s->value == 0 || !seen.insert(s->value).second) continue;
        // Post-list renames (plugin rename_function session overrides)
        // win over the symbol-table spelling — same precedence the
        // emitter gives them via flushMutations' fn.name rewrite.
        std::string name = s->name;
        if (nameOverrides) {
            const auto nit = nameOverrides->find(s->value);
            if (nit != nameOverrides->end()) name = nit->second;
        }
        if (!metaExportableName(name, s->value)) {
            ++nameSkipped;
            continue;
        }
        SigBuildTarget t;
        t.addr = s->value;
        t.name = std::move(name);
        t.size = s->size;
        targets.push_back(std::move(t));
        if (types) {
            FunctionExtras e = collectExportExtras(s->value, *types);
            if (extrasHasTypes(e)) typeSeeds[s->value] = std::move(e);
        }
    }
    return exportMetaTargets(opt.metaExportPath, view, targets,
                             nameSkipped,
                             typeSeeds.empty() ? nullptr : &typeSeeds);
}

// --meta-export with --reproj: names come from the database's functions
// table (which carries analyst renames and --sig/--db-rename results),
// bytes from the analyzed ProgramView. Rows whose name is still a
// fallback spelling fall back to the strongest symbol name at the
// address before being skipped.
int runMetaExportFromDb(ReprojDb& db, const ProgramView& view,
                        const std::string& outPath) {
    auto rows = db.functions();
    if (!rows) {
        std::cerr << "error: --meta-export: " << rows.error << "\n";
        return 1;
    }
    std::vector<SigBuildTarget> targets;
    std::unordered_map<Addr, FunctionExtras> typeSeeds;
    std::unordered_set<Addr> seen;
    size_t nameSkipped = 0;
    for (const FunctionRow& row : *rows) {
        if (row.addr == 0 || !seen.insert(row.addr).second) continue;
        std::string name = row.name;
        if (!metaExportableName(name, row.addr)) {
            // Try the strongest symbol-table name at this address.
            name.clear();
            if (auto syms = db.symbolsAt(row.addr); syms) {
                for (const Symbol& s : *syms) {
                    if (metaExportableName(s.name, row.addr)) {
                        name = s.name;
                        break;
                    }
                }
            }
        }
        if (name.empty()) {
            ++nameSkipped;
            continue;
        }
        SigBuildTarget t;
        t.addr = row.addr;
        t.name = std::move(name);
        t.size = row.end > row.addr ? row.end - row.addr : 0;
        targets.push_back(std::move(t));

        // Type payload: functions.proto extras (struct layouts, reg
        // names, frame slots — loc/marks are not type info) plus the
        // retype signature. The fn_type_ meta -> types blob is the
        // authoritative signature channel in .reproj; a proto-carried
        // sig only seeds when no retype exists.
        FunctionExtras ex;
        if (auto fex = db.functionExtras(row.addr); fex && fex->has_value()) {
            const FunctionExtras& cur = **fex;
            ex.structs = cur.structs;
            ex.regNames = cur.regNames;
            ex.frameSlots = cur.frameSlots;
            ex.sig = cur.sig;
        }
        if (auto tidMeta = db.getMeta("fn_type_" + metaHexAddr(row.addr));
            tidMeta && tidMeta->has_value()) {
            try {
                const uint64_t tid = std::stoull(**tidMeta, nullptr, 10);
                if (auto blob = db.getType(tid);
                    blob && blob->has_value() && !blob->value().empty()) {
                    const std::vector<uint8_t>& bytes = blob->value();
                    const std::string sig(reinterpret_cast<const char*>(
                                              bytes.data()),
                                          bytes.size());
                    dc::SigOverride ov;
                    std::string sigError;
                    if (parseSigOverride(sig, ov, sigError)) {
                        ex.sig = std::move(ov);
                    }
                }
            } catch (...) {
                // Unparseable meta value: fall through with proto sig.
            }
        }
        if (extrasHasTypes(ex)) typeSeeds[row.addr] = std::move(ex);
    }
    return exportMetaTargets(outPath, view, targets, nameSkipped,
                             typeSeeds.empty() ? nullptr : &typeSeeds);
}

// ---------------------------------------------------------------------------
// Codec (JSON lines — see header comment for the format contract)
// ---------------------------------------------------------------------------

// `typeSeeds` (optional out) receives one slot per bundle entry,
// parallel to ResigBundle::entries: the raw "types" payload bytes, or
// empty when the record carried none. Payloads are validated here
// (hex + functions.proto codec + size cap) so consumers can trust them.
Result<ResigBundle> loadMetaDbFile(
    const std::string& path,
    std::vector<std::vector<uint8_t>>* typeSeeds = nullptr) {
    std::ifstream f(path, std::ios::binary);
    if (!f)
        return Result<ResigBundle>::failure("cannot open " + path);
    const std::string data((std::istreambuf_iterator<char>(f)),
                           std::istreambuf_iterator<char>());

    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos <= data.size()) {
        const size_t nl = data.find('\n', pos);
        std::string line = data.substr(
            pos, nl == std::string::npos ? std::string::npos : nl - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) lines.push_back(std::move(line));
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    if (lines.empty())
        return Result<ResigBundle>::failure(path + ": empty file");

    Json header;
    if (!JsonParser::parse(lines[0], header) ||
        header.type != Json::Type::Obj)
        return Result<ResigBundle>::failure(path + ": bad header JSON");
    const Json* fmt = header.find("format");
    const Json* ver = header.find("version");
    uint64_t version = 0;
    if (!fmt || fmt->type != Json::Type::Str || fmt->str != kMetaFormat ||
        !ver || !jsonUint(*ver, version) || version != kMetaVersion)
        return Result<ResigBundle>::failure(
            path + ": not a dc-funcmeta v1 database");

    if (lines.size() - 1 > kMaxMetaEntries)
        return Result<ResigBundle>::failure(path + ": too many entries");

    ResigBundle bundle;
    bundle.version = 2;
    bundle.entries.reserve(lines.size() - 1);
    for (size_t i = 1; i < lines.size(); ++i) {
        Json row;
        if (!JsonParser::parse(lines[i], row) ||
            row.type != Json::Type::Obj)
            return Result<ResigBundle>::failure(
                path + ": bad JSON on line " + std::to_string(i + 1));
        const Json* name = row.find("name");
        const Json* pat = row.find("pat");
        const Json* mask = row.find("mask");
        const Json* crc = row.find("crc");
        const Json* arch = row.find("arch");
        uint64_t crcV = 0, archV = 0;
        if (!name || name->type != Json::Type::Str || name->str.empty() ||
            name->str.size() > kMaxMetaNameLen || !pat ||
            pat->type != Json::Type::Str || !mask ||
            mask->type != Json::Type::Str || !crc ||
            !jsonUint(*crc, crcV) || crcV > 0xFFFF || !arch ||
            !jsonUint(*arch, archV) || archV > 0xFF)
            return Result<ResigBundle>::failure(
                path + ": malformed entry on line " + std::to_string(i + 1));
        ResigEntry e;
        e.name = name->str;
        e.arch = static_cast<ArchId>(archV);
        e.crc = static_cast<uint16_t>(crcV);
        if (!hexDecode(pat->str, e.bytes) ||
            !hexDecode(mask->str, e.mask) || e.bytes.empty() ||
            e.bytes.size() > kMaxMetaPatLen || e.mask.size() != e.bytes.size())
            return Result<ResigBundle>::failure(
                path + ": bad pattern on line " + std::to_string(i + 1));
        std::vector<uint8_t> typesBlob;
        const Json* types = row.find("types");
        if (types) {
            // Optional v1 extension: hex functions.proto extras blob.
            // Absent = no type info; present-but-malformed fails the
            // line like every other field (strict codec).
            if (types->type != Json::Type::Str ||
                types->str.size() > kMaxMetaTypesBytes * 2)
                return Result<ResigBundle>::failure(
                    path + ": bad types field on line " +
                        std::to_string(i + 1));
            if (!hexDecode(types->str, typesBlob) ||
                typesBlob.empty() || typesBlob.size() > kMaxMetaTypesBytes ||
                !deserializeFunctionExtras(typesBlob))
                return Result<ResigBundle>::failure(
                    path + ": bad types payload on line " +
                        std::to_string(i + 1));
        }
        if (typeSeeds) typeSeeds->push_back(std::move(typesBlob));
        bundle.entries.push_back(std::move(e));
    }
    return Result<ResigBundle>::success(std::move(bundle));
}

// ---------------------------------------------------------------------------
// Import: load -> match -> ambiguity filter (application is per-site —
// ELF symbols, --image discovery list, or .reproj symbol table)
// ---------------------------------------------------------------------------

std::vector<SigHit> filterAmbiguousMetaHits(const std::vector<SigHit>& hits,
                                            size_t& ambiguous) {
    ambiguous = 0;
    if (hits.empty()) return hits;
    // hits arrive score-sorted (best first). Group indices by address;
    // an address is ambiguous when its top-scoring hits carry more than
    // one distinct name — every hit for it is then dropped.
    std::unordered_map<Addr, std::vector<size_t>> byAddr;
    for (size_t i = 0; i < hits.size(); ++i) byAddr[hits[i].addr].push_back(i);
    std::vector<char> drop(hits.size(), 0);
    for (const auto& [addr, idxs] : byAddr) {
        (void)addr;
        const double top = hits[idxs.front()].score;
        std::unordered_set<std::string> topNames;
        for (size_t i : idxs) {
            if (hits[i].score != top) break;  // sorted: rest are weaker
            topNames.insert(hits[i].name);
        }
        if (topNames.size() > 1) {
            ++ambiguous;
            for (size_t i : idxs) drop[i] = 1;
        }
    }
    std::vector<SigHit> kept;
    kept.reserve(hits.size());
    for (size_t i = 0; i < hits.size(); ++i)
        if (!drop[i]) kept.push_back(hits[i]);
    return kept;
}

int runMetaImportMatch(const std::string& path,
                       const dc::ProgramView& view,
                       MetaImportOutcome& out) {
    out = MetaImportOutcome{};
    std::vector<std::vector<uint8_t>> typeSeeds;
    auto bundle = loadMetaDbFile(path, &typeSeeds);
    if (!bundle) {
        std::cerr << "error: --meta-import " << path << ": "
                  << bundle.error << "\n";
        return 1;
    }
    out.corpus.isResig = true;
    out.corpus.resig = std::move(bundle.value);
    auto hits = matchSigCorpusAny(view, out.corpus);
    if (!hits) {
        std::cerr << "error: --meta-import " << path << ": "
                  << hits.error << "\n";
        return 1;
    }
    out.hits = filterAmbiguousMetaHits(*hits, out.ambiguous);
    out.typeSeeds = std::move(typeSeeds);
    return 0;
}

// "meta: FILE: E entries (A for arch X), M matched, R renamed,
// Q ambiguous skipped" + one "meta: name @ 0xADDR score=0.NN" line per
// surviving match — the --sig report shape with meta: labels.
void printMetaMatchReport(const std::string& path,
                          const SigCorpusAny& corpus,
                          const std::vector<SigHit>& hits, size_t ambiguous,
                          size_t renamed, dc::ArchId arch) {
    size_t forArch = 0;
    for (const ResigEntry& e : corpus.resig.entries)
        if (e.arch == arch) ++forArch;
    std::unordered_set<Addr> matched;
    for (const SigHit& h : hits) matched.insert(h.addr);
    std::cerr << "meta: " << path << ": " << corpus.resig.entries.size()
              << " entries (" << forArch << " for arch "
              << dc::archTag(arch) << "), " << matched.size()
              << " matched, " << renamed << " renamed, " << ambiguous
              << " ambiguous skipped\n";
    for (const SigHit& h : hits) {
        char score[32];
        std::snprintf(score, sizeof(score), "%.2f", h.score);
        std::cerr << "meta: " << h.name << " @ 0x" << std::hex
                  << static_cast<unsigned long long>(h.addr) << std::dec
                  << " score=" << score << "\n";
    }
}

namespace {

// Fallback-only SigOverride merge: adopt `src` fields only where `dst`
// is unset, mirroring the field-wise precedence the DWARF/project merge
// uses (an explicit retType/params claim always wins over the seed).
bool seedSigFallback(SigOverride& dst, const SigOverride& src) {
    bool changed = false;
    if (!dst.hasRetType && src.hasRetType) {
        dst.hasRetType = true;
        dst.retType = src.retType;
        changed = true;
    }
    if (!dst.hasParams && src.hasParams) {
        dst.hasParams = true;
        dst.params = src.params;
        dst.variadic = src.variadic;
        changed = true;
    }
    // A `void` spec carries no retType: adopt returnsValue=false only
    // when dst has no return-type claim of its own.
    if (!src.returnsValue && dst.returnsValue && !dst.hasRetType) {
        dst.returnsValue = false;
        changed = true;
    }
    return changed;
}

// Merge `seed` into `cur` fill-if-absent (per channel; structs/regNames
// per register). Returns true when anything changed. `sigBlocked`
// suppresses only the signature channel (an authoritative fn_type_
// retype already exists in the db).
bool mergeExtrasFallback(FunctionExtras& cur, const FunctionExtras& seed,
                         bool sigBlocked) {
    bool changed = false;
    if (!sigBlocked && seed.sig) {
        SigOverride merged = cur.sig.value_or(SigOverride{});
        if (seedSigFallback(merged, *seed.sig)) {
            cur.sig = std::move(merged);
            changed = true;
        }
    }
    for (const auto& [reg, so] : seed.structs) {
        if (cur.structs.emplace(reg, so).second) changed = true;
    }
    for (const auto& [reg, nm] : seed.regNames) {
        if (cur.regNames.emplace(reg, nm).second) changed = true;
    }
    if (cur.frameSlots.empty() && !seed.frameSlots.empty()) {
        cur.frameSlots = seed.frameSlots;
        changed = true;
    }
    return changed;
}

// Best (first, score-sorted) surviving hit per target address — the
// same hit that wins the fallback rename also donates its type seed.
void collectSeedAddrs(const std::vector<SigHit>& hits,
                      const std::vector<std::vector<uint8_t>>& typeSeeds,
                      std::unordered_map<Addr, const std::vector<uint8_t>*>& out) {
    for (const SigHit& h : hits) {
        if (h.entryIndex == static_cast<size_t>(-1) ||
            h.entryIndex >= typeSeeds.size())
            continue;
        const std::vector<uint8_t>& blob = typeSeeds[h.entryIndex];
        if (blob.empty()) continue;
        out.emplace(h.addr, &blob);
    }
}

}  // namespace

bool applyMetaTypeSeed(Addr addr, std::span<const uint8_t> blob,
                       TypeOverrides& typeOverrides,
                       StructOverrides& structOverrides,
                       FnRegNames& regNames,
                       FnFrameSlots& frameSlots) {
    auto ex = deserializeFunctionExtras(blob);
    if (!ex) {
        std::cerr << "warning: --meta-import: skipping malformed types "
                     "payload at 0x" << std::hex
                  << static_cast<unsigned long long>(addr) << std::dec
                  << "\n";
        return false;
    }
    const FunctionExtras& e = *ex;
    bool changed = false;
    if (e.sig) {
        const auto it = typeOverrides.find(addr);
        SigOverride merged =
            it != typeOverrides.end() ? it->second : SigOverride{};
        if (seedSigFallback(merged, *e.sig)) {
            typeOverrides[addr] = std::move(merged);
            changed = true;
        }
    }
    for (const auto& [reg, so] : e.structs) {
        if (structOverrides[addr].emplace(reg, so).second) changed = true;
    }
    for (const auto& [reg, nm] : e.regNames) {
        if (regNames[addr].emplace(reg, nm).second) changed = true;
    }
    const auto fit = frameSlots.find(addr);
    if ((fit == frameSlots.end() || fit->second.empty()) &&
        !e.frameSlots.empty()) {
        frameSlots[addr] = e.frameSlots;
        changed = true;
    }
    return changed;
}

size_t applyMetaTypesToDb(ReprojDb& db, const MetaImportOutcome& outcome) {
    std::unordered_map<Addr, const std::vector<uint8_t>*> seeds;
    collectSeedAddrs(outcome.hits, outcome.typeSeeds, seeds);
    size_t applied = 0;
    for (const auto& [addr, blobPtr] : seeds) {
        auto fn = db.getFunction(addr);
        if (!fn || !fn->has_value()) continue;  // no row to attach to
        // An existing fn_type_ retype is authoritative for the sig
        // channel — never seed proto sig over it.
        bool sigBlocked = false;
        if (auto tid = db.getMeta("fn_type_" + metaHexAddr(addr));
            tid && tid->has_value() && !(**tid).empty())
            sigBlocked = true;
        FunctionExtras cur;
        if (auto ex = db.functionExtras(addr); ex && ex->has_value())
            cur = **ex;
        auto seed = deserializeFunctionExtras(*blobPtr);
        if (!seed) continue;  // validated at load; defensive only
        if (!mergeExtrasFallback(cur, *seed, sigBlocked)) continue;
        if (!db.setFunctionExtras(addr, cur)) continue;
        ++applied;
    }
    return applied;
}

}  // namespace clidetail
}  // namespace dc
