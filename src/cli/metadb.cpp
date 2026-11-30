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
//    "arch":0,"crc":4660,"pat":"<hex>","mask":"<hex>"}
// arch is the numeric dc::ArchId; addr is a "0x"-hex string (source
// provenance only — matching is position-independent); size is the
// source function extent in bytes (0 = unknown). pat/mask are lowercase
// hex of the resig pattern/significance mask. tails/features/tailRefs
// are NOT exported: tail references are positional within one bundle
// and meaningless across databases (documented limitation).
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

// Shared export tail: build one resig entry per target (single-target
// bundle calls keep entry<->target pairing exact — the multi-target
// buildResig overload skips failures, which would misalign the addr
// provenance records), then write the JSON-lines file.
int exportMetaTargets(const std::string& outPath,
                      const ProgramView& view,
                      const std::vector<SigBuildTarget>& targets,
                      size_t nameSkipped) {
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
              << " name-skipped, " << failed << " build-failed)\n";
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
                  const std::vector<const ElfSymbol*>& functions) {
    if (opt.metaExportPath.empty()) return 0;
    std::vector<SigBuildTarget> targets;
    std::unordered_set<Addr> seen;
    size_t nameSkipped = 0;
    for (const ElfSymbol* s : functions) {
        if (!s || s->value == 0 || !seen.insert(s->value).second) continue;
        if (!metaExportableName(s->name, s->value)) {
            ++nameSkipped;
            continue;
        }
        SigBuildTarget t;
        t.addr = s->value;
        t.name = s->name;
        t.size = s->size;
        targets.push_back(std::move(t));
    }
    return exportMetaTargets(opt.metaExportPath, view, targets,
                             nameSkipped);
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
    }
    return exportMetaTargets(outPath, view, targets, nameSkipped);
}

// ---------------------------------------------------------------------------
// Codec (JSON lines — see header comment for the format contract)
// ---------------------------------------------------------------------------

Result<ResigBundle> loadMetaDbFile(const std::string& path) {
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
    auto bundle = loadMetaDbFile(path);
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

}  // namespace clidetail
}  // namespace dc
