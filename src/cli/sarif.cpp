// SARIF 2.1.0 export for --sarif FILE (BUILD_PLAN Phase 7, export half of
// the Ghidra SarifPlugin parity slice — ingest is a later slice).
//
// What counts as a "finding" in v1 — only conditions the pipeline
// already detects for real; nothing is fabricated:
//
//   * "decompile-failed" (level error): a function symbol the build loop
//     attempted and dc::buildFunction rejected. The caller records the
//     failure verbatim (name/address/error) while iterating.
//   * "high-entropy-region" (level warning): regions reported by
//     dc::scanEntropy over the view's allocated file-backed sections —
//     the same detection --entropy prints (packed/encrypted blobs).
//
// Deliberately NOT findings: synthesized fallback names (sub_*/entry),
// function counts, or any other inventory statistics — those go into
// run.properties as metadata, not results. Binary inputs have no
// line mapping, so locations carry only artifactLocation.uri plus
// address/section details in result.properties (no region.startLine).
//
// JSON is built with dc::Json/dc::jsonDump (src/rpcproto.cpp) — the same
// dependency-free writer the --rpc wire format uses; no new JSON dep.

#include "cli_internal.hpp"

#include "dc/db.hpp"
#include "dc/entropy.hpp"
#include "dc/rpcproto.hpp"

#include <charconv>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>

namespace dc {
namespace clidetail {

namespace {

// Rule ids emitted in tool.driver.rules[] and referenced by results.
constexpr const char* kRuleDecompileFailed = "decompile-failed";
constexpr const char* kRuleHighEntropy = "high-entropy-region";

Json jstr(std::string s) { return Json::stringV(std::move(s)); }
Json jnum(double n) {
    Json j = Json::numberV(n);
    // Integral counts should not print as "3.000..."; numberV already
    // handles that via jsonDumpInto's %.0f path for |n| < 1e15.
    return j;
}

// "0x00001234" — same shape hexAddr produces but local so sarif.cpp does
// not depend on callgraph.cpp's helper ordering.
std::string sarifHex(Addr addr) {
    char buf[16];
    const auto res = std::to_chars(buf, buf + sizeof(buf), addr, 16);
    return std::string("0x") + std::string(buf, res.ptr);
}

Json makeResult(const SarifFinding& f, const std::string& uri) {
    Json result = Json::objectV();
    result.set("ruleId", jstr(f.ruleId));
    result.set("level", jstr(f.level));
    Json message = Json::objectV();
    message.set("text", jstr(f.message));
    result.set("message", std::move(message));

    Json location = Json::objectV();
    Json phys = Json::objectV();
    Json artifact = Json::objectV();
    artifact.set("uri", jstr(uri));
    phys.set("artifactLocation", std::move(artifact));
    // No physicalLocation.region: these are binary artifacts with no
    // line/column mapping. The vaddr travels in result.properties.
    location.set("physicalLocation", std::move(phys));
    Json locations = Json::arrayV();
    locations.arr.push_back(std::move(location));
    result.set("locations", std::move(locations));

    Json props = Json::objectV();
    if (f.addr != 0) props.set("address", jstr(sarifHex(f.addr)));
    if (!f.section.empty()) props.set("section", jstr(f.section));
    if (f.sizeBytes != 0) props.set("sizeBytes", jnum(f.sizeBytes));
    if (f.peakEntropy >= 0.0) props.set("peakEntropy", jnum(f.peakEntropy));
    if (props.obj.empty()) {
        // Keep the property bag absent rather than emitting {} noise.
    } else {
        result.set("properties", std::move(props));
    }
    return result;
}

Json makeRule(const char* id, const char* name, const char* desc) {
    Json rule = Json::objectV();
    rule.set("id", jstr(id));
    rule.set("name", jstr(name));
    Json shortDesc = Json::objectV();
    shortDesc.set("text", jstr(desc));
    rule.set("shortDescription", std::move(shortDesc));
    return rule;
}

}  // namespace

std::vector<SarifFinding> sarifDecompileFindings(
    const std::vector<SarifDecompileFailure>& failures) {
    std::vector<SarifFinding> out;
    out.reserve(failures.size());
    for (const SarifDecompileFailure& f : failures) {
        SarifFinding s;
        s.ruleId = kRuleDecompileFailed;
        s.level = "error";
        s.message = "function '" + f.name + "' @ " + sarifHex(f.addr) +
                    " failed to decompile: " + f.error;
        s.addr = f.addr;
        out.push_back(std::move(s));
    }
    return out;
}

std::vector<SarifFinding> sarifEntropyFindings(const ProgramView& view) {
    // Same defaults as printEntropyReport (heuristics.cpp): 256-byte
    // windows, 128-byte step, 7.0 bits/byte threshold.
    EntropyScanOptions eo;
    const std::vector<EntropyRegion> regions = scanEntropy(view, eo);
    std::vector<SarifFinding> out;
    out.reserve(regions.size());
    for (const EntropyRegion& r : regions) {
        SarifFinding s;
        s.ruleId = kRuleHighEntropy;
        s.level = "warning";
        std::string msg = "high-entropy region in section '" + r.section +
                          "' @ " + sarifHex(r.start) + " (" +
                          std::to_string(r.size) + " bytes, mean " +
                          std::to_string(r.entropy) + " bits/byte, peak " +
                          std::to_string(r.peak) + ")";
        if (r.executable) msg += " - executable section";
        s.message = std::move(msg);
        s.addr = r.start;
        s.section = r.section;
        s.sizeBytes = r.size;
        s.peakEntropy = r.peak;
        out.push_back(std::move(s));
    }
    return out;
}

int writeSarifReport(const std::string& path, const ProgramView& view,
                     const std::string& artifactPath,
                     const std::vector<SarifDecompileFailure>& failures,
                     size_t functionsAttempted, size_t functionsBuilt) {
    // artifactLocation.uri: keep the caller's spelling (relative paths
    // are legal SARIF) but normalize Windows separators to '/'.
    std::string uri = artifactPath.empty() ? "input" : artifactPath;
    for (char& c : uri) {
        if (c == '\\') c = '/';
    }

    std::vector<SarifFinding> findings = sarifDecompileFindings(failures);
    {
        std::vector<SarifFinding> entropy = sarifEntropyFindings(view);
        findings.insert(findings.end(),
                        std::make_move_iterator(entropy.begin()),
                        std::make_move_iterator(entropy.end()));
    }

    Json driver = Json::objectV();
    driver.set("name", jstr("riscv-decomp"));
    Json rules = Json::arrayV();
    rules.arr.push_back(makeRule(kRuleDecompileFailed,
                                 "DecompileFailed",
                                 "Function failed to decompile"));
    rules.arr.push_back(makeRule(kRuleHighEntropy,
                                 "HighEntropyRegion",
                                 "Possible packed/encrypted region "
                                 "(high Shannon entropy)"));
    driver.set("rules", std::move(rules));
    Json tool = Json::objectV();
    tool.set("driver", std::move(driver));

    // Inventory-level context is metadata, not findings.
    Json props = Json::objectV();
    props.set("functionsAttempted", jnum(functionsAttempted));
    props.set("functionsDecompiled", jnum(functionsBuilt));
    props.set("decompileFailures", jnum(failures.size()));
    props.set("results", jnum(findings.size()));

    Json run = Json::objectV();
    run.set("tool", std::move(tool));
    run.set("properties", std::move(props));
    Json results = Json::arrayV();
    for (const SarifFinding& f : findings) {
        results.arr.push_back(makeResult(f, uri));
    }
    run.set("results", std::move(results));

    Json runs = Json::arrayV();
    runs.arr.push_back(std::move(run));

    Json root = Json::objectV();
    root.set("$schema",
             jstr("https://json.schemastore.org/sarif-2.1.0.json"));
    root.set("version", jstr("2.1.0"));
    root.set("runs", std::move(runs));

    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::cerr << "error: cannot write SARIF report '" << path << "'\n";
        return 1;
    }
    out << jsonDump(root) << "\n";
    if (!out) {
        std::cerr << "error: failed to write SARIF report '" << path << "'\n";
        return 1;
    }
    std::cerr << "sarif: " << findings.size() << " findings -> " << path
              << "\n";
    return 0;
}

// ============================ --sarif-in import ============================
//
// Ingests an external SARIF 2.1.0 log into a .reproj database. There is no
// findings table in the db schema (and src/db.cpp is not ours to extend),
// so findings land in the comments table — the same analyst-edit surface
// --db-comment/--db-decompile already consume:
//
//   * Each result becomes one comment whose text is
//     "[sarif:<ruleId>] <level>: <message.text>" — the "[sarif:" prefix is
//     the ownership tag that makes re-import idempotent.
//   * The comment anchors at the ENTRY of the function containing the
//     result's address (functions table scan); when no function contains
//     it the raw address is used. --db-decompile's commentsInRange merge
//     then surfaces the finding inside that function's FnComments.
//   * Address extraction, in order: result.properties.address,
//     result.properties.addr, then physicalLocation.address.address —
//     each as a "0x"-hex/decimal string or a JSON number. This reads back
//     what writeSarifReport emits (properties.address), so
//     --sarif out.sarif X && --sarif-in out.sarif db.reproj round-trips.
//   * Results with no usable address (line/column-only source SARIF —
//     uri + region.startLine has no binary mapping) are skipped and
//     counted; they are NOT silently dropped.
//
// Idempotency: before writing, EVERY existing comment whose text starts
// with "[sarif:" is deleted database-wide, then the new set is added —
// re-import fully replaces prior sarif-tagged comments (latest report
// wins), while analyst comments are untouched. The whole import is one
// "sarif import" user transaction = one undo step.
//
// run.properties / rule metadata / fingerprints are not persisted (the
// comment channel has no structured fields); the SARIF file remains the
// authoritative artifact.

namespace {

// Parses a u64 address operand: explicit 0x/0X hex or decimal, no
// sign/whitespace (strtoull base-0 would read "010" as octal).
bool sarifParseAddr(const std::string& s, Addr& out) {
    if (s.empty()) return false;
    // strtoull would accept a leading '-' (wrapping to huge values).
    if (s[0] == '-' || s[0] == '+') return false;
    const bool hex = s.size() > 2 && s[0] == '0' &&
                     (s[1] == 'x' || s[1] == 'X');
    const char* const first = s.data() + (hex ? 2 : 0);
    char* endp = nullptr;
    const unsigned long long v = std::strtoull(first, &endp, hex ? 16 : 10);
    if (endp == first || (endp && *endp != '\0')) return false;
    out = static_cast<Addr>(v);
    return true;
}

// Reads an address out of a SARIF string ("0x.."/decimal) or number
// (integer literal preferred via numRaw so >2^53 ids stay exact).
bool sarifJsonAddr(const Json& v, Addr& out) {
    if (v.type == Json::Type::Str) return sarifParseAddr(v.str, out);
    if (v.type == Json::Type::Num) {
        if (!v.numRaw.empty() && sarifParseAddr(v.numRaw, out)) return true;
        if (v.number >= 0.0 && v.number <=
                                 static_cast<double>(
                                     std::numeric_limits<Addr>::max())) {
            out = static_cast<Addr>(v.number);
            return true;
        }
    }
    return false;
}

const Json* sarifFindStr(const Json& obj, const char* key) {
    const Json* v = obj.find(key);
    return (v && v->type == Json::Type::Str) ? v : nullptr;
}

// Extracts the result's anchor address: properties.address, then
// properties.addr, then locations[0].physicalLocation.address.address
// (the SARIF `address` object shape used by some binary scanners).
bool sarifResultAddress(const Json& result, Addr& out) {
    if (const Json* props = result.find("properties")) {
        if (props->type == Json::Type::Obj) {
            for (const char* key : {"address", "addr"}) {
                const Json* v = props->find(key);
                if (v && sarifJsonAddr(*v, out)) return true;
            }
        }
    }
    const Json* locs = result.find("locations");
    if (locs && locs->type == Json::Type::Arr && !locs->arr.empty()) {
        const Json* phys = locs->arr.front().find("physicalLocation");
        if (phys) {
            const Json* addrObj = phys->find("address");
            if (addrObj) {
                const Json* v = addrObj->find("address");
                if (v && sarifJsonAddr(*v, out)) return true;
                // Tolerate a bare-string address object too.
                if (sarifJsonAddr(*addrObj, out)) return true;
            }
        }
    }
    return false;
}

// Collapses whitespace runs (incl. newlines) so a finding stays one
// comment line.
std::string sarifOneLine(std::string s) {
    std::string out;
    out.reserve(s.size());
    bool ws = false;
    for (char c : s) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            ws = true;
        } else {
            if (ws && !out.empty()) out.push_back(' ');
            ws = false;
            out.push_back(c);
        }
    }
    return out;
}

int sarifImportOne(const std::string& sarifPath, const std::string& dbPath) {
    std::ifstream in(sarifPath, std::ios::binary);
    if (!in) {
        std::cerr << "error: --sarif-in: cannot read '" << sarifPath << "'\n";
        return 1;
    }
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    Json root;
    if (!JsonParser::parse(text, root)) {
        std::cerr << "error: --sarif-in: '" << sarifPath
                  << "' is not valid JSON\n";
        return 1;
    }
    const Json* runs = root.find("runs");
    if (!runs || runs->type != Json::Type::Arr) {
        std::cerr << "error: --sarif-in: '" << sarifPath
                  << "' has no runs[] array (not a SARIF log?)\n";
        return 1;
    }
    if (const Json* ver = sarifFindStr(root, "version")) {
        if (ver->str != "2.1.0") {
            std::cerr << "warning: --sarif-in: SARIF version '" << ver->str
                      << "' (expected 2.1.0); importing anyway\n";
        }
    }

    struct Pending {
        Addr addr = 0;
        std::string text;
    };
    std::vector<Pending> pending;
    size_t noAddr = 0;
    for (const Json& run : runs->arr) {
        const Json* results = run.find("results");
        if (!results || results->type != Json::Type::Arr) continue;
        for (const Json& r : results->arr) {
            Addr addr = 0;
            if (!sarifResultAddress(r, addr)) {
                ++noAddr;
                continue;
            }
            std::string rule = "unknown";
            if (const Json* rid = sarifFindStr(r, "ruleId")) {
                rule = rid->str;
            } else if (const Json* ruleObj = r.find("rule")) {
                if (const Json* rid = sarifFindStr(*ruleObj, "id"))
                    rule = rid->str;
            }
            std::string level = "warning";  // SARIF defaultResult.level
            if (const Json* lv = sarifFindStr(r, "level")) level = lv->str;
            std::string msg;
            if (const Json* message = r.find("message")) {
                if (const Json* t = sarifFindStr(*message, "text"))
                    msg = t->str;
            }
            std::string text = "[sarif:" + rule + "] " + level + ": ";
            if (msg.empty()) {
                text += "(no message)";
            } else {
                text += sarifOneLine(msg);
            }
            pending.push_back({addr, std::move(text)});
        }
    }

    std::error_code ec;
    if (!std::filesystem::exists(dbPath, ec) || ec) {
        std::cerr << "error: --sarif-in: no such file '" << dbPath << "'\n";
        return 1;
    }
    auto opened = ReprojDb::open(dbPath);
    if (!opened) {
        std::cerr << "error: " << opened.error << "\n";
        return 1;
    }
    ReprojDb db = std::move(opened.value);

    // Snap each result address to its containing function's entry so the
    // comment lands where --db-decompile's extent scan attributes it.
    auto fns = db.functions();
    if (!fns) {
        std::cerr << "error: " << fns.error << "\n";
        return 1;
    }
    auto anchorFor = [&](Addr a) -> Addr {
        Addr best = a;
        for (const FunctionRow& fr : *fns) {
            if (fr.addr > a) break;  // ordered by entry address
            const bool inside =
                fr.end > fr.addr ? (a >= fr.addr && a < fr.end)
                                 : (a == fr.addr);
            if (inside) best = fr.addr;
        }
        return best;
    };

    std::map<Addr, std::vector<std::string>> byAddr;
    for (const Pending& p : pending) {
        byAddr[anchorFor(p.addr)].push_back(p.text);
    }

    if (auto r = db.beginUserTransaction("sarif import"); !r) {
        std::cerr << "error: " << r.error << "\n";
        return 1;
    }
    bool ok = true;
    // Idempotent replace: drop every prior sarif-tagged comment first.
    {
        // commentsInRange binds its bounds as int64_t, so the widest
        // usable end is INT64_MAX (UINT64_MAX would bind as -1).
        auto all = db.commentsInRange(
            0, static_cast<Addr>(std::numeric_limits<int64_t>::max()));
        if (!all) {
            std::cerr << "error: " << all.error << "\n";
            ok = false;
        } else {
            for (const Comment& c : *all) {
                if (c.text.rfind("[sarif:", 0) != 0) continue;
                auto del = db.deleteComment(c.id);
                if (!del) {
                    std::cerr << "error: " << del.error << "\n";
                    ok = false;
                    break;
                }
            }
        }
    }
    size_t written = 0;
    if (ok) {
        for (const auto& [addr, lines] : byAddr) {
            for (const std::string& line : lines) {
                auto id = db.addComment(addr, kCommentEol, line);
                if (!id) {
                    std::cerr << "error: " << id.error << "\n";
                    ok = false;
                    break;
                }
                ++written;
            }
            if (!ok) break;
        }
    }
    if (!ok) {
        db.rollback();
        return 1;
    }
    if (auto r = db.commit(); !r) {
        std::cerr << "error: " << r.error << "\n";
        return 1;
    }
    std::cerr << "sarif-in: " << sarifPath << " -> " << dbPath << ": "
              << written << " comment(s) at " << byAddr.size()
              << " address(es) from " << pending.size() << " addressed "
              << "result(s); " << noAddr << " result(s) skipped (no "
              << "address)\n";
    return 0;
}

}  // namespace

int runSarifImport(const CliOptions& opt) {
    for (const auto& [sarifPath, dbPath] : opt.sarifInOps) {
        const int rc = sarifImportOne(sarifPath, dbPath);
        if (rc != 0) return rc;
    }
    return 0;
}

}  // namespace clidetail
}  // namespace dc
