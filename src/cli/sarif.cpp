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
constexpr const char* kRuleUnresolvedIndirectJump = "unresolved-indirect-jump";
constexpr const char* kRuleUnresolvedIndirectCall = "unresolved-indirect-call";
constexpr const char* kRuleSyscallSite = "syscall-site";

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

std::vector<SarifFinding> sarifFunctionFindings(
    const std::vector<dc::Function>& built) {
    std::vector<SarifFinding> out;
    for (const dc::Function& fn : built) {
        size_t syscalls = 0;
        for (const dc::BasicBlock& bb : fn.blocks) {
            if (bb.term.kind == dc::TermKind::IndirectJump &&
                !bb.term.isSwitch) {
                SarifFinding s;
                s.ruleId = kRuleUnresolvedIndirectJump;
                s.level = "warning";
                s.message = "function '" + fn.name + "' @ " +
                            sarifHex(fn.address) +
                            " has unresolved indirect jump at " +
                            sarifHex(bb.term.insnAddr != 0 ? bb.term.insnAddr
                                                           : bb.end);
                s.addr = bb.term.insnAddr != 0 ? bb.term.insnAddr : fn.address;
                out.push_back(std::move(s));
            }
            for (const dc::Stmt& stmt : bb.stmts) {
                if (stmt.kind == dc::StmtKind::Call && stmt.callee &&
                    stmt.callee->kind != dc::Expr::Kind::Imm) {
                    SarifFinding s;
                    s.ruleId = kRuleUnresolvedIndirectCall;
                    s.level = "note";
                    s.message = "function '" + fn.name + "' @ " +
                                sarifHex(fn.address) +
                                " has unresolved indirect call in block " +
                                sarifHex(bb.start);
                    s.addr = bb.start != 0 ? bb.start : fn.address;
                    out.push_back(std::move(s));
                } else if (stmt.kind == dc::StmtKind::Syscall) {
                    ++syscalls;
                }
            }
        }
        if (syscalls > 0) {
            SarifFinding s;
            s.ruleId = kRuleSyscallSite;
            s.level = "note";
            s.message = "function '" + fn.name + "' @ " +
                        sarifHex(fn.address) + " contains " +
                        std::to_string(syscalls) + " syscall instruction(s)";
            s.addr = fn.address;
            out.push_back(std::move(s));
        }
    }
    return out;
}

int writeSarifReport(const std::string& path, const ProgramView& view,
                     const std::string& artifactPath,
                     const std::vector<SarifDecompileFailure>& failures,
                     size_t functionsAttempted, size_t functionsBuilt) {
    static const std::vector<dc::Function> kEmptyBuilt;
    return writeSarifReport(path, view, artifactPath, failures,
                            functionsAttempted, functionsBuilt, kEmptyBuilt);
}

int writeSarifReport(const std::string& path, const ProgramView& view,
                     const std::string& artifactPath,
                     const std::vector<SarifDecompileFailure>& failures,
                     size_t functionsAttempted, size_t functionsBuilt,
                     const std::vector<dc::Function>& built) {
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
    if (!built.empty()) {
        std::vector<SarifFinding> fnFindings = sarifFunctionFindings(built);
        findings.insert(findings.end(),
                        std::make_move_iterator(fnFindings.begin()),
                        std::make_move_iterator(fnFindings.end()));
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
    rules.arr.push_back(makeRule(kRuleUnresolvedIndirectJump,
                                 "UnresolvedIndirectJump",
                                 "Indirect branch target could not be "
                                 "resolved to a jump table"));
    rules.arr.push_back(makeRule(kRuleUnresolvedIndirectCall,
                                 "UnresolvedIndirectCall",
                                 "Indirect call target could not be "
                                 "resolved statically"));
    rules.arr.push_back(makeRule(kRuleSyscallSite,
                                 "SyscallSite",
                                 "Function issues one or more direct "
                                 "system calls"));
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
// Ingests an external SARIF 2.1.0 log into a .reproj database. Findings
// are DUAL-WRITTEN:
//
//   * CANONICAL: one structured row per result in the `findings` table
//     (src="sarif") — rule_id, level, message, artifact uri, the raw
//     result address, producer `ord`, and a props JSON object carrying
//     result.properties verbatim plus fingerprints/partialFingerprints.
//   * DISPLAY FALLBACK: one EOL comment per result, text
//     "[sarif:<ruleId>] <level>: <message.text>", anchored at the ENTRY
//     of the containing function — the surface re-gui's FindingsDock and
//     --db-decompile already parse. The dock predates the findings
//     table; migrating it to db.findings()/findingsInRange() is a GUI
//     lane follow-up. Until then the comment channel MUST keep being
//     written or the dock goes blank.
//
// Address extraction, in order: result.properties.address,
// result.properties.addr, then physicalLocation.address.address —
// each as a "0x"-hex/decimal string or a JSON number. This reads back
// what writeSarifReport emits (properties.address), so
// --sarif out.sarif X && --sarif-in out.sarif db.reproj round-trips.
// The findings row keeps the RAW extracted address; only the comment
// is snapped to a function entry (for --db-decompile attribution).
//   * Results with no usable address (line/column-only source SARIF —
//     uri + region.startLine has no binary mapping) are skipped and
//     counted; they are NOT silently dropped.
//   * artifact_uri comes from
//     locations[0].physicalLocation.artifactLocation.uri ("" when the
//     result carries no location).
//
// Idempotency: before writing, every findings row with src="sarif" is
// deleted (deleteFindingsBySrc) AND every existing comment whose text
// starts with "[sarif:" is deleted database-wide, then the new set is
// added — re-import fully replaces prior sarif output (latest report
// wins), while analyst comments/findings of other srcs are untouched.
// The whole import is one "sarif import" user transaction = one undo
// step (undo restores BOTH the deleted rows and removes the new ones —
// the findings table is undo-logged like every other table).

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

// artifactLocation.uri of the result's first location ("" when absent).
std::string sarifResultUri(const Json& result) {
    const Json* locs = result.find("locations");
    if (!locs || locs->type != Json::Type::Arr || locs->arr.empty())
        return {};
    const Json* phys = locs->arr.front().find("physicalLocation");
    if (!phys) return {};
    const Json* artifact = phys->find("artifactLocation");
    if (!artifact) return {};
    const Json* uri = sarifFindStr(*artifact, "uri");
    return uri ? uri->str : std::string();
}

// Builds the findings.props JSON object: the result's own `properties`
// bag verbatim (it already carries address/section/sizeBytes/
// peakEntropy for our exports), plus `fingerprints` /
// `partialFingerprints` when present. Returns "" when the result has
// neither — an absent bag stays absent rather than emitting '{}'.
std::string sarifResultPropsJson(const Json& result) {
    Json merged = Json::objectV();
    bool any = false;
    if (const Json* props = result.find("properties")) {
        if (props->type == Json::Type::Obj) {
            for (const auto& [k, v] : props->obj) {
                merged.set(k, v);
                any = true;
            }
        }
    }
    for (const char* key : {"fingerprints", "partialFingerprints"}) {
        const Json* fp = result.find(key);
        if (fp && fp->type == Json::Type::Obj && !fp->obj.empty()) {
            merged.set(key, *fp);
            any = true;
        }
    }
    return any ? jsonDump(merged) : std::string();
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
        Addr addr = 0;        // raw result address -> findings.addr
        uint32_t ord = 0;     // document order -> findings.ord
        std::string ruleId;
        std::string level;
        std::string message;  // raw message.text -> findings.message
        std::string uri;      // artifactLocation.uri -> findings.uri
        std::string propsJson;// result.properties+fingerprints -> findings.props
        std::string comment;  // "[sarif:...] level: msg" -> comments.text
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
            Pending p;
            p.addr = addr;
            p.ord = static_cast<uint32_t>(pending.size());
            p.ruleId = "unknown";
            if (const Json* rid = sarifFindStr(r, "ruleId")) {
                p.ruleId = rid->str;
            } else if (const Json* ruleObj = r.find("rule")) {
                if (const Json* rid = sarifFindStr(*ruleObj, "id"))
                    p.ruleId = rid->str;
            }
            p.level = "warning";  // SARIF defaultResult.level
            if (const Json* lv = sarifFindStr(r, "level")) p.level = lv->str;
            if (const Json* message = r.find("message")) {
                if (const Json* t = sarifFindStr(*message, "text"))
                    p.message = t->str;
            }
            p.uri = sarifResultUri(r);
            p.propsJson = sarifResultPropsJson(r);
            p.comment = "[sarif:" + p.ruleId + "] " + p.level + ": ";
            if (p.message.empty()) {
                p.comment += "(no message)";
            } else {
                p.comment += sarifOneLine(p.message);
            }
            pending.push_back(std::move(p));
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
        byAddr[anchorFor(p.addr)].push_back(p.comment);
    }

    if (auto r = db.beginUserTransaction("sarif import"); !r) {
        std::cerr << "error: " << r.error << "\n";
        return 1;
    }
    bool ok = true;
    // Idempotent replace: drop every prior sarif-tagged finding row and
    // every prior "[sarif:" comment first.
    {
        auto delF = db.deleteFindingsBySrc("sarif");
        if (!delF) {
            std::cerr << "error: " << delF.error << "\n";
            ok = false;
        }
    }
    if (ok) {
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
        for (const Pending& p : pending) {
            Finding f;
            f.addr = p.addr;
            f.ruleId = p.ruleId;
            f.level = p.level;
            f.message = p.message;
            f.uri = p.uri;
            f.propsJson = p.propsJson;
            f.src = "sarif";
            f.ord = p.ord;
            auto id = db.addFinding(f);
            if (!id) {
                std::cerr << "error: " << id.error << "\n";
                ok = false;
                break;
            }
            ++written;
        }
        if (ok) {
            for (const auto& [addr, lines] : byAddr) {
                for (const std::string& line : lines) {
                    auto id = db.addComment(addr, kCommentEol, line);
                    if (!id) {
                        std::cerr << "error: " << id.error << "\n";
                        ok = false;
                        break;
                    }
                }
                if (!ok) break;
            }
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
              << written << " finding(s) (+ " << written
              << " display comment(s)) at " << byAddr.size()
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

// ============================ --sarif-out export ============================
//
// Writes the .reproj `findings` table back out as a SARIF 2.1.0 log —
// the export half of the --sarif-in round-trip. One result per finding
// row, in findings() order (addr, ord, id):
//
//   * ruleId    <- findings.rule_id ("unknown" when empty, matching the
//                  import default)
//   * level     <- findings.level mapped onto the SARIF enum
//                  (none|note|warning|error); "info" -> "note", anything
//                  else -> "warning" with the stored value preserved in
//                  properties.dcLevel
//   * message   <- findings.message (message.text, verbatim)
//   * uri       <- findings.uri as physicalLocation.artifactLocation.uri
//   * address   <- findings.addr as BOTH properties.address ("0x.."
//                  string — the shape --sarif-in reads first) and
//                  physicalLocation.address.address, so the result
//                  re-imports to the identical row
//   * props     <- findings.props_json merged into result.properties,
//                  minus the "fingerprints"/"partialFingerprints" keys
//                  which return to their SARIF top-level homes; plus
//                  canonical address/function/functionAddress/findingId/
//                  src provenance keys
//
// Address -> function mapping: findings.addr is looked up against the
// functions table (same containment rule --sarif-in's comment anchor
// uses) and the containing function's name/entry are added to
// properties — informational only, the raw address stays authoritative.
//
// Unanchored rows (addr == 0, no uri) are NOT dropped: they export with
// no locations[] and a properties.note saying why — a SARIF consumer
// sees the finding, and a re-import counts it as "no address" exactly
// like the original line-only result did.

namespace {

// SARIF result.level enum is none|note|warning|error. The findings
// table stores the level verbatim (free-form per db.hpp); map onto the
// enum and report the producer's original via `rawOut` when remapped.
std::string sarifExportLevel(const std::string& stored,
                             std::string& rawOut) {
    rawOut.clear();
    if (stored == "none" || stored == "note" ||
        stored == "warning" || stored == "error") {
        return stored;
    }
    rawOut = stored;
    if (stored == "info") return "note";  // nearest SARIF level
    return "warning";
}

// Function row whose extent contains `a`: end > addr -> [addr, end),
// end == 0 -> exact entry match only (mirrors the --sarif-in anchorFor
// lambda). Rows arrive ordered by entry address, so the last match is
// the containing function.
const FunctionRow* sarifContainingFunction(
    const std::vector<FunctionRow>& fns, Addr a) {
    const FunctionRow* best = nullptr;
    for (const FunctionRow& fr : fns) {
        if (fr.addr > a) break;
        const bool inside =
            fr.end > fr.addr ? (a >= fr.addr && a < fr.end)
                             : (a == fr.addr);
        if (inside) best = &fr;
    }
    return best;
}

Json makeDbFindingResult(const Finding& f, const FunctionRow* fn) {
    Json result = Json::objectV();
    result.set("ruleId", jstr(f.ruleId.empty() ? "unknown" : f.ruleId));
    std::string rawLevel;
    result.set("level", jstr(sarifExportLevel(f.level, rawLevel)));
    Json message = Json::objectV();
    message.set("text", jstr(f.message));
    result.set("message", std::move(message));

    // Producer property bag verbatim, minus the keys that belong at
    // result top-level in SARIF.
    Json props = Json::objectV();
    if (!f.propsJson.empty()) {
        Json parsed;
        if (JsonParser::parse(f.propsJson, parsed) &&
            parsed.type == Json::Type::Obj) {
            for (const auto& [k, v] : parsed.obj) {
                if (k == "fingerprints" || k == "partialFingerprints") {
                    if (v.type == Json::Type::Obj && !v.obj.empty()) {
                        result.set(k, v);
                    }
                    continue;
                }
                props.set(k, v);
            }
        }
        // Malformed propsJson is ignored rather than fatal — the
        // canonical fields below still carry the finding.
    }
    if (f.addr != 0) props.set("address", jstr(sarifHex(f.addr)));
    if (fn) {
        if (!fn->name.empty()) props.set("function", jstr(fn->name));
        props.set("functionAddress", jstr(sarifHex(fn->addr)));
    }
    props.set("findingId", jnum(static_cast<double>(f.id)));
    if (!f.src.empty()) props.set("src", jstr(f.src));
    if (!rawLevel.empty()) props.set("dcLevel", jstr(rawLevel));
    if (f.addr == 0 && f.uri.empty()) {
        props.set("note", jstr("unanchored finding: no address or "
                               "artifact uri"));
    }

    if (f.addr != 0 || !f.uri.empty()) {
        Json location = Json::objectV();
        Json phys = Json::objectV();
        if (!f.uri.empty()) {
            Json artifact = Json::objectV();
            artifact.set("uri", jstr(f.uri));
            phys.set("artifactLocation", std::move(artifact));
        }
        if (f.addr != 0) {
            Json addrObj = Json::objectV();
            addrObj.set("address", jstr(sarifHex(f.addr)));
            phys.set("address", std::move(addrObj));
        }
        location.set("physicalLocation", std::move(phys));
        Json locations = Json::arrayV();
        locations.arr.push_back(std::move(location));
        result.set("locations", std::move(locations));
    }

    result.set("properties", std::move(props));
    return result;
}

int sarifExportOne(const std::string& dbPath, const std::string& outPath) {
    std::error_code ec;
    if (!std::filesystem::exists(dbPath, ec) || ec) {
        std::cerr << "error: --sarif-out: no such file '" << dbPath << "'\n";
        return 1;
    }
    auto opened = ReprojDb::open(dbPath);
    if (!opened) {
        std::cerr << "error: " << opened.error << "\n";
        return 1;
    }
    ReprojDb db = std::move(opened.value);

    auto findings = db.findings();
    if (!findings) {
        std::cerr << "error: " << findings.error << "\n";
        return 1;
    }
    // Function extents enrich results with the containing function's
    // name/entry. A functions() failure degrades to unannotated export
    // rather than failing the whole report.
    std::vector<FunctionRow> fnRows;
    if (auto fns = db.functions()) {
        fnRows = std::move(*fns);
    } else {
        std::cerr << "warning: --sarif-out: " << fns.error
                  << " (function names omitted)\n";
    }

    // Distinct ruleIds in first-seen order for tool.driver.rules[].
    std::vector<std::string> ruleIds;
    Json results = Json::arrayV();
    size_t unanchored = 0;
    for (const Finding& f : *findings) {
        if (f.addr == 0 && f.uri.empty()) ++unanchored;
        const FunctionRow* fn =
            f.addr != 0 ? sarifContainingFunction(fnRows, f.addr) : nullptr;
        const std::string rid =
            f.ruleId.empty() ? "unknown" : f.ruleId;
        bool seen = false;
        for (const std::string& r : ruleIds) {
            if (r == rid) { seen = true; break; }
        }
        if (!seen) ruleIds.push_back(rid);
        results.arr.push_back(makeDbFindingResult(f, fn));
    }

    Json rules = Json::arrayV();
    for (const std::string& rid : ruleIds) {
        Json rule = Json::objectV();
        rule.set("id", jstr(rid));
        rule.set("name", jstr(rid));
        rules.arr.push_back(std::move(rule));
    }
    Json driver = Json::objectV();
    driver.set("name", jstr("riscv-decomp"));
    driver.set("rules", std::move(rules));
    Json tool = Json::objectV();
    tool.set("driver", std::move(driver));

    Json props = Json::objectV();
    props.set("source", jstr("reproj-findings"));
    props.set("database", jstr(dbPath));
    props.set("findingsExported", jnum(findings->size()));
    if (unanchored != 0) {
        props.set("unanchoredFindings", jnum(unanchored));
    }

    Json run = Json::objectV();
    run.set("tool", std::move(tool));
    run.set("properties", std::move(props));
    run.set("results", std::move(results));

    Json runs = Json::arrayV();
    runs.arr.push_back(std::move(run));

    Json root = Json::objectV();
    root.set("$schema",
             jstr("https://json.schemastore.org/sarif-2.1.0.json"));
    root.set("version", jstr("2.1.0"));
    root.set("runs", std::move(runs));

    std::ofstream out(outPath, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::cerr << "error: cannot write SARIF report '" << outPath << "'\n";
        return 1;
    }
    out << jsonDump(root) << "\n";
    if (!out) {
        std::cerr << "error: failed to write SARIF report '" << outPath
                  << "'\n";
        return 1;
    }
    std::cerr << "sarif-out: " << findings->size() << " findings -> "
              << outPath << " (from " << dbPath << ")\n";
    return 0;
}

}  // namespace

int runSarifExport(const CliOptions& opt) {
    for (const auto& [dbPath, outPath] : opt.sarifOutOps) {
        const int rc = sarifExportOne(dbPath, outPath);
        if (rc != 0) return rc;
    }
    return 0;
}

}  // namespace clidetail
}  // namespace dc
