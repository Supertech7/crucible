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

#include "dc/entropy.hpp"
#include "dc/rpcproto.hpp"

#include <charconv>
#include <fstream>
#include <iterator>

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

}  // namespace clidetail
}  // namespace dc
