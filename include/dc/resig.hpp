#pragma once

// .resig signature bundles — FLIRT-2.0-style masked byte-pattern
// signatures (BUILD_PLAN Phase 6, Workstream 1, second slice; the
// token/LCS engine in sig.hpp remains the "DCSG" format).
//
// A ResigEntry is a compact fingerprint of a function's machine-code
// bytes: a byte pattern of bounded length with a per-byte significance
// mask. Bytes that are build-dependent — PC-relative displacements,
// absolute addresses, relocated fields — are wildcarded so the pattern
// survives recompilation, different library versions, and (where the
// instruction encodings allow) different builds of the same source.
//
// Builder: buildResig() walks a ProgramView's known functions
// (functions() + discoveredSymbols(), deduped by entry — the same
// candidate set sigdb::buildSignatures uses) or an explicit
// SigBuildTarget list, decodes each function's instruction stream
// through the view's IArchBackend (same fetch loop shape as
// sig.cpp's extractSigTokens), and emits one entry per function.
//
// Masking policy (v1, documented heuristic — tune later):
//   * The pattern extent is the first `maxBytes` bytes of the
//     function, further bounded by decoding up to `maxInsns`
//     instructions or the first Return terminator.
//   * Wildcarded: the trailing up-to-4 bytes of every decoded
//     Branch*/Call*/Jump* terminator (covers rel8/rel32/B/BL
//     displacement fields on RV32/64, x86-64, AArch64 without
//     per-arch operand maps).
//   * Wildcarded: any aligned 4- or 8-byte window whose little-endian
//     value lands inside an allocated, file-backed section of the
//     view (absolute pointers / offsets needing relocation).
//   * Everything else stays significant. The first 16 bytes are
//     always kept significant when possible (stable prologue).
//   * `crc` is CRC-16/CCITT-FALSE over the significant bytes only —
//     a cheap prefilter before byte-wise masked comparison.
//   * `tails` records the values found in wildcarded pointer
//     positions (hex "0x<addr>" strings).
//   * `tailRefs` (v2) resolves each tail to the bundle-entry index of
//     the function it points at — kTailRefNone when the target is not
//     a bundled function or the bundle was built one-entry-at-a-time.
//     Indices are positional into ResigBundle::entries, so they are
//     only meaningful within the bundle that produced them.
//
// Codec: binary "DCRS" + u32 version. v1: per entry u8 arch,
// u32 features, u16 nameLen+name, u32 tailCount + per-tail
// u16 len+bytes, u16 patLen, pat bytes, mask bytes, u16 crc.
// v2 appends u32 tailRef per tail (same order). v1 files still load
// (tailRefs empty); v2 files are rejected by v1-only readers.
// Caps on load: 1M entries, 4KiB pattern, 1KiB name, 4KiB tails,
// 512B per tail string.
//
// Matcher: matchResig() extracts the same masked pattern for every
// candidate function (same decode policy), prefilters on crc +
// significant-byte count, then scores kept-byte agreement:
//   score = matching kept bytes / entry kept bytes.
// Entries are indexed by crc buckets AND by a prefix trie over the
// first 4 significant bytes so only plausible candidates verify —
// never the naive entries x functions product. Per-arch only
// (entry.arch must equal view.arch()). Signatures are matched as
// PREFIXES: the pattern covers the function head, so a candidate
// scores on the overlapping window regardless of total size.
//
// Tail references (opt-in via ResigMatchOptions::useTailRefs): after
// byte-pattern matching, each emitted match is checked for
// confirmations — a candidate tail value equal to the target-side
// address where the referenced bundle entry also matched. Hits are
// reported on ResigMatch::tailHits/tailTotal; they do not alter
// `score` or filtering.

#include "dc/program_view.hpp"
#include "dc/result.hpp"
#include "dc/sigdb.hpp"   // SigBuildTarget reuse

#include <cstdint>
#include <string>
#include <vector>

namespace dc {

class IArchBackend;  // dc/arch_backend.hpp — forward-declared like sig.hpp

struct ResigEntry {
    std::string name;                  // symbol name or "sub_<hex>"
    ArchId arch = ArchId::RV32;        // entries are per-arch
    std::vector<uint8_t> bytes;        // pattern bytes (patLen)
    std::vector<uint8_t> mask;         // 0 = wildcard, 0xFF = significant
    uint16_t crc = 0;                  // CRC-16/CCITT-FALSE over kept bytes
    uint32_t features = 0;             // SigFeature bits (advisory)
    std::vector<std::string> tails;    // pointer values wildcarded out
    // Parallel to `tails` (same order): bundle-entry index each tail
    // value points at, or kTailRefNone. Empty when unresolved (v1
    // bundles, single-entry builds, non-function targets).
    std::vector<uint32_t> tailRefs;
};

// tailRefs sentinel: tail value does not reference a bundled entry.
inline constexpr uint32_t kTailRefNone = 0xFFFFFFFFu;

struct ResigBundle {
    uint32_t version = 1;
    std::vector<ResigEntry> entries;
};

struct ResigBuildOptions {
    // Pattern extent cap in bytes (also bounded by maxInsns decode).
    size_t maxBytes = 96;
    // Decode cap per function while determining the extent end.
    size_t maxInsns = 64;
    // Stop the extent at the first Return terminator (same policy as
    // SigExtractOptions::stopAtReturn).
    bool stopAtReturn = true;
    // Candidate cap for the view-driven overload; 0 = unlimited.
    size_t maxFunctions = 0;
    // Drop produced entries with fewer than this many significant
    // bytes (degenerate all-wildcard patterns can't anchor). Default
    // 8 — roughly two instructions' worth of stable bytes.
    size_t minKeptBytes = 8;
};

// Extract one ResigEntry for the function at `addr`. The byte extent
// comes from functionAt(addr)->size when nonzero, else sectionEnd,
// bounded by opt.maxBytes; decoding runs to opt.maxInsns / first
// Return / extent end. `name` defaults like exportSignature.
Result<ResigEntry> buildResigEntry(
    const ProgramView& view, Addr addr, std::string name = {},
    const ResigBuildOptions& opt = {});

// View-driven build: functions() + discoveredSymbols() deduped by
// entry (same enumeration as sigdb::buildSignatures). Per-function
// failures are counted into `stats`-style tallies on the bundle? No —
// use the explicit-target overload for control; this overload simply
// skips undecodable functions.
Result<ResigBundle> buildResig(
    const ProgramView& view, const ResigBuildOptions& opt = {});

// Explicit-target build (e.g. ET_REL symbol tables, .a members).
Result<ResigBundle> buildResig(
    const ProgramView& view,
    const std::vector<SigBuildTarget>& targets,
    const ResigBuildOptions& opt = {});

// ---- codec ----
// Binary only in v1 (see header comment for the layout). saveResigFile
// refuses entries whose name contains bytes that would corrupt the
// format (none — names are length-prefixed, so all bytes are legal).
Result<void> saveResigFile(const std::string& path,
                           const ResigBundle& bundle);
Result<ResigBundle> loadResigFile(const std::string& path);

struct ResigMatchOptions {
    // Accept when kept-byte agreement >= minScore. 0.90 default —
    // masked patterns tolerate a few changed immediates.
    double minScore = 0.90;
    // Signatures with fewer significant bytes than this are skipped
    // (collision-prone); mirrors SigMatchOptions::minSigLen spirit.
    size_t minKeptBytes = 8;
    size_t maxResults = 128;
    size_t maxFunctions = 0;         // 0 = unlimited
    unsigned maxVerifications = 200000;
    // When true, spend a second pass resolving tail references:
    // ResigMatch::tailHits counts how many of the entry's resolved
    // tailRefs are confirmed by the candidate's own wildcarded
    // pointer values (a candidate tail equal to an address where the
    // referenced entry also matched). Default false — pure byte
    // matching, zero extra cost.
    bool useTailRefs = false;
};

struct ResigMatch {
    size_t entry = 0;          // index into ResigBundle::entries
    Addr addr = 0;             // candidate function entry
    std::string funcName;      // symbol name (may be empty)
    double score = 0;          // matching kept bytes / entry kept bytes
    size_t matchedBytes = 0;
    size_t keptBytes = 0;      // significant bytes in the entry pattern
    // Tail-reference confirmation (only populated with
    // ResigMatchOptions::useTailRefs): tailHits of tailTotal resolved
    // references confirmed by the candidate's pointer values.
    size_t tailHits = 0;
    size_t tailTotal = 0;
};

// Scan every candidate function on `view` (functions() +
// discoveredSymbols(), deduped by entry) and return matches sorted by
// score descending, entry index ascending on ties. Only entries with
// arch == view.arch() and enough kept bytes participate.
Result<std::vector<ResigMatch>> matchResig(
    const ProgramView& view, const ResigBundle& bundle,
    const ResigMatchOptions& opt = {});

}  // namespace dc
