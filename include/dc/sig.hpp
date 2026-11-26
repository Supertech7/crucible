#pragma once

// FLIRT-style function signature recognition (BUILD_PLAN Phase 6,
// Workstream 1 — first slice). A FuncSignature is a compact, normalized
// fingerprint of a function's instruction stream: one token per
// instruction carrying the mnemonic plus an operand-kind/width sequence
// (registers -> width class, immediates -> magnitude bucket, memory ->
// shape, branch/call targets -> masked). Normalization is deliberately
// arch-aware but format-agnostic: tokens are produced from the backend's
// OWN formatted disassembly text (formatDecoded/formatInsn), so the same
// code path serves RV32/RV64/x86-64/AArch64 without per-arch decode
// knowledge in this module.
//
// Export: exportSignature() decodes [addr, extent) through the view's
// IArchBackend (same fetch loop shape as cfg.cpp), normalizes each insn,
// and stops at the first Return terminator or maxInsns — whichever comes
// first — so signatures are stable prefixes robust to trailing junk.
//
// Corpus: SigCorpus is a vector<FuncSignature> serialized as a binary
// file (magic "DCSG" + u32 version) or as hand-authorable text
// ("DCSG 1" header, one `sig <arch> <feat> <name> <tok>...` line each).
// loadSigFile() auto-detects either.
//
// Matching: matchSignatures() decodes every candidate function once
// (O(total insns)), indexes signatures by hashes of 3-token anchor
// windows (short sigs index their whole sequence), then verifies only
// bucketed candidates with an LCS alignment score — never the naive
// O(sigs x funcs x insns) product. Signatures are per-arch: matching
// only considers sigs whose arch equals view.arch().
//
// Scope notes: candidate functions are view.functions() plus
// discoveredSymbols() (deduped by entry). Undiscovered code is not
// scanned. `features` bits (prologue/frame-pointer/call presence) are
// recorded at export for future use but do not gate matching in this
// slice.

#include "dc/program_view.hpp"
#include "dc/result.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace dc {

class IArchBackend;  // dc/arch_backend.hpp — forward-declared to keep this
                     // header free of the backend include (dc consumers
                     // need not link dc_arch to read sig files).

// Advisory feature bits recorded on FuncSignature::features at export.
// Informational only in this slice — matching does not require them.
enum SigFeature : uint32_t {
    kSigFeatPrologue = 1u << 0,  // first insn looks like stack setup
    kSigFeatFramePtr = 1u << 1,  // frame-pointer register referenced early
    kSigFeatCalls    = 1u << 2,  // function contains call/jal-family insns
};

// One normalized instruction: "mnemonic|op,op,..." where each operand is
// a compact kind/width code (r64, r32, f, x, m64(...), i0/is/im/il/iX,
// -is, t for masked targets, l for labels, e/s for extend/shift). Tokens
// contain no whitespace, so the text corpus format can space-separate
// them.
struct FuncSignature {
    std::string name;                    // symbol name or "sub_<hex>"
    ArchId arch = ArchId::RV32;          // signatures are per-arch
    std::vector<std::string> tokens;     // normalized insn sequence
    uint32_t features = 0;               // SigFeature bits (advisory)
};

struct SigCorpus {
    std::vector<FuncSignature> sigs;
};

struct SigExtractOptions {
    // Decode cap per function. Export default keeps signatures compact;
    // match default is larger so candidate extents are not truncated
    // before the anchor windows are found.
    size_t maxInsns = 128;
    // Stop token extraction at the first Return terminator (liftDecoded).
    // Both export and match use the same policy, keeping sequences
    // aligned; functions whose first ret precedes maxInsns yield a
    // stable prefix signature.
    bool stopAtReturn = true;
};

struct SigMatchOptions {
    // Accept when LCS(sig, func) / sigLen >= minScore AND
    // LCS / funcLen >= minCoverage (the second ratio rejects tiny sigs
    // matching huge unrelated functions).
    double minScore = 0.75;
    double minCoverage = 0.5;
    // Signatures shorter than this are skipped entirely (anchor windows
    // need >= 3 tokens; short sigs are too collision-prone).
    size_t minSigLen = 4;
    // Per-function decode cap during matching.
    size_t maxInsns = 384;
    // Stop decoding at the first Return terminator (same policy as
    // SigExtractOptions::stopAtReturn).
    bool stopAtReturn = true;
    // Candidate cap; 0 = unlimited (still bounded by the image).
    size_t maxFunctions = 0;
    size_t maxResults = 128;
    // Hard cap on LCS verifications across the whole run — bounds the
    // worst case when anchors collide (e.g. ret-only windows).
    unsigned maxVerifications = 200000;
};

struct SigMatch {
    size_t sigIndex = 0;        // index into SigCorpus::sigs
    Addr addr = 0;              // candidate function entry
    std::string funcName;       // symbol name (may be empty)
    double score = 0;           // LCS / sigLen  (signature recall)
    double coverage = 0;        // LCS / funcLen (candidate purity)
    size_t matchedTokens = 0;   // LCS length
    size_t sigTokens = 0;
    size_t funcTokens = 0;
};

// Normalize ONE formatted instruction (backend->formatDecoded /
// formatInsn output) into a signature token. Exposed for tests and for
// tooling that already holds decoded text; extractSigTokens is the
// supported pipeline entry point.
std::string normalizeInsnText(ArchId arch, std::string_view text);

// Decode [addr, end) through `backend` (fetch loop mirrors cfg.cpp:
// maxInsnBytes window shrunk until view() backs it, minInsnBytes floor)
// and return the normalized token per instruction. Stops at `end`,
// decode failure, maxInsns, or the first Return terminator when
// stopAtReturn. An empty/failed decode range yields an empty vector,
// NOT an error — callers decide whether zero tokens is meaningful.
Result<std::vector<std::string>> extractSigTokens(
    const ProgramView& view, const IArchBackend& backend,
    Addr addr, Addr end, size_t maxInsns,
    bool stopAtReturn = true);

// Export a signature for the function starting at `addr`. The extent is
// taken from functionAt(addr)->size when nonzero, else sectionEnd(addr);
// both are further bounded by opt.maxInsns inside extractSigTokens.
// `name` defaults to the symbol name, then "sub_<hex>".
Result<FuncSignature> exportSignature(
    const ProgramView& view, Addr addr, std::string name = {},
    const SigExtractOptions& opt = {});

// exportSignature with an explicit byte extent: `end` bounds decoding
// directly (sigdb's SigBuildTarget::size hint). end <= addr falls back
// to the same derived-extent policy as exportSignature, so callers can
// pass 0/unknown uniformly.
Result<FuncSignature> exportSignatureRange(
    const ProgramView& view, Addr addr, Addr end, std::string name = {},
    const SigExtractOptions& opt = {});

// Stable arch tags for the text corpus: "rv32","rv64","x64","arm64",
// "x86","arm","sleigh". archFromTag is the inverse (false on unknown).
std::string archTag(ArchId arch);
bool archFromTag(std::string_view tag, ArchId& arch);

// ---- corpus serialization ----
// Binary format: "DCSG" magic + u32 LE version(1) + u32 sig count, then
// per sig: u8 arch, u32 features, u16 nameLen + name, u32 tokenCount,
// per token u16 len + bytes. Text format: first line "DCSG 1", then one
// `sig <archTag> <features> <name> <tok> <tok> ...` per signature
// (names must not contain whitespace; tokens never do).
// Caps enforced on load: 1M sigs, 4K tokens/sig, 512B tokens, 256B names.
Result<SigCorpus> loadSigFile(const std::string& path);
Result<SigCorpus> parseSigText(std::string_view text);
Result<void> saveSigFile(const std::string& path, const SigCorpus& corpus);
std::string sigCorpusToText(const SigCorpus& corpus);

// Scan every candidate function on `view` (functions() +
// discoveredSymbols(), deduped by entry) and return signature matches
// sorted by score descending. Only sigs with arch == view.arch() and
// tokens.size() >= opt.minSigLen participate.
Result<std::vector<SigMatch>> matchSignatures(
    const ProgramView& view, const SigCorpus& corpus,
    const SigMatchOptions& opt = {});

}  // namespace dc
