#pragma once

// Signature corpus BUILDER (companion to sig.hpp's matcher).
//
// sig.hpp answers "does function F look like signature S?"; sigdb.hpp
// answers "turn THIS binary's own functions into a reusable signature
// corpus" — the FLIRT-signature analogue of compiling a .sig file from
// the target itself. The output is the exact SigCorpus the --sig matcher
// consumes, serializable through the existing saveSigFile (binary
// "DCSG" v1) and sigCorpusToText (hand-editable "DCSG 1" text) paths.
//
// buildSignatures() walks a ProgramView's known functions
// (functions() + discoveredSymbols(), deduped by entry — the same
// candidate set matchSignatures scans) and exports one FuncSignature
// per function via sig.hpp's exportSignature(), which owns the
// formatInsn -> normalizeInsnText pipeline, prologue/frame-pointer/call
// feature bits, and the "sub_<hex>" fallback naming. An overload accepts
// an explicit target list for callers that already hold analyzed
// Function records.
//
// mergeCorpora() combines corpora with three rules: entries below
// minTokens are dropped (they cannot anchor), byte-identical token
// sequences dedup to the first occurrence, and same-(arch,name)
// conflicts resolve to the preferred corpus (first-wins by default,
// preferSecond flips it). Output order is stable: corpus A's survivors
// in order, then corpus B's.
//
// CLI wiring: --sig-build FILE / --sig-build-binary (runSigBuildExport
// in src/cli/heuristics.cpp, called from pipeline.cpp and imagepipe.cpp)
// exports the view-driven corpus as "DCSG 1" text or binary "DCSG".

#include "dc/program_view.hpp"
#include "dc/result.hpp"
#include "dc/sig.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dc {

// Explicit export target: a function entry plus an optional display
// name (empty -> symbol lookup -> "sub_<hex>" fallback inside
// exportSignature) and an optional byte extent hint (0 -> the view's
// sectionEnd / symbol size policy applies).
struct SigBuildTarget {
    Addr addr = 0;
    std::string name;
    Addr size = 0;
};

struct SigBuildOptions {
    // Per-function decode cap; forwarded to SigExtractOptions::maxInsns.
    size_t maxInsns = 128;
    // Stop token extraction at the first Return terminator.
    bool stopAtReturn = true;
    // Drop produced signatures with fewer tokens than this. Default 4
    // matches SigMatchOptions::minSigLen — shorter sigs cannot anchor
    // and would be dead weight in the corpus.
    size_t minTokens = 4;
    // Candidate cap for the view-driven overload; 0 = unlimited.
    size_t maxFunctions = 0;
};

struct SigBuildStats {
    size_t exported = 0;  // signatures written to the corpus
    size_t skipped = 0;   // decoded but below minTokens (or empty)
    size_t failed = 0;    // exportSignature returned an error
};

// Build a corpus from every function the view knows about:
// functions() + discoveredSymbols(), deduped by entry address (first
// wins, matching matchSignatures' candidate enumeration). Fails only
// when the view's arch has no backend; per-function failures are
// counted in `stats` and skipped, not fatal — a partially stripped or
// partially undecodable image still yields a usable corpus.
Result<SigCorpus> buildSignatures(const ProgramView& view,
                                  const SigBuildOptions& opt = {},
                                  SigBuildStats* stats = nullptr);

// Build a corpus from an explicit target list (e.g. Functions the
// caller already analyzed and wants signatures for). Targets with
// addr == 0 or duplicate addresses (first wins) are ignored.
Result<SigCorpus> buildSignatures(const ProgramView& view,
                                  const std::vector<SigBuildTarget>& targets,
                                  const SigBuildOptions& opt = {},
                                  SigBuildStats* stats = nullptr);

struct SigMergeOptions {
    // Drop entries with fewer tokens than this before merging. Default
    // 4 matches the matcher's anchor floor; 0 keeps everything the
    // corpus parser accepted (>= 1 token).
    size_t minTokens = 4;
    // Name-conflict policy for same-(arch, name) signatures with
    // DIFFERENT token sequences: false (default) keeps corpus A's
    // version, true keeps corpus B's. Identical token sequences always
    // dedup to the first occurrence regardless of this flag.
    bool preferSecond = false;
};

// Merge two corpora. See SigMergeOptions for the resolution rules.
// The result is NOT re-serialized here — pass it to saveSigFile or
// sigCorpusToText. Empty inputs are fine; merging two empty corpora
// yields an empty (still ok) corpus.
Result<SigCorpus> mergeCorpora(const SigCorpus& a, const SigCorpus& b,
                               const SigMergeOptions& opt = {});

// Write the corpus in the human-editable text format ("DCSG 1" header,
// one `sig <arch> <features> <name> <tok>...` line per signature —
// see sig.hpp). saveSigFile always writes the binary format; this is
// the text counterpart for diff-friendly corpora and hand editing.
// Names containing whitespace cannot round-trip through the text
// format and are rejected.
Result<void> saveSigTextFile(const std::string& path,
                             const SigCorpus& corpus);

}  // namespace dc
