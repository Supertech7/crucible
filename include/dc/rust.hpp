#pragma once

// Rust binary metadata recovery — BUILD_PLAN Phase 3 WS5 ("Rust binary
// metadata recovery"). Companion to gopcln.hpp: same standalone-module
// pattern (parse/query free functions over a ProgramView, no IR
// rewriting, no Analyzer coupling yet).
//
// What this module recovers, all HEURISTIC and data-only:
//
//   1. Toolchain fingerprinting — detect that a binary was produced by
//      rustc and extract version/channel hints. Evidence sources:
//        * .comment section strings ("rustc version 1.75.0 (...)").
//        * Embedded "rustc/" / "rustc version" strings in rodata
//          (panic-location strings, -Zlocation-detail payloads,
//          backtrace symbolication metadata).
//        * Rust runtime/panic strings: "panicked at ",
//          "library/core/src/", "library/std/src/",
//          "library/alloc/src/", "RUST_BACKTRACE", "cargo/registry".
//        * Symbol names: rust_eh_personality, __rust_alloc,
//          _RNv*/_ZN...17h mangled names.
//      .note.gnu.build-id is deliberately NOT treated as evidence —
//      GNU ld emits it for every language. isRust requires at least
//      one STRONG hit (rustc version string, .comment rustc entry,
//      rust_* personality/alloc symbols) or two independent WEAK hits.
//
//   2. &str / string-slice recovery — a Rust &str is a fat pointer
//      {ptr: *const u8, len: usize}. recoverStringSlices() scans
//      read-only allocated sections for plausible UTF-8 string runs
//      (length-bounded), then scans every allocated section for a
//      pointer-sized little-endian word equal to the run's address
//      followed by a matching length word — the {ptr,len} pair a
//      &'static str constant or str-slice fat pointer would contain.
//      This finds string *data* plus one referencing fat pointer per
//      string; it does not decode code, follow relocations, or prove
//      the pointer is really a &str (any {addr,len} coincidence with
//      a printable run counts). Results are deduplicated and capped.
//      Pointer width is inferred per image: both 8-byte (ptr,usize)
//      and 4-byte (ptr,u32) pair shapes are tried; endianness is
//      assumed little-endian (all current Rust targets are LE except
//      s390x — documented limitation).
//
//   3. Option/Result niche-layout metadata — rustc applies
//      niche-filling layout optimization aggressively: Option<&T>,
//      Option<Box<T>>, Option<NonNull<T>>, Option<fn>, and
//      Option<NonZero*> all collapse to pointer size with null (or 0)
//      as the None niche; Option<Vec<T>>/Option<String> keep three
//      words with the same pointer niche; Option<bool> uses one byte
//      with values >1 as the niche. rustEnumLayouts() exposes this as
//      static metadata other passes can query when they see Rust
//      types. This slice does NOT rewrite IR or claim layouts — it
//      only publishes what rustc guarantees.
//
// Deferred (later slices): v0 symbol demangling for Rust
// (_R.../_ZN...E paths), panic-location {file,line,col} triple
// recovery, core::panic::Location statics, iterator/adapter
// signature hints, DWARF-vs-embedded-metadata reconciliation.

#include "dc/arch.hpp"
#include "dc/program_view.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dc {

// ---------------- 1. Toolchain fingerprinting ----------------

// One piece of fingerprint evidence. `strong` marks hits that
// essentially cannot appear in a non-Rust binary (an "rustc version"
// string, a .comment rustc entry, rust_* runtime symbols); weak hits
// (panic-format strings, stdlib source paths, cargo registry paths)
// can appear in binaries that merely embed Rust code or data.
struct RustEvidence {
    bool strong = false;
    std::string kind;   // "comment" | "version-string" | "panic-string"
                        // | "stdlib-path" | "symbol" | "mangled-name"
    std::string text;   // the matched string (truncated)
};

// Structured fingerprint result. Always returned by value; absence
// of Rust evidence yields isRust==false and empty hints — never an
// error (a non-Rust binary is a valid answer, not a failure).
struct RustFingerprint {
    bool isRust = false;
    int strongHits = 0;
    int weakHits = 0;
    // Best-effort rustc version, e.g. "1.75.0". Empty when no version
    // string was found (weak-only evidence).
    std::string rustcVersion;
    // "stable" | "beta" | "nightly" | "dev" | "" (unknown). Derived
    // from qualifiers inside the version token; "stable" is reported
    // only when a plain "rustc version X.Y.Z" release form matched.
    std::string channel;
    // All evidence found, capped (kMaxEvidence). Order: strong first.
    std::vector<RustEvidence> evidence;
};

// Scan the image for Rust toolchain evidence. Reads .comment and all
// allocated sections (size-capped), plus symbol names. Never fails;
// see header comment for the scoring rule.
RustFingerprint fingerprintRust(const ProgramView& view);

// Convenience predicate: fingerprintRust(view).isRust.
bool looksLikeRust(const ProgramView& view);

// ---------------- 2. &str / string-slice recovery ----------------

// One recovered string slice: `addr..addr+len` holds `len` bytes of
// valid UTF-8 inside a read-only section, and `refAddr` is the
// address of a {ptr,len} fat-pointer pair elsewhere in the image
// whose ptr==addr and len==len (the shape of a &'static str
// constant). `preview` is the first bytes, sanitized for display.
// HEURISTIC: the fat pointer may be any coincidental {addr,len}
// pair; treat addr/len as the recovered string data and refAddr as a
// "referenced-by" hint, not proof of a &str type.
struct RustStringSlice {
    Addr addr = 0;
    uint64_t len = 0;
    Addr refAddr = 0;
    std::string preview;
};

struct RustSliceOptions {
    size_t minLen = 4;        // shorter runs are noise (C "\0" pads etc.)
    size_t maxLen = 512;      // longer runs are usually tables, not strs
    size_t maxResults = 4096; // hard cap on returned slices
    size_t maxCandidates = 8192;  // cap on distinct string runs scanned
};

// Recover candidate Rust string slices. Scans read-only allocated
// sections for printable UTF-8 runs, validates UTF-8 strictly, then
// searches allocated sections for a little-endian {ptr,len} pair
// (8-byte and 4-byte pointer widths both tried) pointing at each run.
// Returns results sorted by addr; duplicates (same addr+len from
// multiple referencing pairs) collapse to one entry. All section
// reads are size-capped; hostile/truncated views yield fewer (never
// crashing) results.
std::vector<RustStringSlice> recoverStringSlices(
    const ProgramView& view, const RustSliceOptions& opts = {});

// ---------------- 3. Option/Result niche-layout metadata ----------------

// Static description of a rustc niche-optimized enum layout, for
// 64-bit targets (sizes in bytes). This is published metadata for
// later type-recovery passes — rustc's layout guarantees, not
// observations from this particular binary.
struct RustEnumLayout {
    const char* rustType;    // "Option<&T>" etc. (display name)
    size_t size;             // total size in bytes (64-bit target)
    size_t align;            // required alignment
    // Which field carries the niche and what invalidates it:
    //   nicheKind "non-null-pointer" — niche field is a pointer that
    //     is never null; the all-zero bit pattern selects the niche
    //     variant (None for Option, or the niche'd payload variant).
    //   nicheKind "invalid-value" — niche field is an integer/bool/
    //     char whose value lies outside its valid range; that out-of-
    //     range value selects the niche variant.
    //   nicheKind "none" — no niche optimization; explicit tag.
    const char* nicheKind;
    const char* nicheField;  // field carrying the niche ("ptr", "payload", ...)
    const char* note;        // short human-readable layout note
};

// The known niche-optimized layouts rustc applies. Covers the
// pointer-niche family (references, Box, NonNull, fn pointers,
// Vec/String via their NonNull ptr field), the integer-niche family
// (NonZero*, bool, char), and the Result<T,E> rule (niche optimization
// applies when exactly one of T/E has a niche and the other doesn't
// need the tag). Not exhaustive — niche layout depends on the full
// type; query by name for the common cases.
const std::vector<RustEnumLayout>& rustEnumLayouts();

// Lookup helper: first layout whose rustType equals `name`
// (case-sensitive), nullptr when absent.
const RustEnumLayout* rustEnumLayout(const std::string& name);

}  // namespace dc
