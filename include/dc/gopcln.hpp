#pragma once

// Go pclntab (runtime symbol / line table) recovery — BUILD_PLAN Phase 3
// WS5 ("Go: pclntab function/file/line recovery").
//
// Every Go binary embeds a pclntab describing every function: entry PC,
// name, source file, and (Go 1.20+) start line, plus pc->file/line
// tables used by runtime.CallersFrames. This module locates the table
// inside a BinaryImage-backed ProgramView and decodes it.
//
// Formats covered (magic values verified against Go runtime/debug/gosym
// sources):
//   * Go 1.20+  magic 0xFFFFFFF1 — pcHeader with textStart; _func has
//     entryOff u32 + startLine. Covers Go 1.20 through current releases
//     (the on-disk format has been stable since 1.20).
//   * Go 1.18–1.19  magic 0xFFFFFFF0 — same pcHeader/_func layout minus
//     startLine.
//   * Go 1.16–1.17  magic 0xFFFFFFFA — pcHeader without textStart;
//     functab/_func entries are pointer-sized absolute PCs.
//   * Go 1.2–1.15   magic 0xFFFFFFFB — pre-pcHeader layout: nfunc
//     pointer-sized word, functab of pointer-sized entry/funcoff pairs,
//     u32 filetab offset array. "Legacy" per the plan; best-effort.
// Both little- and big-endian tables are accepted (Go supports BE on
// s390x/ppc64); all field reads are bounds-checked and hostile input
// fails cleanly via Result/error strings — no panics, no OOB.
//
// Location strategy (parse(const ProgramView&)):
//   1. Sections named *gopclntab* (.gopclntab on ELF, __gopclntab on
//      Mach-O) — parse at section start, magic-scan on failure.
//   2. Symbols named runtime.pclntab — parse at the symbol address
//      within its containing section.
//   3. Fallback: byte-scan every section for a valid pcHeader magic.
// Deferred (later slices): runtime.moduledata type recovery, Go ABI
// register calling convention, slice/string {ptr,len} rendering.
//
// Build metadata (see the bottom of this header): parseGoBuildInfo()
// recovers the linker build ID (.note.go.buildid note on ELF,
// `go:buildid` marker on Mach-O/PE) and the "\xff Go buildinf:" blob
// (toolchain version, main module, dep modules, `build` settings) that
// every Go binary embeds independently of the pclntab.

#include "dc/program_view.hpp"
#include "dc/result.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace dc {

// pclntab format generation (by magic, not compiler version).
enum class GoPclnVersion : uint8_t {
    Unknown = 0,
    Go12,    // magic 0xFFFFFFFB — Go 1.2 through 1.15
    Go116,   // magic 0xFFFFFFFA — Go 1.16–1.17
    Go118,   // magic 0xFFFFFFF0 — Go 1.18–1.19
    Go120,   // magic 0xFFFFFFF1 — Go 1.20+
};

// One decoded function. entry/end are absolute PCs (for Go 1.18+ these
// are pcHeader.textStart + functab entry offsets; earlier versions store
// absolute PCs directly). pcfileOff/pclnOff/cuOffset/npcdata/nfuncdata
// are raw pclntab internals retained so lineForPC() can decode the
// pc-value tables without re-reading the image.
struct GoFuncInfo {
    Addr entry = 0;
    Addr end = 0;  // entry of the next functab slot (0 when unknown)
    std::string name;
    std::string file;      // source file at the entry PC ("" unknown)
    int32_t startLine = -1;  // -1: not recorded (pre-Go1.20) or unknown
    int32_t argsSize = 0;    // in/out args size in bytes (0 unknown)
    uint32_t funcID = 0;
    uint32_t flag = 0;
    uint32_t deferreturn = 0;  // PC offset of deferreturn call, 0 none
    // --- pclntab internals (do not interpret; used by lineForPC) ---
    uint32_t entryOff = 0;     // functab entry offset (Go1.18+)
    uint32_t nameOff = 0;
    uint32_t pcspOff = 0;
    uint32_t pcfileOff = 0;    // offset into pctab of pc->file table
    uint32_t pclnOff = 0;      // offset into pctab of pc->line table
    uint32_t npcdata = 0;
    uint32_t cuOffset = 0;     // cutab element index of this func's CU
    uint32_t nfuncdata = 0;
};

// Result of GoPclnTab::lineForPC — the file/line pair runtime.Callers
// would report for a PC inside a Go function.
struct GoLineInfo {
    bool valid = false;
    std::string file;
    int32_t line = 0;
};

// Decoded pclntab. Owns copies of the byte regions needed for queries
// (names are resolved eagerly; file/line lookups read the retained
// funcnametab/cutab/filetab/pctab copies), so it stays valid after the
// source ProgramView/span is gone.
class GoPclnTab {
public:
    // Parse a pclntab byte span. `data` must begin exactly at the
    // pcHeader (the magic word). `textStartOverride`, when engaged,
    // fills in the header's textStart field when the header carries
    // zero — the normal case for linked binaries, where the field is
    // a file-format placeholder and the runtime resolves entry offsets
    // against moduledata.text at startup (mirrors debug/gosym expecting
    // the caller to pass the .text section address). A nonzero header
    // field is authoritative and is never replaced. For Go <=1.17 the
    // functab stores absolute PCs and the override is ignored.
    static Result<GoPclnTab> parse(
        std::span<const uint8_t> data,
        std::optional<uint64_t> textStartOverride = std::nullopt);

    // Locate and parse the pclntab inside a loaded image. See header
    // comment for the search order. Fails when no candidate parses.
    static Result<GoPclnTab> parse(const ProgramView& view);

    // ---- metadata ----
    GoPclnVersion version() const { return version_; }
    uint32_t quantum() const { return quantum_; }   // minLC (1, 2 or 4)
    uint32_t ptrSize() const { return ptrSize_; }   // 4 or 8
    uint64_t textStart() const { return textStart_; }
    uint32_t nfunc() const { return nfunc_; }
    uint32_t nfiles() const { return nfiles_; }
    bool bigEndian() const { return bigEndian_; }

    // ---- function table ----
    // Sorted by entry PC; size() == nfunc().
    const std::vector<GoFuncInfo>& functions() const { return funcs_; }
    // Function whose [entry,end) contains pc, or nullptr.
    const GoFuncInfo* functionAt(Addr pc) const;
    // Same as functionAt but also returns the containing function when
    // pc is inside it even if `end` was not recorded (pc < next entry).
    const GoFuncInfo* functionContaining(Addr pc) const;

    // ---- pc -> file/line ----
    // Best-effort pcvalue-table decode for any pc inside a Go function.
    // valid==false when the pc is outside all functions or the function
    // has no pcfile/pcln tables. Implemented for all four format
    // generations (the pcvalue varint encoding is unchanged since 1.2).
    GoLineInfo lineForPC(Addr pc) const;

private:
    GoPclnVersion version_ = GoPclnVersion::Unknown;
    uint32_t quantum_ = 1;
    uint32_t ptrSize_ = 8;
    uint64_t textStart_ = 0;
    uint32_t nfunc_ = 0;
    uint32_t nfiles_ = 0;
    bool bigEndian_ = false;
    std::vector<GoFuncInfo> funcs_;

    // Owned byte regions. For Go >= 1.16 each table is a separate copy
    // (names resolved eagerly at parse; filetab/cutab/pctab retained for
    // lazy lineForPC queries). For Go <= 1.15 the whole pclntab is
    // retained in blob_ and every table offset indexes into it.
    std::vector<uint8_t> blob_;       // ver12 only: entire pclntab copy
    std::vector<uint8_t> cutab_;      // u32 elements
    std::vector<uint8_t> filetab_;    // NUL-terminated names (ver>=116)
    std::vector<uint8_t> pctab_;      // pcvalue tables

    // ver12-only filetab bookkeeping (u32 offsets into blob_).
    uint32_t filetabOff_ = 0;   // byte offset of filetab inside blob_
    uint32_t nfiletab_ = 0;

    // Decode helpers operating on the retained regions.
    int32_t pcvalue(const std::vector<uint8_t>& tab, uint32_t tabOff,
                    Addr entryPC, Addr targetPC) const;
    std::string fileNameForFileIndex(const GoFuncInfo& f,
                                     int32_t fileno) const;
    // Span of the pctab region for this version (blob_ for ver12,
    // pctab_ otherwise).
    const std::vector<uint8_t>& pctabRegion() const {
        return version_ == GoPclnVersion::Go12 ? blob_ : pctab_;
    }
};

// ---------------- Go build ID / build settings ----------------
//
// Every Go binary carries two extra metadata blobs besides the pclntab:
//
//   1. The Go build ID — a content hash string ("actionID/actionID/
//      contentID/contentID", ~20-char url-safe-base64 fields joined by
//      '/'). Storage is format-dependent:
//        * ELF: .note.go.buildid SHT_NOTE section — ELF notes with
//          owner "Go", type NT_GO_BUILDID=4, desc = the ID bytes.
//          Sibling notes (GOPKGLIST=1, GOABIHASH=2, GODEPS=3) share
//          the section and are skipped.
//        * Mach-O/PE: the marker `\xff Go build ID: "<id>"\n \xff`
//          placed at the start of the text segment (symbol
//          `go:buildid` when the symbol table survives).
//
//   2. The buildinfo blob — magic `\xff Go buildinf:` (14 bytes) at a
//      16-byte-aligned address, then a 32-byte header: ptrSize,
//      flags (bit0 endianness for the pointer form, bit1 selects the
//      inline form), and for the pre-Go1.18 pointer form two
//      pointer-sized fields pointing at Go-string headers. The inline
//      form (Go 1.18+) stores the version and modinfo strings
//      immediately after the header as uvarint-length-prefixed bytes.
//      Location: ELF .go.buildinfo section, Mach-O __go_buildinfo;
//      elsewhere (PE puts it in the first writable data section) we
//      fall back to a magic scan of allocated sections — the same
//      strategy debug/buildinfo's searchMagic uses.
//
// The modinfo string is framed by 16-byte sentinels and holds
// tab-separated records: `path`, `mod` (main module), `dep`
// (dependency modules), and `build\tkey=value` settings
// (-buildmode, -compiler, CGO_ENABLED, GOOS/GOARCH, vcs.*).
//
// All parsing is data-only and bounds-checked; absent metadata yields
// found==false / empty fields, never an error.
//
// CLI wiring note: LanguageInfo/detectLanguage (src/cli, out of scope
// for this module) should call parseGoBuildInfo() once when the
// pclntab parse succeeds and fold goVersion/settings into the
// `language:` hint — that is the only consumer-facing hookup needed.

// One `build\tkey=value` record from the modinfo string. Values are
// Go-unquoted when they were emitted as string literals.
struct GoBuildSetting {
    std::string key;
    std::string value;
};

// One `dep\tpath\tversion[\tsum]` module record.
struct GoModuleDep {
    std::string path;
    std::string version;
    std::string sum;  // "" when absent
};

struct GoBuildInfo {
    // A buildinfo blob was located and its version string decoded.
    // goVersion is empty (and found false) when no blob exists.
    bool found = false;
    Addr addr = 0;             // address of the "\xff Go buildinf:" magic
    // Linker build ID; "" when no note/marker was found (stripped or
    // non-Go image).
    std::string buildID;
    std::string goVersion;     // toolchain version, e.g. "go1.24.0"
    // Main module (`mod` record); both empty for non-module builds.
    std::string modulePath;
    std::string moduleVersion;
    std::vector<GoModuleDep> deps;
    std::vector<GoBuildSetting> settings;

    // First setting with `key`, or nullptr.
    const std::string* setting(const std::string& key) const;
};

// Locate and parse the build ID note/marker and the .go.buildinfo
// blob inside a loaded image. Never fails: missing pieces stay empty.
GoBuildInfo parseGoBuildInfo(const ProgramView& view);

}  // namespace dc
