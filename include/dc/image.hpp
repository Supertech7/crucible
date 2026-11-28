#pragma once

// Format-agnostic binary image model (BUILD_PLAN Phase 1, Workstream 1.1).
//
// BinaryImage is the loader-facing view of a target program: segments carry
// the materialized address space, sections/symbols/relocations/imports are
// metadata future format loaders (ELF64, PE/PE+, Mach-O, raw/IHex/SRec)
// populate. ElfFile remains the ELF32 pipeline loader; BinaryImage::fromElf
// adapts it without changing any consumer.
//
// Address-space model: every ImageSegment declares an AddrSpace. Only
// AddrSpace::Ram is produced today (from PT_LOAD / flat sections); Overlay
// (e.g. Mach-O __LINKEDIT overlays, overlay managers) and External (memory
// owned by another image, e.g. shared-library GOT views) exist so later
// loaders do not need an ABI break. view() currently serves bytes for any
// materialized segment regardless of space — space is metadata until a
// consumer needs the distinction.
//
// Byte model (slice-1 decision): each segment's storage is a flat
// std::vector<uint8_t> sized to memsz. File-backed bytes occupy the first
// filesz bytes; the memsz-filesz tail — including all NOBITS/.bss — is
// materialized as zeros so view() answers for the whole mapped range
// uniformly. Memory cost is bounded by total memsz, which the ELF32 loader
// already bounds to 4 GiB. A sparse/paged model is deferred until images
// outgrow resident memory.
//
// Patch layer: patchBytes()/restoreBytes() form a copy-write-free edit
// channel over segment storage — the working bytes ARE the image, so
// view()/readU32() see patches immediately. Every write through the patch
// API is appended to an ordered log; exportPatched() replays that log to
// reconstruct (or persist) the delta. patchBytes() returns the pre-patch
// bytes so callers can revert via restoreBytes(). Permissions do NOT gate
// patching: Perm describes the loaded image's intended access rights
// (isWritable() etc.), while patching is an analysis-side operation (e.g.
// nop-ing RX code for a patched variant) that must reach RX segments too.

#include "dc/arch.hpp"
#include "dc/elf.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace dc {

// Access rights bitmask. Nobits marks sections/segments whose bytes are not
// file-backed (zero-fill on load); it is meaningful on ImageSection only.
enum class Perm : uint8_t {
    Read = 1,
    Write = 2,
    Exec = 4,
    Nobits = 8,
};

constexpr Perm operator|(Perm a, Perm b) {
    return static_cast<Perm>(static_cast<uint8_t>(a) | static_cast<uint8_t>(b));
}
constexpr Perm operator&(Perm a, Perm b) {
    return static_cast<Perm>(static_cast<uint8_t>(a) & static_cast<uint8_t>(b));
}
constexpr Perm operator~(Perm a) {
    return static_cast<Perm>(~static_cast<uint8_t>(a));
}
// True when every bit of `flag` is present in `set`.
constexpr bool hasPerm(Perm set, Perm flag) {
    return (static_cast<uint8_t>(set) & static_cast<uint8_t>(flag)) ==
           static_cast<uint8_t>(flag);
}

// Which address space a segment's bytes live in. See header comment.
enum class AddrSpace : uint8_t {
    Ram,       // the loaded image's own address space (all of slice 1)
    Overlay,   // aliased/mapped-over region (reserved)
    External,  // bytes owned by another image (reserved)
};

// Unified symbol classification — a superset of ElfSymbol (Function/Object),
// ElfExternal (External), ElfString (String), and traversal-discovered
// functions (Function or Label).
enum class SymbolKind : uint8_t {
    Function,
    Object,
    External,  // undefined/imported symbol (no image address)
    String,    // defined-string literal; demangled holds the text
    Label,     // address-only marker (jump-table target, discovered head)
};

// Relocation classes covering what format loaders surface. Values are
// deliberately coarse: they describe the *shape* of the fixup, not a
// per-architecture relocation number — arch-specific kinds belong to a
// later relocation IR if/when consumers need them.
enum class RelocKind : uint8_t {
    None,
    Absolute32,    // word32:   S + A
    Absolute64,    // word64:   S + A
    Relative,      // wordclass: B + A (base-relative, e.g. R_RISCV_RELATIVE)
    JumpSlot,      // PLT/GOT slot: S
    PCRelative32,  // word32:   S + A - P
    Other,
};

// One mapped section (ELF section header equivalent). Fields mirror
// ElfSection where they overlap so adapters stay mechanical.
struct ImageSection {
    std::string name;
    Addr addr = 0;
    uint64_t size = 0;
    Perm perms = static_cast<Perm>(0);
    bool fileBacked = false;   // bytes come from the file image (vs zero-fill)
    uint64_t fileOffset = 0;   // offset into the source file image
};

// One mapped memory range with materialized storage. filesz <= memsz; the
// tail [vaddr+filesz, vaddr+memsz) reads as zeros.
struct ImageSegment {
    Addr vaddr = 0;
    uint64_t memsz = 0;
    uint64_t filesz = 0;
    Perm perms = static_cast<Perm>(0);
    AddrSpace space = AddrSpace::Ram;
};

// Unified symbol record. `demangled` is reserved for a future demangler;
// loaders leave it empty.
struct ImageSymbol {
    std::string name;
    Addr value = 0;
    uint64_t size = 0;
    SymbolKind kind = SymbolKind::Label;
    std::string demangled;
};

// A relocation site. Populated by loaders that retain raw fixup tables;
// ElfFile applies relocations internally during load() and does not expose
// them, so fromElf() leaves BinaryImage::relocations empty for now.
struct RelocEntry {
    Addr offset = 0;        // address of the relocated word
    Addr target = 0;        // resolved target (S or B+A, loader-defined)
    RelocKind kind = RelocKind::None;
    int64_t addend = 0;
    std::string symbol;     // referenced symbol name, empty if anonymous
};

// Byte order hint for BinaryImage::loadRawImage. Text formats (IHex,
// S-Record) carry no endianness — they are byte streams — so the option
// exists only on the raw loader.
enum class ImageEndian : uint8_t {
    Little,
    Big,
};

// Options for BinaryImage::loadRawImage (flat binary blob -> one segment).
// `base` is the load address the whole file maps at; there is no universally
// right default, so 0x8000 is a placeholder — pass the real base for real
// firmware (mirrors --raw ADDR on the CLI). `entry` overrides the entry
// point; when unset the entry defaults to `base` (same convention as
// ElfFile::loadRaw). `arch` is a hint recorded on the image (RV32 default).
// `endian` selects byte order: Little stores the file verbatim; Big
// byte-reverses each aligned 32-bit word so a big-endian image reads as
// little-endian words through view()/readU32 (a trailing partial word of
// 1-3 bytes is copied verbatim).
struct RawImageOptions {
    Addr base = 0x8000;
    ImageEndian endian = ImageEndian::Little;
    std::optional<Addr> entry;
    ArchId arch = ArchId::RV32;
};

// One recorded patch write (see exportPatched()).
struct ImagePatch {
    Addr addr = 0;
    std::vector<uint8_t> bytes;
};

// Outcome summary for BinaryImage::exportPatchedBinary() /
// ReprojDb::exportPatchedBinary().
struct BinaryExportInfo {
    uint64_t bytesWritten = 0;   // size of the file written
    uint64_t patchRecords = 0;   // patch-log entries replayed
    uint64_t skippedBytes = 0;   // patch bytes with no file-backed destination
    bool flat = false;           // true: flat blob reconstructed from segments
};

class BinaryImage {
public:
    // ---- metadata (public record; loaders populate before use) ----
    // `segments` must be populated via addSegment() so the parallel storage
    // stays index-aligned; pushing ImageSegment entries directly leaves them
    // invisible to view()/patches.
    std::vector<ImageSection> sections;
    std::vector<ImageSegment> segments;
    std::vector<ImageSymbol> symbols;
    // Undefined symbols the image references (ELF dynsym UNDEF, PE imports).
    std::vector<ImageSymbol> imports;
    // Defined symbols visible to other images (ELF dynsym defined globals).
    std::vector<ImageSymbol> exports;
    // entryPoints[0] is the primary entry point (ELF e_entry); later entries
    // will carry .init_array-style secondary entries.
    std::vector<Addr> entryPoints;
    std::vector<RelocEntry> relocations;

    // PE .xdata unwind metadata (dir-3 UnwindInfoAddress -> UNWIND_INFO):
    // decoded flag bits per function begin VA — bit0 EHANDLER (C++
    // exception personality), bit1 UHANDLER (SEH personality), bit2
    // CHAININFO (chained unwind info covering a secondary code range).
    // Populated by loadPe only; empty for other formats.
    std::unordered_map<Addr, uint32_t> unwindFlags;

    // PE CodeView (IMAGE_DEBUG_TYPE_CODEVIEW/RSDS, data directory 6)
    // reference populated by loadPe: the PDB path recorded at link
    // time (may be a build-machine absolute path that does not exist
    // locally) plus the GUID+age identifying the expected PDB contents.
    // pdbPath empty means the PE carries no RSDS record. GUID uses the
    // same 36-char text form as dc::PdbFile::info().guid.
    std::string pdbPath;
    std::string pdbGuid;
    uint32_t pdbAge = 0;

    // ---- scalar properties ----
    void setArch(ArchId id) { arch_ = id; }
    ArchId arch() const { return arch_; }
    void setImageBase(Addr base) { imageBase_ = base; }
    Addr imageBase() const { return imageBase_; }
    // Primary entry point; 0 when the image declares none.
    Addr entry() const { return entryPoints.empty() ? Addr{0} : entryPoints.front(); }

    // ---- segment construction (loader API) ----
    // Appends a segment and its memsz-byte storage. `bytes` supplies the
    // initial contents: its first min(bytes.size(), memsz) bytes are copied
    // verbatim (file-backed image bytes, already relocated by the source
    // loader where applicable); any shortfall — including the entire
    // memsz-filesz NOBITS tail — is zero-filled. filesz is taken from
    // desc.filesz, clamped to memsz.
    void addSegment(const ImageSegment& desc, std::span<const uint8_t> bytes);
    // Same, taking ownership of a sized buffer (moved, not copied).
    void addSegment(const ImageSegment& desc, std::vector<uint8_t>&& bytes);

    // ---- byte access ----
    // [addr, addr+length) must lie fully inside ONE materialized segment;
    // returns nullopt for unmapped or out-of-range requests. length==0
    // yields an engaged empty span (mirrors ElfFile::view).
    std::optional<std::span<const uint8_t>> view(Addr addr, size_t length) const;
    std::optional<uint32_t> readU32(Addr addr) const;
    std::optional<uint16_t> readU16(Addr addr) const;

    // Permission queries: the whole range must be contained in a single
    // segment carrying the requested Perm bit(s).
    bool isReadable(Addr addr, size_t length) const;
    bool isWritable(Addr addr, size_t length) const;
    bool isExecutable(Addr addr, size_t length) const;

    // Containment lookups (first match wins; sectionAt prefers an exec
    // section over an earlier non-exec overlap, matching ElfFile).
    const ImageSection* sectionAt(Addr addr) const;
    const ImageSegment* segmentAt(Addr addr) const;

    // ---- patch layer ----
    // Writes `bytes` at `addr` (must be fully inside one segment's storage).
    // Returns a COPY of the pre-patch bytes for revert via restoreBytes(),
    // or nullopt when unmapped.
    std::optional<std::vector<uint8_t>> patchBytes(Addr addr,
                                                 std::span<const uint8_t> bytes);
    // Writes `bytes` back at `addr` (typically the vector patchBytes()
    // returned). Returns false when unmapped. Like patchBytes this appends
    // to the patch log, so exportPatched() still reproduces the final state.
    bool restoreBytes(Addr addr, std::span<const uint8_t> bytes);
    // Ordered record of every write performed through the patch API.
    // Replaying the entries in order over a pristine image reproduces the
    // current bytes; an empty vector means the image is unpatched.
    const std::vector<ImagePatch>& patches() const { return patchLog_; }
    std::vector<ImagePatch> exportPatched() const { return patchLog_; }

    // ---- source-image retention (patched-binary export) ----
    // Loaders retain the original file bytes plus a format tag so
    // exportPatchedBinary() can overlay patch deltas onto a verbatim
    // copy of the container instead of rebuilding the format. Format
    // tags: "elf32", "elf64", "pe", "macho" (file-offset overlay onto the
    // retained bytes); "ihex", "srec", "raw" (flat blob — the text/raw
    // formats carry no file layout worth preserving). Empty format or
    // empty bytes means no retention (hand-built images, older .reproj).
    void setSourceBytes(std::vector<uint8_t> bytes) {
        sourceBytes_ = std::move(bytes);
    }
    const std::vector<uint8_t>& sourceBytes() const { return sourceBytes_; }
    void setSourceFormat(std::string format) {
        sourceFormat_ = std::move(format);
    }
    const std::string& sourceFormat() const { return sourceFormat_; }

    // Writes the patched binary image to `path`.
    //
    // Overlay path (elf32/elf64/pe/macho with at least one file-backed
    // section): copies the retained source bytes verbatim, then writes
    // each patch-log entry at its file offset — the FIRST file-backed
    // section (in `sections` order) containing the address supplies
    // fileOffset + (addr - section.addr); writes are clipped to the
    // section extent, the containing segment's filesz (the BSS tail is
    // never file-backed), and the retained file size. Patch bytes that
    // land in NOBITS/unmapped regions are skipped and counted in
    // BinaryExportInfo::skippedBytes. Fails when the format calls for
    // overlay but no source bytes were retained.
    //
    // Flat path (ihex/srec/raw, or any image without file-backed
    // sections): reconstructs a raw blob covering [lowest segment
    // vaddr, highest segment end) from the materialized (already
    // patched) segment storage, zero-filling gaps. This is the
    // documented choice for the text formats — re-emitting IHex/SREC
    // would need per-record bookkeeping for no benefit.
    Result<BinaryExportInfo> exportPatchedBinary(
        const std::string& path) const;

    // ---- hashing ----
    // SHA-256 (lowercase hex) over the materialized image: every segment's
    // memsz bytes, in segment order. Metadata (perms, symbols) is NOT
    // hashed — this identifies the byte image, not the annotations.
    std::string sha256() const;
    // SHA-256 (lowercase hex) of one named section's bytes as seen through
    // view() (zero-fill included). Returns the empty-input hash for missing
    // sections or sections outside the mapped image (e.g. debug sections).
    std::string sectionHash(const std::string& name) const;
    // Raw bytes of a named section, mirroring ElfFile::sectionBytes for
    // the non-alloc debug/auxiliary sections (.debug_*, .symtab, ...) that
    // never enter a materialized segment: the bytes are sliced out of the
    // retained source image (sourceBytes_ at ImageSection::fileOffset).
    // Falls back to view() for segment-backed sections when no source
    // image was retained (hand-built images, .reproj). Returns nullopt
    // when the section is absent, empty, or its file range escapes the
    // retained bytes — callers treat that as "no such section".
    std::optional<std::span<const uint8_t>> sectionBytes(
        const std::string& name) const;
    // Stateless helper so tests/loaders can hash arbitrary buffers without
    // constructing an image.
    static std::string sha256Hex(std::span<const uint8_t> data);
    // Cheap FNV-1a fingerprint over arch/base/entry/segment+section
    // metadata/symbol names plus a bounded content sample — same role and
    // spirit as ElfFile::fingerprint() ("is this the same binary?"), kept
    // separate from the cryptographic sha256().
    uint64_t fingerprint() const;

    // ---- adapter ----
    // Builds an image from an ElfFile: PT_LOAD segments become Ram
    // segments (relocated bytes via view(), BSS zero-filled); sections,
    // symbols (functions/objects/externals/strings/discovered), imports,
    // exports, and the entry point are unified into the Image* records.
    // Falls back to per-section segments when the ELF has no program
    // headers (e.g. ElfFile::loadRaw output). Relocations are NOT carried
    // over — ElfFile applies them during load() and keeps no raw table.
    static BinaryImage fromElf(const ElfFile& elf);

    // ---- ELF64 loader (Phase 1, Workstream 1) ----
    // Loads a 64-bit little-endian ELF (EI_CLASS=2, EI_DATA=1;
    // ET_EXEC/ET_DYN/ET_REL) for e_machine EM_RISCV (-> RV64),
    // EM_X86_64 (-> X64) or EM_AARCH64 (-> AARCH64) directly into a
    // BinaryImage: PT_LOAD ->
    // segments, section headers -> sections, .symtab/.dynsym ->
    // symbols/imports/exports, e_entry -> entryPoints, SHT_RELA/SHT_REL
    // -> relocations (recorded, NOT applied). The image's arch() selects
    // the dc_arch decode/lift backend and the --image --emulate engine
    // (RV64 has no engine; X64/AARCH64 run X64Emu/Arm64Emu). ELF32
    // EM_386 remains ElfFile's rejection — no x86-32 backend exists.
    // Deferred: RELA application, .init_array secondary
    // entries, big-endian ELF64.
    static Result<BinaryImage> loadElf64(const std::string& path);
    // ---- firmware & raw format loaders (Phase 1, Workstream 1) ----
    // Intel HEX (':' records) and Motorola S-Record ('S' records) text
    // formats plus flat raw binaries. All three produce Ram segments with
    // Perm::Read|Perm::Exec — the formats carry no permission metadata, so
    // the executable-flash assumption mirrors ElfFile::loadRaw's
    // ALLOC|EXECINSTR .text convention. arch() is RV32 (these are RV
    // firmware formats); entryPoints[] is populated only when the format
    // supplies an entry record (IHex types 03/05, SREC S7/S8/S9) — the
    // raw loader always sets one (options.entry or base). One synthetic
    // ImageSection per
    // segment (".text" for the first, ".data.N" for the rest) keeps
    // sectionAt()/sectionHash() usable for db import.
    //
    // Sparse-placement policy: data records are sorted by address and
    // merged into runs of touching/overlapping bytes — each run becomes
    // ONE segment covering [runStart, runEnd) (interior bytes are always
    // covered by some record, so nothing is invented). A gap of even one
    // byte starts a new segment, so sparse firmware never pays for giant
    // zero-filled spans. Materialized bytes are capped at 64 MiB total.
    // Malformed lines/checksum failures fail with the 1-based line number.
    static Result<BinaryImage> loadIntelHex(const std::string& path);
    static Result<BinaryImage> loadSRecord(const std::string& path);
    // Whole file -> one R+X Ram segment at opts.base (entry defaults to
    // base). Bare binary has no self-describing base, so BinaryImage::load
    // does NOT auto-detect it — call this (or the CLI --raw path) explicitly.
    static Result<BinaryImage> loadRawImage(
        const std::string& path, const RawImageOptions& opts = {});

    // ---- PE/PE+ loader (Phase 1, Workstream 1) ----
    // Loads a PE32 (optional-header magic 0x10b) or PE32+ (0x20b) image:
    // sections -> segments/sections (ImageBase + RVA, MEM_* -> Perms,
    // uninitialized data -> Nobits zero-fill), import directory ->
    // imports as "dll.func" External symbols (each thunk also records
    // a JumpSlot RelocEntry at its IAT slot so externAt() resolves
    // them), delay-import directory -> the same model (best-effort),
    // export directory ->
    // exports/symbols, base relocations -> relocations (recorded, NOT
    // applied — bytes stay at the preferred ImageBase),
    // AddressOfEntryPoint -> entryPoints, CodeView RSDS (dir 6) ->
    // pdbPath/pdbGuid/pdbAge, exception directory (dir 3, .pdata) ->
    // "fn_<hex>" Function symbols with exact extents (stripped-binary
    // function inventory; .xdata UNWIND_INFO flags -> unwindFlags and
    // CHAININFO secondary ranges -> extra fn_<hex> symbols), TLS
    // directory (dir 9) -> ".tls_callback.N"
    // symbols, bound-import directory (dir 11) -> per-DLL External
    // imports, forwarded exports -> External export + "DLL.Func"
    // import, load-config directory (dir 10) -> Guard CF / SafeSEH
    // function tables and CFG check/dispatch pointers as extra
    // "fn_<hex>" Function candidates (best-effort). arch() maps the COFF machine
    // (i386->X86, x64->X64, ARM->ARM, ARM64->AARCH64; unknown machines
    // keep the RV32 default — ArchId has no "unknown"). PE images are
    // metadata for the db/disasm layers; the x86/x64 backend is Phase 2.
    // Deferred: Rich header, ARM64EC, reloc application.
    static Result<BinaryImage> loadPe(const std::string& path);

    // ---- Mach-O loader (Phase 1, Workstream 1) ----
    // Loads thin Mach-O (MH_MAGIC/MH_CIGAM 32-bit, MH_MAGIC_64/MH_CIGAM_64
    // 64-bit, both byte orders) and fat/universal binaries
    // (FAT_MAGIC/FAT_CIGAM, FAT_MAGIC_64/FAT_CIGAM_64). Fat slices are
    // ranked arm64 > x86_64 > arm64e > i386 > first. LC_SEGMENT(_64) ->
    // segments/sections (initprot -> Perms, zerofill -> Nobits,
    // __PAGEZERO-style guard segments skipped), LC_SYMTAB ->
    // symbols/imports/exports (N_EXT defined -> exports), dylib load
    // commands -> install-name imports (incl. LC_SUB_* variants),
    // LC_DYSYMTAB indirect symbols -> named stub/lazy-pointer symbols,
    // LC_DYLD_INFO(_ONLY) bind/rebase/lazy streams -> External imports
    // + RelocEntries and the export trie -> exports/symbols,
    // LC_DYLD_CHAINED_FIXUPS imports table + DYLD_CHAINED_PTR_64 chains
    // -> imports + fixup relocations, LC_FUNCTION_STARTS -> "fn_<hex>"
    // Function symbols (stripped-binary function inventory; size 0),
    // LC_MAIN -> entryPoints.
    // arch() maps cputype (ARM64/ARM64_32->AARCH64, X86_64->X64,
    // I386->X86, ARM->ARM). Mach-O images are metadata for the db/disasm
    // layers; no Mach-O backend exists yet. Deferred: LC_UNIXTHREAD,
    // encryption info, LC_DATA_IN_CODE, non-PTR_64 chained-fixup
    // formats.
    static Result<BinaryImage> loadMachO(const std::string& path);

    // Format-sniffing dispatcher: ELF magic -> EI_CLASS 1 (ElfFile+fromElf)
    // / EI_CLASS 2 (loadElf64); 'MZ' -> loadPe (unambiguous: the two-byte
    // DOS magic is checked before the text-format sniff, so a raw binary
    // that happens to start with 'MZ' is claimed by the PE loader and
    // then fails PE validation rather than the raw path); Mach-O thin
    // and fat magics -> loadMachO (checked before the text-format sniff;
    // 0xCAFEBABE collides with the Java .class magic — claimed as fat
    // Mach-O, a real .class fails fat_arch validation cleanly); first
    // non-whitespace byte ':' -> loadIntelHex, 'S' -> loadSRecord;
    // anything else (incl. bare binary) -> failure suggesting
    // loadRawImage()/--raw.
    static Result<BinaryImage> load(const std::string& path);

private:
    // Segment byte storage, index-aligned with `segments`.
    std::vector<std::vector<uint8_t>> segmentData_;
    std::vector<ImagePatch> patchLog_;
    // Retained source file bytes + loader format tag (see
    // exportPatchedBinary). Populated by BinaryImage::load* loaders and
    // re-populated by ReprojDb::toImage() from the source_image table.
    std::vector<uint8_t> sourceBytes_;
    std::string sourceFormat_;
    Addr imageBase_ = 0;
    ArchId arch_ = ArchId::RV32;

    // Index of the segment fully containing [addr, addr+length) whose
    // perms include `need`, or -1. length==0 checks `addr` as a point.
    int findSegment(Addr addr, size_t length, Perm need) const;
    // Shared patch write path: memcpy into segment storage + log entry.
    bool writeBytes(Addr addr, std::span<const uint8_t> bytes);
};

// ProgramView adapter over a BinaryImage (Phase-2 prerequisite): exposes
// any loaded image — ELF64, PE, Mach-O, firmware, raw — through the
// read-only byte/symbol surface the decompiler pipeline consumes
// (buildFunction/discoverFunctions, the IR passes, emit, and the
// dc_disasm Analyzer). Construct once per analysis run; conversion of
// sections/symbols/strings/externals happens eagerly in the ctor, after
// which every query is const and safe for concurrent calls (the Analyzer
// fans builds out to worker threads).
//
// Fidelity notes vs ElfFile:
//   * sections()/isExecutableAddress()/sectionEnd() reproduce the ELF
//     SHF_ALLOC/WRITE/EXECINSTR semantics by mapping ImageSection perms
//     back onto SHF_* flag bits (Read -> ALLOC, Write -> WRITE,
//     Exec -> EXECINSTR; fileBacked -> SHT_PROGBITS else SHT_NOBITS).
//   * view()/readU16()/readU32() delegate to BinaryImage's segment
//     storage, which serves materialized (patched) bytes — the memsz
//     zero-fill tail is visible where ElfFile::view would fail. Byte
//     reads for code/data are identical.
//   * isReadOnlyData() additionally requires the range to lie inside a
//     segment's file-backed (filesz) extent, so zero-fill bytes can
//     never fold as constants.
//   * externals come from imports (kind External); `function` is set
//     only for symbols referenced by a JumpSlot relocation — the
//     STT_FUNC/JUMP_SLOT nuance of ElfFile is approximated. externAt()
//     resolves absolute-address RelocEntry slots (Absolute32/64,
//     JumpSlot); pltExternAt() always returns nullptr (no PLT model),
//     and discoveredSymbols() is always empty (discovery results are
//     ElfFile-side mutable state; Analyzer re-runs discovery on the
//     view when functions() is empty).
class ImageProgramView final : public ProgramView {
public:
    explicit ImageProgramView(const BinaryImage& image);

    std::optional<std::span<const uint8_t>> view(
        Addr addr, size_t length) const override;
    std::optional<uint32_t> readU32(Addr addr) const override;
    std::optional<uint16_t> readU16(Addr addr) const override;
    bool isExecutableAddress(Addr addr) const override;
    Addr sectionEnd(Addr addr) const override;
    bool isReadOnlyData(Addr addr, size_t length) const override;
    Addr entry() const override { return image_.entry(); }
    ArchId arch() const override { return image_.arch(); }
    uint64_t fingerprint() const override { return image_.fingerprint(); }

    const std::vector<ElfSymbol>& symbols() const override {
        return functions_;
    }
    std::vector<const ElfSymbol*> functions() const override {
        return functionPtrs_;
    }
    const ElfSymbol* functionAt(Addr addr) const override;
    const std::vector<ElfSymbol>& objects() const override {
        return objects_;
    }
    const ElfSymbol* objectAt(Addr addr) const override;
    const std::vector<ElfString>& strings() const override {
        return strings_;
    }
    const ElfString* stringAt(Addr addr) const override;
    const std::vector<ElfExternal>& externals() const override {
        return externals_;
    }
    const ElfExternal* externAt(Addr addr,
                                int32_t* addend = nullptr) const override;
    const ElfExternal* pltExternAt(Addr /*addr*/) const override {
        return nullptr;  // no PLT-stub model (see class comment)
    }
    const std::vector<ElfSymbol>& discoveredSymbols() const override {
        return noDiscovered_;
    }
    const std::vector<ElfSection>& sections() const override {
        return sections_;
    }

private:
    const BinaryImage& image_;
    std::vector<ElfSection> sections_;
    std::vector<ElfSymbol> functions_;   // symbols() table (defined funcs)
    std::vector<ElfSymbol> objects_;
    std::vector<ElfString> strings_;
    std::vector<ElfExternal> externals_;
    std::vector<const ElfSymbol*> functionPtrs_;
    // Always empty: discovered symbols are mutable ElfFile state; the
    // ProgramView contract is read-only (see class comment).
    std::vector<ElfSymbol> noDiscovered_;
    // addr -> (externals_ index, addend): absolute-address relocation
    // slots resolved through the recorded RelocEntry table.
    std::unordered_map<Addr, std::pair<uint32_t, int32_t>> externSlots_;
    // Merged [vaddr, vaddr+filesz) extents — the file-backed byte ranges
    // isReadOnlyData() requires (segment zero-fill tails excluded).
    std::vector<std::pair<Addr, Addr>> fileRanges_;

    // True when [begin, end) is fully covered by fileRanges_.
    bool rangeFileBacked(uint64_t begin, uint64_t end) const;
};

}  // namespace dc
