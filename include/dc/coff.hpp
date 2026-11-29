#pragma once

// Minimal COFF (Common Object File Format) object parser — MSVC .obj
// files and the .obj members inside .lib static archives.
//
// Scope (v1, deliberately minimal — this is a signature-extraction
// loader, not a link editor):
//   * IMAGE_FILE_HEADER (20 bytes) + IMAGE_SECTION_HEADER (40 bytes)
//     tables, including "/<offset>" long section names resolved through
//     the string table.
//   * Symbol table (18-byte IMAGE_SYMBOL records, aux records skipped)
//     + string table for long symbol names.
//   * Section -> synthetic address layout mirroring ElfFile's ET_REL
//     path (src/elf.cpp): allocatable sections are laid out consecutively
//     from base 0x1000 on a uniform 16-byte stride (COFF section headers
//     carry no alignment field, unlike ELF; nonzero base keeps addr 0
//     the invalid sentinel). Symbol Value fields are section-relative
//     offsets in .obj files and are rebased onto these addresses.
//   * Relocations are NOT parsed or applied. .text bytes therefore keep
//     their link-time placeholder values: IMAGE_REL_AMD64_REL32 call
//     displacements and absolute addends are whatever the assembler
//     emitted (usually -4/0 or a section offset). This is acceptable for
//     .resig generation — masked-pattern building already wildcards the
//     trailing displacement bytes of every Branch*/Call* terminator and
//     any aligned word pointing inside the image — but patterns derived
//     from COFF objects are slightly weaker than from linked images.
//     TODO(coff): parse IMAGE_RELOCATION records to mask relocated
//     fields explicitly if pattern quality demands it.
//   * Bigobj (ANON_OBJECT_BIG_OBJ, 0xC7A1...) and COFF import-library
//     short-import members are NOT supported — looksLikeCoff() rejects
//     them so archive scanning simply skips them.
//
// Function-symbol heuristic (COFF carries no symbol sizes or STT_* types
// like ELF; documented approximation):
//   * StorageClass is EXTERNAL (2), STATIC (3), or WEAK_EXTERNAL (105),
//     NumberOfAuxSymbols == 0 (excludes section symbols, which carry an
//     aux record, and file/section-name pseudo-symbols).
//   * SectionNumber names a defined section ([1, NumberOfSections])
//     whose characteristics mark it executable: IMAGE_SCN_CNT_CODE
//     (0x20) or IMAGE_SCN_MEM_EXECUTE (0x20000000).
//   * Type indicates a function: type == 0x20 (MSVC's observed
//     function encoding, IMAGE_SYM_TYPE base-type FUNCTION<<4) or the
//     derived-type low nibble == IMAGE_SYM_DTYPE_FUNCTION (2), OR
//     type == 0 (untyped — MSVC emits Type=0 for some external
//     functions; only accepted in executable sections).
//   * Size is synthesized: the offset gap to the next function symbol
//     in the same section, else the remainder of the section's
//     file-backed extent. Both are nonzero by construction.
//
// Machine -> ArchId: AMD64 (0x8664) -> X64 (dc_x86 backend), I386
// (0x14c) -> X86 (parsed, but no x86-32 backend exists yet so .resig
// builds produce no entries), ARM64 (0xaa64) -> AARCH64, ARM (0x1c0)
// and ARMNT (0x1c4) -> ARM. Any other machine value fails the parse —
// extend machineFor() as backends land.
//
// The object is exposed as a dc::BinaryImage (one segment+section per
// allocatable COFF section, ImageSymbol{kind=Function} per candidate)
// so ImageProgramView supplies the ProgramView the decompiler/.resig
// pipeline consumes — same adapter path PE/Mach-O images already use.

#include "dc/image.hpp"
#include "dc/result.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dc {

class CoffObject {
public:
    // Loads and parses a COFF object from disk.
    static Result<CoffObject> load(const std::string& path);
    // Parses COFF object bytes already in memory.
    static Result<CoffObject> parse(std::vector<uint8_t> bytes);

    // Cheap plausibility check on raw bytes — used by re-siggen to
    // sniff archive members before staging them. Performs only header
    // sanity (known machine, section table fits, symbol table in
    // range); full validation happens in parse(). Returns false for
    // bigobj/import-lib-short-form/unknown-machine blobs.
    static bool looksLikeCoff(const uint8_t* data, size_t size);

    uint16_t machine() const { return machine_; }
    // Short machine tag for diagnostics ("x64", "i386", "arm64", ...).
    const char* machineName() const;
    // Target architecture for the dc_arch backend registry.
    ArchId arch() const { return arch_; }

    // Candidate function symbols (ImageSymbol kind=Function, value =
    // synthetic VA, size = synthesized extent). Kept for callers that
    // want the list without materializing the image.
    const std::vector<ImageSymbol>& functions() const { return functions_; }

    // Materialize the object as a BinaryImage: allocatable sections
    // become Ram segments (file-backed raw bytes where present,
    // zero-fill tail), function candidates become symbols. Wrap the
    // result in ImageProgramView for the ProgramView interface.
    BinaryImage toImage() const;

private:
    struct Section {
        std::string name;
        uint32_t characteristics = 0;
        uint32_t virtualSize = 0;
        Addr syntheticAddr = 0;   // 0 = non-allocatable / not laid out
        uint64_t memSize = 0;     // materialized extent
        bool alloc = false;
        bool exec = false;
        bool fileBacked = false;
        uint64_t fileOffset = 0;  // PointerToRawData into bytes_
        uint64_t rawSize = 0;     // SizeOfRawData
    };

    std::vector<uint8_t> bytes_;
    uint16_t machine_ = 0;
    ArchId arch_ = ArchId::RV32;
    std::vector<Section> sections_;   // index 0 = COFF section 1
    std::vector<ImageSymbol> functions_;
};

}  // namespace dc
