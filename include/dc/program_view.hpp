#pragma once

// Format-agnostic program view (BUILD_PLAN Phase-2 prerequisite).
//
// ProgramView is the read-only byte/symbol abstraction the decompiler
// pipeline consumes: CFG building (cfg.cpp), the IR passes
// (resolveIndirectCallTargets / foldConstDataLoads / recoverSwitches /
// const-init recovery), the emission layer, and the dc_disasm Analyzer.
// ElfFile implements it directly; ImageProgramView adapts a
// BinaryImage (ELF64, PE, Mach-O, firmware, raw) onto the same surface
// so the pipeline can run on non-ELF32 images.
//
// The Elf*-prefixed record types below are plain data structs, not
// ELF-specific: they predate the format-agnostic image model and are
// reused verbatim as the ProgramView currency (renaming them is out of
// scope). Adapters convert their native symbol/section models into
// these records.
//
// Contract:
//   * All queries are CONST and read-only. Implementations must be safe
//     for concurrent calls from multiple threads — Analyzer fans
//     buildFunction/resolveIndirectCallTargets out to worker threads
//     while only reading the view.
//   * Returned references, pointers, and spans must remain valid for the
//     lifetime of the view object (same rule ElfFile already follows).
//   * Mutation APIs (renameSymbol*, addDiscoveredSymbol, patching) are
//     deliberately NOT part of the interface — they stay on ElfFile and
//     the CLI layer.
//
// Known adapter gaps (documented, acceptable for Phase 2): there is no
// PLT-stub model (pltExternAt -> nullptr), no DWARF, and extern
// relocation slots are approximated from recorded RelocEntry tables —
// emission on non-ELF images is reduced-feature by design.

#include "dc/arch.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace dc {

// Section record (ELF section-header equivalent). `flags` carries the
// SHF_* bit values consumers already test (SHF_WRITE=0x1, SHF_ALLOC=0x2,
// SHF_EXECINSTR=0x4); `type` carries the SHT_* values where meaningful
// (SHT_NOBITS=8 marks zero-fill/non-file-backed ranges). Adapters map
// their native section permissions onto these bits.
struct ElfSection {
    std::string name;
    uint32_t type = 0;
    uint32_t flags = 0;
    Addr addr = 0;
    uint32_t offset = 0;
    Addr size = 0;
    uint32_t link = 0;
    uint32_t entsize = 0;
};

struct ElfSymbol {
    std::string name;
    Addr value = 0;
    Addr size = 0;
    uint8_t info = 0;
    uint8_t other = 0;
    uint16_t shndx = 0;
};

// An undefined dynamic symbol (SHN_UNDEF) referenced by at least one
// applied relocation. `function` marks call targets (STT_FUNC or any
// JUMP_SLOT reference) versus data objects; the emitter prints
// `extern int32_t name();` / `extern int32_t name;` for them.
struct ElfExternal {
    std::string name;
    bool function = false;
};

// A printable NUL-terminated string discovered in a read-only allocated
// section that no named STT_OBJECT covers (Ghidra's "defined strings").
struct ElfString {
    Addr addr = 0;
    std::string text;
};

class ProgramView {
public:
    virtual ~ProgramView() = default;

    // ---- byte access (through the image's current/relocated view) ----
    // [addr, addr+length) must be fully backed; nullopt otherwise.
    // length==0 yields an engaged empty span (ElfFile::view semantics).
    virtual std::optional<std::span<const uint8_t>> view(
        Addr addr, size_t length) const = 0;
    virtual std::optional<uint32_t> readU32(Addr addr) const = 0;
    virtual std::optional<uint16_t> readU16(Addr addr) const = 0;

    // ---- address classification ----
    // True when `addr` lies in an allocated executable section.
    // Implementations prefer an exec section over a non-exec overlap
    // (crafted images), matching ElfFile::isExecutableAddress.
    virtual bool isExecutableAddress(Addr addr) const = 0;
    // End address of the allocated section containing `addr` (exec
    // preferred on overlap), 0 when unmapped. Used to bound decode and
    // size-0 function extents.
    virtual Addr sectionEnd(Addr addr) const = 0;
    // True when [addr, addr+length) lies fully inside an allocated,
    // non-writable, non-executable, FILE-BACKED section — bytes there
    // are constants, so loads from them can fold.
    virtual bool isReadOnlyData(Addr addr, size_t length) const = 0;

    // ---- identity ----
    // Primary entry point; 0 when the image declares none.
    virtual Addr entry() const = 0;
    // Target architecture (ArchId::RV32/RV64/... as set by the loader —
    // BinaryImage::arch(), RV32 for ELF32). cfg.cpp resolves the
    // decode/lift backend via backendFor(arch()); a view whose arch has
    // no backend fails buildFunction/discoverFunctions cleanly.
    virtual ArchId arch() const = 0;
    // Cheap image fingerprint for --save/--load sanity checks ("is this
    // the same binary?"). Heuristic, not cryptographic.
    virtual uint64_t fingerprint() const = 0;

    // ---- symbols / strings / externals ----
    // Defined function symbols (STT_FUNC equivalent), sorted by address.
    virtual const std::vector<ElfSymbol>& symbols() const = 0;
    // Pointers into symbols() — one per defined function.
    virtual std::vector<const ElfSymbol*> functions() const = 0;
    // Exact-start lookup first, then containment inside a sized symbol;
    // discovered (traversal-found) symbols count as functions too.
    virtual const ElfSymbol* functionAt(Addr addr) const = 0;
    // Named data objects (STT_OBJECT in allocated non-exec sections).
    virtual const std::vector<ElfSymbol>& objects() const = 0;
    virtual const ElfSymbol* objectAt(Addr addr) const = 0;
    // Printable strings in allocated read-only sections, sorted by addr.
    virtual const std::vector<ElfString>& strings() const = 0;
    // Exact-start lookup, then interior references resolve to the
    // containing string.
    virtual const ElfString* stringAt(Addr addr) const = 0;
    // Undefined symbols referenced by relocations/imports, in
    // first-use order. Empty for images without an import model.
    virtual const std::vector<ElfExternal>& externals() const = 0;
    // The undefined symbol whose absolute-address relocation wrote the
    // word at `addr`, or nullptr. `addend`, when non-null, receives the
    // relocation addend.
    virtual const ElfExternal* externAt(Addr addr,
                                        int32_t* addend = nullptr) const = 0;
    // The undefined symbol a PLT stub at `addr` jumps to, or nullptr.
    // Adapters without a PLT model return nullptr.
    virtual const ElfExternal* pltExternAt(Addr addr) const = 0;
    // Functions discovered by traversal/sweep on stripped binaries and
    // registered via ElfFile::addDiscoveredSymbol. Read-only here.
    virtual const std::vector<ElfSymbol>& discoveredSymbols() const = 0;

    // ---- sections ----
    virtual const std::vector<ElfSection>& sections() const = 0;
};

}  // namespace dc
