#pragma once

#include "dc/arch.hpp"
#include "dc/program_view.hpp"
#include "dc/result.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {

// ElfSection/ElfSymbol/ElfExternal/ElfString live in program_view.hpp —
// they are the format-neutral records ProgramView exchanges; this header
// re-exports them through its include for existing consumers.

struct ElfSegment {
    uint32_t type = 0;
    uint32_t offset = 0;
    Addr vaddr = 0;
    Addr filesz = 0;
    Addr memsz = 0;
    uint32_t flags = 0;
};

// ElfFile is the ELF32 ProgramView: the concrete image+symbol+string+
// section API the pipeline consumes, now also reachable through the
// format-agnostic ProgramView interface (non-ELF images adapt via
// ImageProgramView in image.hpp).
class ElfFile : public ProgramView {
public:
    // Fallible loaders: Result carries the error message on failure.
    static Result<ElfFile> load(const std::string& path);
    // Flat-binary loader (--raw): the whole file becomes one executable
    // ALLOC section at `base`; entry defaults to `base`. No symbols —
    // function discovery runs as for stripped ELFs.
    static Result<ElfFile> loadRaw(const std::string& path, Addr base);

    const std::vector<ElfSymbol>& symbols() const override { return symbols_; }
    std::vector<const ElfSymbol*> functions() const override;
    const ElfSymbol* functionAt(Addr addr) const override;
    // Named data objects (STT_OBJECT in allocated non-exec sections) used to
    // print absolute load/store addresses as `&name` instead of raw hex.
    const std::vector<ElfSymbol>& objects() const override { return objects_; }
    const ElfSymbol* objectAt(Addr addr) const override;
    // Printable NUL-terminated strings found in allocated read-only sections
    // outside every named object, sorted by address.
    const std::vector<ElfString>& strings() const override { return strings_; }
    // Undefined symbols referenced by applied relocations, in first-use
    // order. Empty for non-dynamic images.
    const std::vector<ElfExternal>& externals() const override { return externals_; }
    // The undefined symbol whose applied absolute-address relocation
    // (R_RISCV_32/64 or JUMP_SLOT) wrote the word at `addr` — a GOT entry
    // or relocated data slot holding the symbol's (unresolvable, S=0)
    // address. PC-relative relocations record the extern but not the slot.
    // `addend`, when non-null, receives the relocation addend (symbol+offset
    // references). nullptr when `addr` is not an extern relocation slot.
    const ElfExternal* externAt(Addr addr, int32_t* addend = nullptr) const override;
    // The undefined symbol a PLT stub at `addr` jumps to, or nullptr.
    // Stubs are recognized as `auipc rd,hi; lw rd2,lo(rd); jr rd2` sequences
    // computing a GOT slot tied to an undefined symbol.
    const ElfExternal* pltExternAt(Addr addr) const override;
    // Exact-start lookup: the string beginning at `addr`, or nullptr.
    const ElfString* stringAt(Addr addr) const override;
    // Register a function discovered by traversal/sweep (stripped binaries) so
    // functionAt-based lookups (call arity, callee types) resolve it too.
    void addDiscoveredSymbol(const ElfSymbol& sym) { discovered_.push_back(sym); }
    // Rename a symbol by exact name or address across the symbol, object,
    // and discovered-symbol tables (--rename support). Returns true when at
    // least one entry matched.
    bool renameSymbol(const std::string& name, const std::string& newName);
    bool renameSymbolAt(Addr addr, const std::string& newName);
    // Rename an undefined external by exact name. Externals carry no
    // address, so renameSymbolAt cannot reach them; renameSymbol covers
    // them by name but this variant never touches defined symbols.
    // Returns true when a match was renamed.
    bool renameExternal(const std::string& name, const std::string& newName);
    // Functions discovered on stripped binaries and registered via
    // addDiscoveredSymbol (read-only view for name-collision checks).
    const std::vector<ElfSymbol>& discoveredSymbols() const override {
        return discovered_;
    }
    // Cheap image fingerprint for --save/--load sanity checks: FNV-1a over
    // the file size, ELF header fields (entry/type/image base), every
    // section header, and a bounded head sample (up to 2 KiB per section,
    // 64 KiB total) of every allocated section's contents. It detects "a
    // different binary was loaded"; changes past the per-section sample are
    // not hashed, so it is a heuristic warning source, not a guarantee.
    uint64_t fingerprint() const override;
    const std::vector<ElfSection>& sections() const override { return sections_; }
    // Program headers (all types, including non-PT_LOAD). Loaders that
    // build a mapped image (BinaryImage::fromElf) need the PT_LOAD ranges.
    const std::vector<ElfSegment>& segments() const { return segments_; }
    // Raw bytes of a named section (e.g. ".debug_info") — works for
    // non-alloc sections that `view()` cannot reach. Empty span when the
    // section is missing or has no file bytes (SHT_NOBITS).
    std::optional<std::span<const uint8_t>> sectionBytes(const std::string& name) const;
    // File bytes backing one allocated section, at the section's own file
    // offset — unlike view(), overlapping sections cannot alias each
    // other's bytes. nullopt for non-alloc/NOBITS/empty/out-of-file
    // sections. Used by --search.
    std::optional<std::span<const uint8_t>> sectionImage(const ElfSection& s) const;

    std::optional<std::span<const uint8_t>> view(Addr addr, size_t length) const override;
    // True when [addr, addr+length) lies fully inside an allocated,
    // non-writable, non-executable, file-backed section — bytes there are
    // constants, so loads from them can fold.
    bool isReadOnlyData(Addr addr, size_t length) const override;
    std::optional<uint32_t> readU32(Addr addr) const override;
    std::optional<uint16_t> readU16(Addr addr) const override;
    bool isExecutableAddress(Addr addr) const override;
    Addr sectionEnd(Addr addr) const override;

    Addr entry() const override { return entry_; }
    // Path the image was loaded from ("" for images not file-backed).
    // DWARF split-file resolution anchors relative .dwo/.gnu_debuglink/
    // build-id searches on it.
    const std::string& sourcePath() const { return path_; }
    // ElfFile only loads ELF32/EM_RISCV/little-endian images (see
    // ElfFile::load), so the architecture is always RV32.
    ArchId arch() const override { return ArchId::RV32; }
    Addr imageBase() const { return imageBase_; }
    uint32_t type() const { return type_; }

private:
    std::vector<uint8_t> data_;
    std::vector<ElfSection> sections_;
    std::vector<ElfSegment> segments_;
    std::vector<ElfSymbol> symbols_;
    std::vector<ElfSymbol> objects_;
    std::vector<ElfString> strings_;
    std::vector<ElfSymbol> discovered_;
    // Undefined symbols referenced by applied relocations plus the slot
    // address -> (externals_ index, addend) map used by externAt().
    std::vector<ElfExternal> externals_;
    std::unordered_map<Addr, std::pair<uint32_t, int32_t>> externSlots_;
    // PLT stub entry pc -> externals_ index (see pltExternAt()).
    std::unordered_map<Addr, uint32_t> pltSlots_;
    Addr entry_ = 0;
    Addr imageBase_ = 0;
    uint32_t type_ = 0;
    std::string path_;  // sourcePath() — set by load()/loadRaw()
    // Applies SHT_REL/SHT_RELA fixups in place so view()/readU32() expose the
    // relocated image. Runs during load() for ET_EXEC/ET_DYN files that carry
    // dynamic relocation sections (PIE executables and shared objects), and
    // for ET_REL objects whose r_offset values are section-relative (mapped
    // through sh_info + the synthetic section layout).
    void applyRelocations();
    // Elf32_Shdr.sh_info per section, parallel to sections_. Only consumed
    // for ET_REL relocation target lookup; kept for all types for simplicity.
    std::vector<uint32_t> sectionInfo_;
};

}  // namespace dc
