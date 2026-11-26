// PDB (MSF 7.0) enrichment for the --image pipeline: CodeView RSDS
// discovery on PE images, PdbFile loading, and the mapping of PDB
// publics/procedures + TPI signatures onto the decompiler's symbol and
// signature-override surfaces. See cli_internal.hpp for the contract.
//
// Precedence: this is metadata enrichment, not an explicit naming
// channel. --rename (applied to img.symbols/discovered before/around
// view construction) and --type (merged field-wise afterwards) always
// win; PDB names only replace synthesized fallback names
// ("sub_<hex>"/"entry") on traversal-discovered functions, and PDB
// signatures only fill SigOverride fields the user left unset — the
// same field-wise merge the DWARF/project path uses in runPipeline.
//
// Known gaps (documented, not bugs):
//   * PDB line info IS consumed: loadImagePdb retains the PdbFile in
//     PdbImageInfo::pdbFile and pdbLineInfo() maps each built Function's
//     VA range through DBI section contributions + C13 line programs
//     into FnSourceLocs/FnLineMarks (same shapes DWARF/Go produce).
//     Functions whose addresses no section contribution covers (or a
//     PDB without a section-contribution substream) get no line marks.
//   * DBI section contributions are the only address->module map line
//     info has; pdbLineInfo() relies on them, so functions outside all
//     contributions (hand-written asm, gaps) get no file:line marks.
//   * TPI types have no TypeFactory/StructOverrides consumer in the
//     image pipeline (StructOverrides is keyed per-function-parameter-
//     register from DWARF); only function signatures are consumed, via
//     the canonical --type vocabulary.
//   * On symbolized PE images (exports present) traversal discovery
//     does not run, so PDB names reach only the signature-override map;
//     unexported functions are not added to the function list.

#include "cli_internal.hpp"

#include "dc/image.hpp"

#include <cstdio>

namespace dc {
namespace clidetail {

namespace {

// "sub_<hex>" exactly as cfg.cpp/disasm.cpp synthesize it — full-width
// lowercase hex of the 64-bit VA (hexPlain() truncates to u32 and is
// RV32-only, so it cannot be reused for x64 image bases).
std::string subHexName(Addr addr) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "sub_%llx",
                  static_cast<unsigned long long>(addr));
    return buf;
}

bool isFallbackName(const ElfSymbol& s) {
    return s.name == subHexName(s.value) ||
           s.name == "sub_" + std::to_string(s.value) || s.name == "entry";
}

// Clamps a 64-bit image extent down to a u32 PdbSection field.
uint32_t clamp32(uint64_t v) {
    return static_cast<uint32_t>(v > 0xffffffffull ? 0xffffffffull : v);
}

}  // namespace

PdbImageInfo loadImagePdb(const BinaryImage& img, const std::string& pePath) {
    PdbImageInfo info;
    // Only the PE loader tags its output "pe"; every other format
    // (ELF/ELF64/Mach-O/IHex/SRec/raw) skips discovery entirely.
    if (img.sourceFormat() != "pe") return info;

    // Convert the image's section table to PdbSection records so PDB
    // section:offset symbols map through the PE's own layout (the PDB's
    // embedded SectionHdr stream is only a fallback inside rvaOf()).
    std::vector<PdbSection> secs;
    secs.reserve(img.sections.size());
    for (const ImageSection& s : img.sections) {
        if (s.addr < img.imageBase()) continue;  // defensive; PE never does
        PdbSection ps;
        ps.name = s.name;
        ps.virtualSize = clamp32(s.size);
        ps.virtualAddress = clamp32(s.addr - img.imageBase());
        ps.sizeOfRawData = s.fileBacked ? clamp32(s.size) : 0;
        ps.pointerToRawData = clamp32(s.fileOffset);
        ps.characteristics = 0;
        secs.push_back(std::move(ps));
    }

    const PdbPeHint hint{img.pdbPath, img.pdbGuid, img.pdbAge};
    auto res = loadPdbForPe(pePath, hint, secs);
    if (!res) return info;  // no PDB found: degrade silently

    PdbFile pdb = std::move(res.value);
    info.loaded = true;
    info.path = pdb.sourcePath();
    info.publics = pdb.publics().size();
    info.functions = pdb.functions().size();
    info.modules = pdb.modules().size();
    info.types = pdb.types().size();
    pdb.collectImageFunctions(img.imageBase(), info.names, info.sigs);
    // Retain the file for pdbLineInfo(): the function list is not known
    // yet at this point, and moduleLines() decodes lazily per module.
    info.pdbFile = std::move(pdb);
    return info;
}

void applyPdbFunctionNames(const PdbImageInfo& info,
                           std::vector<ElfSymbol>& discovered) {
    if (!info.loaded) return;
    for (auto& s : discovered) {
        if (!isFallbackName(s)) continue;
        const auto it = info.names.find(s.value);
        if (it == info.names.end() || it->second.empty()) continue;
        // Never let a PDB name squat in the generated-name namespace
        // (sub_*/str_*/csr_*/tmp_*/...) — same rule --rename enforces.
        if (isGeneratedSymbolName(it->second) ||
            isGeneratedSymbolName(sanitizeName(it->second))) {
            continue;
        }
        s.name = it->second;
    }
}

std::optional<Addr> pdbSectionVa(const BinaryImage& img, uint16_t section) {
    if (section == 0 || section > img.sections.size()) return std::nullopt;
    // PE loader pushes one ImageSection per section-table entry, in
    // order — index section-1 is the 1-based PDB section number.
    return img.sections[section - 1].addr;
}

void pdbLineInfo(const PdbFile& pdb, const BinaryImage& img,
                 const Function& fn,
                 FnSourceLocs& sourceLocs, FnLineMarks& lineMarks) {
    if (fn.size == 0) return;
    const Addr fnEnd = fn.address + fn.size;
    if (fnEnd < fn.address) return;  // wrapped extent: nothing sane to map

    // Candidate modules: DBI section contributions whose VA range
    // overlaps the function. Contribution offsets are section-relative
    // (RVA space); adding the section's image VA yields absolute
    // addresses — the same base rvaOf() computes for symbols.
    std::vector<uint32_t> modules;
    {
        std::unordered_set<uint32_t> seen;
        for (const PdbSectionContribution& c : pdb.contributions()) {
            if (c.size == 0) continue;
            const std::optional<Addr> base = pdbSectionVa(img, c.section);
            if (!base) continue;
            const Addr lo = *base + c.offset;
            const Addr hi = lo + c.size;
            if (hi < lo) continue;                    // overflow
            if (fn.address >= hi || fnEnd <= lo) continue;
            if (seen.insert(c.module).second) modules.push_back(c.module);
        }
    }
    if (modules.empty()) return;

    // Every C13 line row of a contributing module whose section:offset
    // lands inside the function range becomes a LineMark. Rows are
    // per-range in PDB (offset..endOffset -> startLine..endLine); the
    // emitter's "last mark at or before" lookup needs only the row
    // start, exactly like .debug_line address rows.
    std::vector<LineMark> marks;
    for (const uint32_t mod : modules) {
        const PdbModuleLines* ml = pdb.moduleLines(mod);
        if (!ml) continue;
        for (const PdbLineEntry& e : ml->lines) {
            const std::optional<Addr> base = pdbSectionVa(img, e.section);
            if (!base) continue;
            const Addr va = *base + e.offset;
            if (va < fn.address || va >= fnEnd) continue;
            if (e.file < 0 ||
                e.file >= static_cast<int32_t>(ml->files.size())) {
                continue;
            }
            const std::string& file = ml->files[e.file].name;
            if (file.empty()) continue;
            LineMark m;
            m.addr = va;
            m.file = file;
            m.line = static_cast<int>(e.startLine);
            marks.push_back(std::move(m));
        }
    }
    if (marks.empty()) return;
    // Rows from several modules/sections interleave arbitrarily;
    // emitter lookups require address-sorted marks. Stable sort keeps
    // the first writer on duplicate addresses.
    std::stable_sort(marks.begin(), marks.end(),
                     [](const LineMark& a, const LineMark& b) {
                         return a.addr < b.addr;
                     });
    marks.erase(std::unique(marks.begin(), marks.end(),
                            [](const LineMark& a, const LineMark& b) {
                                return a.addr == b.addr;
                            }),
                marks.end());

    // Header `/* fn @ 0xADDR (file:line) */`: first row's location,
    // only when no earlier metadata channel already supplied one.
    if (!sourceLocs.count(fn.address)) {
        SourceLoc loc;
        loc.file = marks.front().file;
        loc.line = marks.front().line;
        sourceLocs[fn.address] = std::move(loc);
    }
    if (!lineMarks.count(fn.address)) {
        lineMarks[fn.address] = std::move(marks);
    }
}

}  // namespace clidetail
}  // namespace dc
