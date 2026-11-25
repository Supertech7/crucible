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
//   * PDB line info (per-module C13 debug streams + the DBI file-info
//     substream) is not decoded by PdbFile, so FnSourceLocs/FnLineMarks
//     stay empty — no file:line comments for PE inputs.
//   * DBI section contributions map address ranges to modules, but a
//     module's *source* file requires the undecoded file-info stream;
//     contributions are exposed via PdbFile::contributions() for future
//     consumers.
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

}  // namespace clidetail
}  // namespace dc
