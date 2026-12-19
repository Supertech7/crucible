// PE32/PE32+ loader for BinaryImage (BUILD_PLAN Phase 1, Workstream 1).
//
// This is a SEPARATE parser from src/elf.cpp/src/elf64.cpp/src/firmware.cpp,
// matching the elf64.cpp pattern: a standalone format parser that feeds
// BinaryImage directly for the db/disasm layers. PE images loaded here
// are metadata only — the x86/x64 disassembly backend is Phase 2, so
// analyze()/lifter remain ELF32-only.
//
// Coverage:
//   - DOS header: 'MZ' magic, e_lfanew -> 'PE\0\0' signature.
//   - COFF header: Machine -> ArchId (0x14c i386 -> X86, 0x8664 x64 ->
//     X64, 0x1c0/0x1c4 ARM -> ARM, 0xaa64 ARM64 -> AARCH64; anything
//     else keeps the RV32 default since ArchId has no "unknown"),
//     NumberOfSections, SizeOfOptionalHeader, Characteristics.
//     IMAGE_FILE_RELOCS_STRIPPED suppresses base-relocation parsing.
//   - Optional header PE32 (magic 0x10b) and PE32+ (0x20b): ImageBase,
//     AddressOfEntryPoint, SizeOfHeaders, NumberOfRvaAndSizes and the
//     first 16 data directories. Directory entries are only parsed when
//     they fit inside SizeOfOptionalHeader (some stripped/minimal
//     headers truncate the directory array).
//   - Section table: 8-byte name, VirtualSize/VirtualAddress (RVA),
//     SizeOfRawData/PointerToRawData, Characteristics
//     (MEM_READ/WRITE/EXECUTE -> Perm; CNT_UNINITIALIZED_DATA -> Nobits
//     + zero file bytes; MEM_DISCARDABLE sections still load — they are
//     real bytes until the OS discards them post-load).
//   - Segments: each section maps to one Ram segment at
//     ImageBase + VirtualAddress; memsz = max(VirtualSize, fileBytes)
//     so file bytes past a short VirtualSize are not lost, and the
//     memsz-filesz tail zero-fills through addSegment.
//   - Imports (data directory 1): IMAGE_IMPORT_DESCRIPTOR array ->
//     per-DLL thunk walk (ILT, falling back to IAT) -> ImageSymbol
//     kind=External named "dll.func" (ordinals -> "dll.#N"), pushed to
//     both imports and symbols like the ELF loader's UNDEF symbols.
//     Each walked thunk also records a JumpSlot RelocEntry at the IAT
//     slot address (imageBase + FirstThunk + i*thunkSize) so
//     externAt()-style consumers can map slots back to the import —
//     the ELF JUMP_SLOT analogue (slot bytes stay the file's ILT
//     hint/name RVA; the loader overwrites them at load time).
//   - Delay-imports (data directory 13): ImgDelayDescr array -> the
//     same "dll.func" External + JumpSlot model via the INT (falling
//     back to the delay-IAT). Best-effort: malformed descriptors or
//     thunk tables stop the walk without failing the load (delay
//     imports are auxiliary metadata); the bound-IAT form is ignored.
//   - TLS (data directory 9): IMAGE_TLS_DIRECTORY -> AddressOfCallBacks
//     array -> one Function/Object ImageSymbol per callback VA
//     (".tls_callback.N"), skipped when the VA does not rebase into the
//     image. The raw-data/index fields carry no BinaryImage analogue.
//   - Bound imports (data directory 11): IMAGE_BOUND_IMPORT_DESCRIPTOR
//     array -> per-DLL External import named by the module string
//     (imports[] only — bound IAT slots hold resolved VAs, not
//     "dll.func" names). Best-effort like delay imports: a truncated or
//     malformed table stops the walk without failing the load. The
//     regular import walk also tolerates already-resolved IAT thunk
//     values (bound imports leave no ILT): untranslatable hint/name
//     RVAs are skipped rather than failing the load.
//   - Exports (data directory 0): IMAGE_EXPORT_DIRECTORY -> name
//     pointer, AddressOfFunctions/Names/Ordinals -> defined symbols in
//     exports and symbols; kind=Function when the target RVA lands in
//     an executable section, else Object. Forwarded exports (function
//     RVA pointing back inside the export directory at an ASCII
//     "DLL.Func" string) surface as an External export plus an External
//     "DLL.Func" import — the function lives in another image.
//   - Exception directory / .pdata (data directory 3):
//     IMAGE_RUNTIME_FUNCTION_ENTRY array {BeginAddress, EndAddress,
//     UnwindInfoAddress} of RVAs -> one "fn_<hex>" Function ImageSymbol
//     per entry (value = ImageBase + BeginAddress, size = EndAddress -
//     BeginAddress). This is the authoritative function-boundary table
//     that stripped x64/x86 PEs still carry for SEH unwind metadata —
//     it feeds function inventory directly where no symbol table
//     exists. Entries whose BeginAddress does not land in an
//     executable section are skipped (pdata should only cover code);
//     a truncated table fails the load like parseExports.
//     The referenced .xdata UNWIND_INFO records (UnwindInfoAddress) are
//     decoded too: the VersionFlags bits (EHANDLER/UHANDLER/CHAININFO)
//     are recorded per function VA in BinaryImage::unwindFlags, and a
//     UNW_FLAG_CHAININFO record's chained RUNTIME_FUNCTION — a
//     secondary non-contiguous code range — surfaces as another
//     "fn_<hex>" symbol (size = its own End-Begin). Unreadable .xdata
//     is skipped rather than fatal: unwind metadata is auxiliary.
//   - Load-config directory (data directory 10):
//     IMAGE_LOAD_CONFIG_DIRECTORY -> SafeSEH handler table, Guard CF
//     function table (both arrays of u32 RVAs) and the CFG check /
//     dispatch function pointers -> extra "fn_<hex>" Function
//     candidates deduplicated against symbols already emitted
//     (exports/pdata win). Pointer fields are absolute VAs rebased
//     onto RVAs; table fields are gated on the directory's Size
//     version field for PE32/PE32+. Best-effort like delay imports:
//     a truncated/undersized directory stops that walk without
//     failing the load.
//   - Relocations (data directory 5): IMAGE_BASE_RELOCATION blocks ->
//     RelocEntry records (offset = image VMA of the fixup word;
//     HIGHLOW -> Absolute32, DIR64 -> Absolute64, everything else ->
//     Other; ABSOLUTE padding entries skipped). Application is
//     DEFERRED — image bytes stay at the preferred ImageBase, which is
//     what static analysis sees anyway.
//   - Entry: AddressOfEntryPoint + ImageBase (skipped when 0).
//
// Deferred: Rich header, ARM64EC (machine 0xa641), reloc application.
// The certificate table (dir 4) is never dereferenced —
// its WIN_CERTIFICATE blob is opaque to us, so it cannot crash the
// loader. Bound imports need no special casing in the thunk walk: when
// the ILT is absent the IAT is walked instead and already-resolved
// thunk values fail RVA translation and are skipped (see
// walkImportThunks). The CodeView RSDS record (dir 6) IS parsed — into
// BinaryImage::pdbPath/pdbGuid/pdbAge for PDB discovery; NB10 and
// non-RSDS CodeView forms are skipped.
//
// Robustness: every file offset and RVA translation is bounds-checked
// (hostile-input discipline per plan §5.2); malformed input yields a
// Result failure, never a crash or an escaping exception. Materialized
// segment bytes are capped at kMaxImageBytes.

#include "dc/image.hpp"
#include "dc/pdb.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <limits>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace dc {
namespace {

// PE/COFF constants.
constexpr uint16_t kMachineI386 = 0x014c;
constexpr uint16_t kMachineArm = 0x01c0;
constexpr uint16_t kMachineArm64 = 0xaa64;
constexpr uint16_t kMachineArmNt = 0x01c4;   // ARMv7 Thumb-2
constexpr uint16_t kMachineAmd64 = 0x8664;

constexpr uint16_t kOptMagicPe32 = 0x010b;
constexpr uint16_t kOptMagicPe32Plus = 0x020b;

// COFF Characteristics bit we consult.
constexpr uint16_t kCharRelocsStripped = 0x0001;  // IMAGE_FILE_RELOCS_STRIPPED

// Section Characteristics bits.
constexpr uint32_t kScnCntUninitData = 0x00000080;  // IMAGE_SCN_CNT_UNINITIALIZED_DATA
constexpr uint32_t kScnMemExecute = 0x20000000;     // IMAGE_SCN_MEM_EXECUTE
constexpr uint32_t kScnMemRead = 0x40000000;        // IMAGE_SCN_MEM_READ
constexpr uint32_t kScnMemWrite = 0x80000000;       // IMAGE_SCN_MEM_WRITE

// Data directory indices.
constexpr size_t kDirExport = 0;
constexpr size_t kDirImport = 1;
constexpr size_t kDirException = 3;  // IMAGE_DIRECTORY_ENTRY_EXCEPTION
constexpr size_t kDirReloc = 5;
constexpr size_t kDirDebug = 6;
constexpr size_t kDirTls = 9;
constexpr size_t kDirLoadConfig = 10;
constexpr size_t kDirBoundImport = 11;
constexpr size_t kDirDelayImport = 13;
constexpr size_t kNumDirs = 16;

// IMAGE_DEBUG_TYPE_CODEVIEW: the debug data is a CodeView record; the
// modern "RSDS" form is GUID(16) + age(u32) + NUL-terminated PDB path.
constexpr uint32_t kDebugTypeCodeview = 2;
constexpr uint64_t kDebugDirEntrySize = 28;  // IMAGE_DEBUG_DIRECTORY
constexpr uint64_t kMaxDebugEntries = 64;

// Import thunk ordinal flag (top bit of the thunk entry).
constexpr uint64_t kOrdinalFlag32 = 0x80000000ull;
constexpr uint64_t kOrdinalFlag64 = 0x8000000000000000ull;
constexpr uint64_t kOrdinalMask32 = 0x0000ffffull;
constexpr uint64_t kOrdinalMask64 = 0x000000000000ffffull;

// Base-relocation types (high nibble of each u16 entry).
constexpr uint16_t kRelocAbsolute = 0;    // padding, skipped
constexpr uint16_t kRelocHighLow = 3;      // HIGHLOW: 32-bit absolute
constexpr uint16_t kRelocDir64 = 10;       // DIR64: 64-bit absolute

// UNWIND_INFO VersionFlags bits (dir-3 UnwindInfoAddress targets):
// version occupies bits 0-2, flags bits 3-7 of the first byte.
constexpr uint8_t kUnwFlagEhandler = 0x01;
constexpr uint8_t kUnwFlagUhandler = 0x02;
constexpr uint8_t kUnwFlagChainInfo = 0x04;

// Hostile-input caps, matching elf64.cpp.
constexpr uint64_t kMaxImageBytes = 1ull << 30;   // 1 GiB of segment storage
constexpr uint64_t kMaxFileBytes = 1ull << 30;    // 1 GiB input file
constexpr uint64_t kMaxRelocEntries = 1ull << 22; // ~4M fixup records
constexpr uint64_t kMaxDirEntries = 1ull << 16;   // import/export walk caps
constexpr uint64_t kMaxTlsCallbacks = 256;        // TLS callback array cap
constexpr uint64_t kMaxPdataEntries = 1ull << 20; // ~1M RUNTIME_FUNCTIONs
constexpr size_t kMaxName = 4096;

uint16_t read16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

uint32_t read32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t read64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i)
        v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

std::string hex16(uint32_t v) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s = "0x";
    for (int i = 3; i >= 0; --i)
        s.push_back(kHex[(v >> (i * 4)) & 0xf]);
    return s;
}

// u64-safe range check: [off, off+len) inside [0, total).
bool rangeInside(uint64_t off, uint64_t len, uint64_t total) {
    return off <= total && len <= total - off;
}

// Reads a whole file as bytes (same shape as firmware.cpp's readFile).
Result<std::vector<uint8_t>> readFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Result<std::vector<uint8_t>>::failure(
            "cannot open '" + path + "'");
    }
    in.seekg(0, std::ios::end);
    const auto end = in.tellg();
    if (end <= 0) {
        return Result<std::vector<uint8_t>>::failure(
            "empty or unreadable file");
    }
    if (static_cast<uint64_t>(end) > kMaxFileBytes) {
        return Result<std::vector<uint8_t>>::failure(
            "file exceeds the " + std::to_string(kMaxFileBytes) +
            " byte input limit");
    }
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> data(static_cast<size_t>(end));
    if (!in.read(reinterpret_cast<char*>(data.data()), end)) {
        return Result<std::vector<uint8_t>>::failure("failed to read file");
    }
    return Result<std::vector<uint8_t>>::success(std::move(data));
}

// Bounded NUL-terminated string read over a file range. `off` is a file
// offset already bounds-checked by the caller; the scan is capped so a
// missing NUL cannot run to EOF.
std::string cstringAt(const std::vector<uint8_t>& d, uint64_t off) {
    if (off >= d.size()) return {};
    const size_t start = static_cast<size_t>(off);
    const size_t limit =
        std::min(d.size(), start + static_cast<size_t>(kMaxName));
    size_t end = start;
    while (end < limit && d[end] != 0) ++end;
    if (end == limit) return {};  // unterminated within the cap
    return std::string(reinterpret_cast<const char*>(d.data() + start),
                       end - start);
}

// PE section header (40 bytes on disk).
struct PeSection {
    std::string name;
    uint32_t virtualSize = 0;
    uint32_t virtualAddress = 0;   // RVA
    uint32_t sizeOfRawData = 0;
    uint32_t pointerToRawData = 0; // file offset
    uint32_t characteristics = 0;
};

// Parsed optional-header scalars shared by PE32/PE32+.
struct PeOptional {
    uint16_t magic = 0;
    bool is64 = false;
    uint32_t addressOfEntryPoint = 0;  // RVA
    uint64_t imageBase = 0;
    uint32_t sizeOfHeaders = 0;
    uint32_t numberOfRvaAndSizes = 0;
    uint64_t dataDirOff = 0;          // file offset of dir[0]
    size_t numDirsAvailable = 0;      // dirs fitting in SizeOfOptionalHeader
};

// Mutable parse context: file bytes plus the structures built so far.
struct PeImage {
    const std::vector<uint8_t>& d;
    uint64_t fsz = 0;
    uint16_t machine = 0;
    uint16_t characteristics = 0;
    PeOptional opt;
    std::vector<PeSection> sections;

    explicit PeImage(const std::vector<uint8_t>& bytes) : d(bytes) {
        fsz = bytes.size();
    }

    // RVA -> file offset. Headers map 1:1 for rva < SizeOfHeaders;
    // section RVAs map through PointerToRawData over the RAW extent
    // [VirtualAddress, VirtualAddress+SizeOfRawData) — bytes in the
    // virtual-only tail have no file backing and return nullopt.
    std::optional<uint64_t> rvaToOff(uint64_t rva) const {
        if (rva >= opt.sizeOfHeaders) {
            for (const auto& s : sections) {
                const uint64_t va = s.virtualAddress;
                const uint64_t span = s.sizeOfRawData;
                if (span == 0 || rva < va || rva - va >= span) continue;
                const uint64_t off =
                    static_cast<uint64_t>(s.pointerToRawData) + (rva - va);
                if (!rangeInside(off, 1, fsz)) return std::nullopt;
                return off;
            }
            return std::nullopt;
        }
        if (!rangeInside(rva, 1, fsz)) return std::nullopt;
        return rva;
    }

    // Reads `len` bytes at an RVA (len must be small; callers bound it).
    bool readAtRva(uint64_t rva, uint8_t* out, uint64_t len) const {
        if (len == 0) return true;
        auto off = rvaToOff(rva);
        if (!off || !rangeInside(*off, len, fsz)) return false;
        std::memcpy(out, d.data() + *off, static_cast<size_t>(len));
        return true;
    }

    std::optional<uint32_t> u32AtRva(uint64_t rva) const {
        uint8_t b[4];
        if (!readAtRva(rva, b, 4)) return std::nullopt;
        return read32(b);
    }
    std::optional<uint16_t> u16AtRva(uint64_t rva) const {
        uint8_t b[2];
        if (!readAtRva(rva, b, 2)) return std::nullopt;
        return read16(b);
    }

    // Data directory entry for index i (bounds-checked against
    // NumberOfRvaAndSizes and the bytes that fit in the optional
    // header). Returns {rva, size}; rva==0 means absent.
    std::pair<uint32_t, uint32_t> dir(size_t i) const {
        if (i >= kNumDirs || i >= opt.numberOfRvaAndSizes ||
            i >= opt.numDirsAvailable) return {0, 0};
        const uint64_t eoff = opt.dataDirOff + i * 8;
        if (!rangeInside(eoff, 8, fsz)) return {0, 0};
        return {read32(d.data() + eoff), read32(d.data() + eoff + 4)};
    }
};

Result<PeOptional> parseOptional(const std::vector<uint8_t>& d,
                                 uint64_t optOff, uint16_t optSize,
                                 uint64_t fsz) {
    if (!rangeInside(optOff, optSize, fsz)) {
        return Result<PeOptional>::failure("optional header out of bounds");
    }
    const uint8_t* p = d.data() + optOff;
    PeOptional o;
    o.magic = read16(p);
    if (o.magic == kOptMagicPe32) {
        o.is64 = false;
    } else if (o.magic == kOptMagicPe32Plus) {
        o.is64 = true;
    } else {
        return Result<PeOptional>::failure(
            "unsupported optional header magic " + hex16(o.magic));
    }
    // Minimum bytes to cover through NumberOfRvaAndSizes.
    const uint64_t minSize = o.is64 ? 112 : 96;
    if (optSize < minSize) {
        return Result<PeOptional>::failure(
            "optional header too small for required fields");
    }
    o.addressOfEntryPoint = read32(p + 16);
    if (o.is64) {
        o.imageBase = read64(p + 24);
        o.numberOfRvaAndSizes = read32(p + 108);
        o.dataDirOff = optOff + 112;
    } else {
        o.imageBase = read32(p + 28);
        o.numberOfRvaAndSizes = read32(p + 92);
        o.dataDirOff = optOff + 96;
    }
    o.sizeOfHeaders = read32(p + 60);
    // Only directories that physically fit inside SizeOfOptionalHeader
    // are visible (stripped headers may truncate the array).
    const uint64_t dirBase = o.is64 ? 112 : 96;
    const uint64_t avail = optSize > dirBase ? optSize - dirBase : 0;
    o.numDirsAvailable =
        static_cast<size_t>(std::min<uint64_t>(avail / 8, kNumDirs));
    return Result<PeOptional>::success(o);
}

Result<std::vector<PeSection>> parseSections(const std::vector<uint8_t>& d,
                                             uint64_t tableOff,
                                             uint16_t count,
                                             uint64_t fsz) {
    // Division-based bound avoids count*40 overflow on crafted counts.
    if (count == 0 || tableOff > fsz || count > (fsz - tableOff) / 40) {
        return Result<std::vector<PeSection>>::failure(
            "malformed section table");
    }
    std::vector<PeSection> out;
    out.reserve(count);
    for (uint16_t i = 0; i < count; ++i) {
        const uint8_t* p = d.data() + tableOff + i * 40;
        PeSection s;
        // Name is 8 bytes, not necessarily NUL-terminated.
        size_t nlen = 0;
        while (nlen < 8 && p[nlen] != 0) ++nlen;
        s.name.assign(reinterpret_cast<const char*>(p), nlen);
        s.virtualSize = read32(p + 8);
        s.virtualAddress = read32(p + 12);
        s.sizeOfRawData = read32(p + 16);
        s.pointerToRawData = read32(p + 20);
        s.characteristics = read32(p + 36);
        out.push_back(std::move(s));
    }
    return Result<std::vector<PeSection>>::success(std::move(out));
}

Perm sectionPerms(uint32_t chars, bool uninit) {
    Perm p = static_cast<Perm>(0);
    if (chars & kScnMemRead) p = p | Perm::Read;
    if (chars & kScnMemWrite) p = p | Perm::Write;
    if (chars & kScnMemExecute) p = p | Perm::Exec;
    if (uninit) p = p | Perm::Nobits;
    return p;
}

// Loaded extent of a section in RVA space: max(VirtualSize, raw span).
uint64_t sectionSpan(const PeSection& s) {
    const uint64_t vsize = s.virtualSize != 0 ? s.virtualSize
                                            : s.sizeOfRawData;
    return std::max<uint64_t>(vsize, s.sizeOfRawData);
}

// Returns the section whose loaded extent contains `rva`, else nullptr.
const PeSection* sectionAtRva(const PeImage& img, uint64_t rva) {
    for (const auto& s : img.sections) {
        const uint64_t va = s.virtualAddress;
        const uint64_t span = sectionSpan(s);
        if (span != 0 && rva >= va && rva - va < span) return &s;
    }
    return nullptr;
}

// Walks one import thunk array (ILT or IAT) for `dll`: each nonzero
// thunk yields a "dll.func" (or "dll.#N" for ordinal imports)
// External symbol pushed to imports+symbols, deduplicated by `seen`.
// When `iatRva` is nonzero a JumpSlot RelocEntry is also recorded per
// slot at imageBase + iatRva + t*thunkSize — the ELF JUMP_SLOT
// analogue, letting externAt()-style consumers map IAT slots back to
// the import. thunkSize/oridnal flag derive from the optional-header
// magic.
Result<void> walkImportThunks(PeImage& img, uint64_t thunkRva,
                              uint64_t iatRva, const std::string& dll,
                              std::set<std::string>& seen,
                              BinaryImage& out) {
    const bool is64 = img.opt.is64;
    const uint64_t thunkSize = is64 ? 8 : 4;
    const uint64_t ordFlag = is64 ? kOrdinalFlag64 : kOrdinalFlag32;
    const uint64_t ordMask = is64 ? kOrdinalMask64 : kOrdinalMask32;
    for (uint64_t t = 0; t < kMaxDirEntries; ++t) {
        const uint64_t entryRva =
            static_cast<uint64_t>(thunkRva) + t * thunkSize;
        uint8_t tb[8];
        if (!img.readAtRva(entryRva, tb, thunkSize)) {
            return Result<void>::failure(
                "import thunk table truncated");
        }
        const uint64_t thunk = is64 ? read64(tb) : read32(tb);
        if (thunk == 0) break;
        std::string symName;
        if (thunk & ordFlag) {
            symName = dll + ".#" +
                      std::to_string(thunk & ordMask);
        } else {
            // RVA of IMAGE_IMPORT_BY_NAME: u16 hint + name.
            const uint64_t ibnRva = thunk & ~ordFlag;
            auto ibnOff = img.rvaToOff(ibnRva);
            // Untranslatable thunk targets are skipped rather than
            // fatal: bound-import images carry an IAT of already-
            // resolved absolute VAs (no ILT), and their hint/name RVAs
            // do not map back into this image. The DLL name is still
            // recovered by parseBoundImports.
            if (!ibnOff || !rangeInside(*ibnOff + 2, 1, img.fsz)) {
                continue;
            }
            const std::string fn = cstringAt(img.d, *ibnOff + 2);
            if (fn.empty()) continue;
            symName = dll + "." + fn;
        }
        if (seen.insert(symName).second) {
            ImageSymbol is;
            is.name = symName;
            is.kind = SymbolKind::External;
            out.imports.push_back(is);
            out.symbols.push_back(std::move(is));
        }
        if (iatRva != 0) {
            const uint64_t slotRva =
                static_cast<uint64_t>(iatRva) + t * thunkSize;
            // Saturating guard: imageBase + slotRva must not wrap.
            if (img.opt.imageBase <=
                std::numeric_limits<uint64_t>::max() - slotRva) {
                RelocEntry re;
                re.offset = img.opt.imageBase + slotRva;
                re.kind = RelocKind::JumpSlot;
                re.symbol = symName;
                out.relocations.push_back(std::move(re));
            }
        }
    }
    return Result<void>::success();
}

// Parses the import directory (dir 1): descriptors -> DLL name +
// ILT/IAT thunk walk -> "dll.func" External symbols.
Result<void> parseImports(PeImage& img, BinaryImage& out,
                          std::set<std::string>& seen) {
    const auto [dirRva, dirSize] = img.dir(kDirImport);
    if (dirRva == 0 || dirSize == 0) return Result<void>::success();

    // IMAGE_IMPORT_DESCRIPTOR is 20 bytes; count bounded by dir size and
    // a hard cap. A truncated tail descriptor fails via readAtRva.
    const uint64_t maxDesc =
        std::min<uint64_t>(dirSize / 20, kMaxDirEntries);
    for (uint64_t i = 0; i < maxDesc; ++i) {
        const uint64_t descRva =
            static_cast<uint64_t>(dirRva) + i * 20;
        uint8_t desc[20];
        if (!img.readAtRva(descRva, desc, 20)) {
            return Result<void>::failure("import descriptor out of bounds");
        }
        // All-zero descriptor terminates the array. (Checking only
        // OriginalFirstThunk would wrongly stop on bound-import
        // descriptors, which carry OFT=0 with a live FirstThunk.)
        bool allZero = true;
        for (uint8_t b : desc) {
            if (b != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero) break;
        const uint32_t nameRva = read32(desc + 12);
        const uint32_t oftRva = read32(desc + 0);
        const uint32_t ftRva = read32(desc + 16);
        const uint32_t thunkRva = oftRva != 0 ? oftRva : ftRva;
        if (nameRva == 0 || thunkRva == 0) continue;

        auto nameOff = img.rvaToOff(nameRva);
        if (!nameOff) {
            return Result<void>::failure(
                "import DLL name RVA out of bounds");
        }
        const std::string dll = cstringAt(img.d, *nameOff);
        if (dll.empty()) {
            return Result<void>::failure("import DLL name unreadable");
        }
        auto r = walkImportThunks(img, thunkRva, ftRva, dll, seen, out);
        if (!r) return r;
    }
    return Result<void>::success();
}

// Delay-load imports (data directory 13): ImgDelayDescr array -> the
// same "dll.func" External + JumpSlot model as parseImports. The
// descriptor's address fields are RVAs when grAttrs bit 0
// (dlattrRva) is set and VAs otherwise; VA fields are rebased onto
// RVAs by subtracting ImageBase when they fit. Best-effort: a
// truncated/malformed descriptor or thunk table stops the walk and
// returns success — delay imports are auxiliary metadata and must not
// fail the whole load. pBoundIAT is ignored (bound delay imports
// resolve through the same thunk walk).
Result<void> parseDelayImports(PeImage& img, BinaryImage& out,
                               std::set<std::string>& seen) {
    const auto [dirRva, dirSize] = img.dir(kDirDelayImport);
    if (dirRva == 0 || dirSize == 0) return Result<void>::success();
    // ImgDelayDescr is 32 bytes.
    const uint64_t maxDesc =
        std::min<uint64_t>(dirSize / 32, kMaxDirEntries);
    for (uint64_t i = 0; i < maxDesc; ++i) {
        const uint64_t descRva =
            static_cast<uint64_t>(dirRva) + i * 32;
        uint8_t desc[32];
        if (!img.readAtRva(descRva, desc, 32)) break;  // truncated tail
        if (read32(desc + 4) == 0) break;  // szName == 0: terminator
        const bool rvaFields = (read32(desc + 0) & 1) != 0;
        // Field offsets: name@4, pIAT@12, pINT@16 (VAs rebased when
        // dlattrRva is clear).
        const auto field = [&](size_t off) -> uint64_t {
            const uint32_t v = read32(desc + off);
            if (rvaFields) return v;
            // VA form: rebase onto RVA when the value sits at/above
            // ImageBase; results that don't fit a u32 RVA are poisoned
            // to u64-max so the caller skips the descriptor.
            if (static_cast<uint64_t>(v) >= img.opt.imageBase) {
                const uint64_t r =
                    static_cast<uint64_t>(v) - img.opt.imageBase;
                return r <= std::numeric_limits<uint32_t>::max()
                           ? r
                           : std::numeric_limits<uint64_t>::max();
            }
            return v;
        };
        const uint64_t nameRva = field(4);
        const uint64_t iatRva = field(12);
        const uint64_t intRva = field(16);
        const uint64_t thunkRva = intRva != 0 ? intRva : iatRva;
        if (nameRva == 0 || thunkRva == 0 ||
            nameRva == std::numeric_limits<uint64_t>::max() ||
            thunkRva == std::numeric_limits<uint64_t>::max() ||
            iatRva == std::numeric_limits<uint64_t>::max()) {
            continue;
        }
        auto nameOff = img.rvaToOff(nameRva);
        if (!nameOff) continue;  // skip malformed descriptor
        const std::string dll = cstringAt(img.d, *nameOff);
        if (dll.empty()) continue;
        auto r = walkImportThunks(img, thunkRva, iatRva, dll, seen, out);
        if (!r) break;  // truncated thunk table: keep what we have
    }
    return Result<void>::success();
}

// Bound imports (data directory 11): IMAGE_BOUND_IMPORT_DESCRIPTOR
// array (8 bytes each: TimeDateStamp u32, OffsetModuleName u16,
// NumberOfModuleForwarderRefs u16) -> one External import per DLL
// module name. Offsets are relative to the start of the bound-import
// directory blob. Best-effort like delay imports: a truncated tail or
// out-of-bounds name stops/skips rather than failing the load — the
// forwarder-ref table and bound IAT contents carry no extra
// BinaryImage-representable detail (the IAT holds resolved VAs).
Result<void> parseBoundImports(PeImage& img, BinaryImage& out,
                               std::set<std::string>& seen) {
    const auto [dirRva, dirSize] = img.dir(kDirBoundImport);
    if (dirRva == 0 || dirSize == 0) return Result<void>::success();
    const uint64_t maxDesc =
        std::min<uint64_t>(dirSize / 8, kMaxDirEntries);
    for (uint64_t i = 0; i < maxDesc; ++i) {
        const uint64_t descRva =
            static_cast<uint64_t>(dirRva) + i * 8;
        uint8_t desc[8];
        if (!img.readAtRva(descRva, desc, 8)) break;  // truncated tail
        if (read32(desc) == 0 && read16(desc + 4) == 0 &&
            read16(desc + 6) == 0) {
            break;  // all-zero descriptor terminates the array
        }
        const uint32_t nameOff = read16(desc + 4);
        if (nameOff == 0) continue;
        const uint64_t nameRva =
            static_cast<uint64_t>(dirRva) + nameOff;
        auto nameOffFile = img.rvaToOff(nameRva);
        if (!nameOffFile) continue;
        const std::string dll = cstringAt(img.d, *nameOffFile);
        if (dll.empty()) continue;
        // Library dependency name (not a "dll.func" symbol): imports[]
        // only, matching the Mach-O install-name convention. Dedup by
        // the same set used for "dll.func" names — a bare DLL name can
        // never collide with a dotted symbol name.
        if (seen.insert(dll).second) {
            ImageSymbol is;
            is.name = dll;
            is.kind = SymbolKind::External;
            out.imports.push_back(std::move(is));
        }
    }
    return Result<void>::success();
}

// TLS directory (data directory 9): IMAGE_TLS_DIRECTORY32/64 ->
// AddressOfCallBacks (a VA array of callback entry points, NUL
// terminated). Each callback becomes a ".tls_callback.N" symbol —
// Function when its VA rebases into an executable section, else
// Object. Best-effort: an absent/untranslatable callback array or a
// callback outside the image range is skipped, never fatal (TLS is
// auxiliary metadata, like delay imports).
Result<void> parseTls(PeImage& img, BinaryImage& out) {
    const auto [dirRva, dirSize] = img.dir(kDirTls);
    if (dirRva == 0 || dirSize == 0) return Result<void>::success();
    // Directory is 24 bytes (PE32) or 40 bytes (PE32+); AddressOf
    // CallBacks sits at offset 12 (u32 VA) / 24 (u64 VA).
    const bool is64 = img.opt.is64;
    const uint64_t minSize = is64 ? 40 : 24;
    if (dirSize < minSize) {
        return Result<void>::failure("truncated TLS directory");
    }
    uint8_t td[40];
    if (!img.readAtRva(dirRva, td, minSize)) {
        return Result<void>::failure("TLS directory out of bounds");
    }
    // AddressOfCallBacks is a VA; rebase to RVA when it sits at/above
    // ImageBase (the usual case for on-disk images).
    const uint64_t cbFieldVa =
        is64 ? read64(td + 24) : read32(td + 12);
    if (cbFieldVa == 0) return Result<void>::success();
    uint64_t cbArrayRva = 0;
    if (cbFieldVa >= img.opt.imageBase) {
        const uint64_t r = cbFieldVa - img.opt.imageBase;
        if (r <= std::numeric_limits<uint32_t>::max()) cbArrayRva = r;
    } else {
        // Some producers store the field already as an RVA.
        if (cbFieldVa <= std::numeric_limits<uint32_t>::max()) {
            cbArrayRva = cbFieldVa;
        }
    }
    if (cbArrayRva == 0) return Result<void>::success();

    const uint64_t ptrSize = is64 ? 8 : 4;
    std::set<uint64_t> seenAddrs;
    for (uint64_t i = 0; i < kMaxTlsCallbacks; ++i) {
        const uint64_t slotRva = cbArrayRva + i * ptrSize;
        uint8_t pb[8];
        if (!img.readAtRva(slotRva, pb, ptrSize)) break;  // truncated
        const uint64_t cbVa = is64 ? read64(pb) : read32(pb);
        if (cbVa == 0) break;  // NUL terminates the callback array
        if (!seenAddrs.insert(cbVa).second) continue;
        // The callback value is an absolute VA; validate it rebases
        // into the image before recording it.
        if (cbVa < img.opt.imageBase ||
            cbVa - img.opt.imageBase >
                std::numeric_limits<uint32_t>::max()) {
            continue;
        }
        const uint64_t cbRva = cbVa - img.opt.imageBase;
        SymbolKind kind = SymbolKind::Object;
        if (const PeSection* s = sectionAtRva(img, cbRva)) {
            if (s->characteristics & kScnMemExecute) {
                kind = SymbolKind::Function;
            }
        }
        ImageSymbol is;
        is.name = ".tls_callback." + std::to_string(i);
        is.value = cbVa;
        is.kind = kind;
        out.symbols.push_back(std::move(is));
    }
    return Result<void>::success();
}

// Parses the export directory (dir 0) -> defined symbols.
Result<void> parseExports(PeImage& img, BinaryImage& out) {
    const auto [dirRva, dirSize] = img.dir(kDirExport);
    if (dirRva == 0 || dirSize == 0) return Result<void>::success();
    // IMAGE_EXPORT_DIRECTORY is 40 bytes.
    if (dirSize < 40) {
        return Result<void>::failure("truncated export directory");
    }
    uint8_t ed[40];
    if (!img.readAtRva(dirRva, ed, 40)) {
        return Result<void>::failure("export directory out of bounds");
    }
    const uint32_t numberOfFunctions = read32(ed + 20);
    const uint32_t numberOfNames = read32(ed + 24);
    const uint32_t addrFuncs = read32(ed + 28);
    const uint32_t addrNames = read32(ed + 32);
    const uint32_t addrOrds = read32(ed + 36);

    if (numberOfNames > kMaxDirEntries ||
        numberOfFunctions > kMaxDirEntries) {
        return Result<void>::failure("export directory too large");
    }

    std::set<std::string> seen;
    for (uint32_t i = 0; i < numberOfNames; ++i) {
        // AddressOfNames[i] -> RVA of export name string; the parallel
        // AddressOfNameOrdinals[i] indexes AddressOfFunctions.
        auto namePtrRva = img.u32AtRva(
            static_cast<uint64_t>(addrNames) + i * 4);
        auto ordVal = img.u16AtRva(
            static_cast<uint64_t>(addrOrds) + i * 2);
        if (!namePtrRva || !ordVal) {
            return Result<void>::failure(
                "export name/ordinal table truncated");
        }
        auto nameOff = img.rvaToOff(*namePtrRva);
        if (!nameOff) {
            return Result<void>::failure("export name RVA out of bounds");
        }
        const std::string name = cstringAt(img.d, *nameOff);
        if (name.empty()) {
            return Result<void>::failure("export name unreadable");
        }
        if (*ordVal >= numberOfFunctions) continue;  // malformed ordinal
        auto funcRva = img.u32AtRva(
            static_cast<uint64_t>(addrFuncs) +
            static_cast<uint64_t>(*ordVal) * 4);
        if (!funcRva) {
            return Result<void>::failure(
                "export function table truncated");
        }
        // Forwarded export: the "function RVA" points back inside the
        // export directory at an ASCII "DLL.Func" forwarder string —
        // the real implementation lives in another image. Surface it
        // as an External export (no local address) plus an External
        // "DLL.Func" import, matching the "dll.func" naming used for
        // regular imports.
        const uint64_t dirLo = dirRva;
        const uint64_t dirHi =
            static_cast<uint64_t>(dirRva) + dirSize;
        if (*funcRva >= dirLo && *funcRva < dirHi) {
            auto fwdOff = img.rvaToOff(*funcRva);
            const std::string fwd =
                fwdOff ? cstringAt(img.d, *fwdOff) : std::string{};
            if (seen.insert(name).second) {
                ImageSymbol is;
                is.name = name;
                is.value = 0;
                is.kind = SymbolKind::External;
                out.symbols.push_back(is);
                out.exports.push_back(std::move(is));
            }
            if (!fwd.empty() && fwd.find('.') != std::string::npos) {
                ImageSymbol fi;
                fi.name = fwd;
                fi.kind = SymbolKind::External;
                out.imports.push_back(fi);
                out.symbols.push_back(std::move(fi));
            }
            continue;
        }
        const uint64_t vaddr = img.opt.imageBase + *funcRva;
        // Function when the target lands in an executable section.
        // Forwarded exports point back into the export directory and
        // land in a non-exec section -> Object.
        SymbolKind kind = SymbolKind::Object;
        if (const PeSection* s = sectionAtRva(img, *funcRva)) {
            if (s->characteristics & kScnMemExecute) {
                kind = SymbolKind::Function;
            }
        }
        if (!seen.insert(name).second) continue;
        ImageSymbol is;
        is.name = name;
        is.value = vaddr;
        is.kind = kind;
        out.symbols.push_back(is);
        out.exports.push_back(std::move(is));
    }
    return Result<void>::success();
}

// Parses the exception directory (dir 3) -> "fn_<hex>" Function
// symbols. IMAGE_RUNTIME_FUNCTION_ENTRY is 12 bytes: BeginAddress,
// EndAddress, UnwindInfoAddress — all RVAs. Entries are deduplicated
// by BeginAddress; an entry only surfaces when its range starts inside
// an executable section. Runs after parseExports so a pdata entry
// sharing an exported function's address loses the dedup race in
// ImageProgramView (symbols[] order: exports first).
//
// Second pass: each entry's UnwindInfoAddress points at an .xdata
// UNWIND_INFO record {VersionFlags u8, SizeOfProlog u8, CountOfCodes
// u8, FrameRegister u8, UnwindCode[CountOfCodes], ...}. The decoded
// flags (bits 3-7 of VersionFlags) are recorded per function VA in
// BinaryImage::unwindFlags. A UNW_FLAG_CHAININFO record is followed —
// after the 4-byte-aligned unwind-code array — by a chained
// IMAGE_RUNTIME_FUNCTION_ENTRY describing a secondary non-contiguous
// code range of the same function; it surfaces as another "fn_<hex>"
// symbol and its own unwind info is queued for decoding (bounded by
// kMaxPdataEntries). Unreadable/truncated .xdata is skipped, never
// fatal — unwind metadata is auxiliary like delay imports.
Result<void> parsePdata(PeImage& img, BinaryImage& out) {
    const auto [dirRva, dirSize] = img.dir(kDirException);
    if (dirRva == 0 || dirSize == 0) return Result<void>::success();
    const uint64_t n =
        std::min<uint64_t>(dirSize / 12, kMaxPdataEntries);
    std::set<uint64_t> seen;
    struct UnwindRef {
        uint64_t unwindRva;  // RVA of the UNWIND_INFO record
        uint64_t funcVa;     // VA of the owning function (flag key)
    };
    std::vector<UnwindRef> pending;
    for (uint64_t i = 0; i < n; ++i) {
        uint8_t e[12];
        if (!img.readAtRva(dirRva + i * 12, e, 12)) {
            return Result<void>::failure(
                "exception directory truncated");
        }
        const uint32_t begin = read32(e);
        const uint32_t end = read32(e + 4);
        const uint32_t unwind = read32(e + 8);
        if (begin == 0 || end <= begin) continue;
        const PeSection* s = sectionAtRva(img, begin);
        if (!s || !(s->characteristics & kScnMemExecute)) continue;
        if (img.opt.imageBase >
            std::numeric_limits<uint64_t>::max() - begin) {
            continue;
        }
        const uint64_t va = img.opt.imageBase + begin;
        if (!seen.insert(begin).second) continue;
        char name[32];
        std::snprintf(name, sizeof(name), "fn_%llx",
                      static_cast<unsigned long long>(va));
        ImageSymbol is;
        is.name = name;
        is.value = va;
        is.size = end - begin;
        is.kind = SymbolKind::Function;
        out.symbols.push_back(std::move(is));
        if (unwind != 0 &&
            pending.size() < kMaxPdataEntries) {
            pending.push_back({unwind, va});
        }
    }

    // ---- .xdata pass ----
    // Dedup chained-range candidates against every symbol already
    // emitted (exports and pdata both win over later discoveries).
    std::set<uint64_t> seenVa;
    for (const auto& s : out.symbols) seenVa.insert(s.value);
    std::set<uint64_t> seenUnwind;
    for (size_t head = 0;
         head < pending.size() && head < kMaxPdataEntries; ++head) {
        const uint64_t urva = pending[head].unwindRva;
        const uint64_t fva = pending[head].funcVa;
        uint8_t hdr[4];
        if (!img.readAtRva(urva, hdr, 4)) continue;
        const uint32_t flags = (hdr[0] >> 3) & 0x1f;
        const uint32_t codes = hdr[2];  // CountOfCodes
        if (fva != 0) out.unwindFlags[fva] = flags;
        if ((flags & kUnwFlagChainInfo) == 0) continue;
        if (!seenUnwind.insert(urva).second) continue;
        // Chained RUNTIME_FUNCTION follows the unwind-code array at a
        // 4-byte boundary: offset = align4(4 + 2*CountOfCodes).
        const uint64_t chainOff = (4 + 2ull * codes + 3) & ~3ull;
        uint8_t ce[12];
        if (!img.readAtRva(urva + chainOff, ce, 12)) continue;
        const uint32_t cb = read32(ce);
        const uint32_t cend = read32(ce + 4);
        const uint32_t cunwind = read32(ce + 8);
        if (cb == 0 || cend <= cb) continue;
        const PeSection* cs = sectionAtRva(img, cb);
        if (!cs || !(cs->characteristics & kScnMemExecute)) continue;
        if (img.opt.imageBase >
            std::numeric_limits<uint64_t>::max() - cb) {
            continue;
        }
        const uint64_t cva = img.opt.imageBase + cb;
        if (seenVa.insert(cva).second) {
            char name[32];
            std::snprintf(name, sizeof(name), "fn_%llx",
                          static_cast<unsigned long long>(cva));
            ImageSymbol cis;
            cis.name = name;
            cis.value = cva;
            cis.size = cend - cb;
            cis.kind = SymbolKind::Function;
            out.symbols.push_back(std::move(cis));
        }
        if (cunwind != 0 && pending.size() < kMaxPdataEntries) {
            pending.push_back({cunwind, cva});
        }
    }
    return Result<void>::success();
}

// Parses the load-config directory (dir 10) -> extra "fn_<hex>"
// Function candidates. IMAGE_LOAD_CONFIG_DIRECTORY32/64 carry (at
// version-gated offsets) the SafeSEH handler table and the Guard CF
// function table — both arrays of u32 RVAs — plus the CFG check and
// dispatch function pointers (absolute VAs). Candidates are emitted
// only when their RVA lands in an executable section and no symbol
// already claims the VA. Best-effort: an absent/unreadable directory
// or undersized Size field stops that walk without failing the load.
Result<void> parseLoadConfig(PeImage& img, BinaryImage& out) {
    const auto [dirRva, dirSize] = img.dir(kDirLoadConfig);
    if (dirRva == 0 || dirSize == 0) return Result<void>::success();
    auto sizeV = img.u32AtRva(dirRva);
    if (!sizeV) return Result<void>::success();  // truncated: skip
    const uint64_t structSize = *sizeV;
    const bool is64 = img.opt.is64;
    // Logical field ids -> byte offsets in IMAGE_LOAD_CONFIG_DIRECTORY
    // 32/64. Pointer and count fields share the pointer size (ULONG_PTR
    // / SIZE_T): 4 bytes on PE32, 8 on PE32+.
    static const uint64_t kOff32[6] = {64, 68, 72, 76, 80, 84};
    static const uint64_t kOff64[6] = {96, 104, 112, 120, 128, 136};
    // ids: 0=SEHandlerTable, 1=SEHandlerCount, 2=GuardCFCheckFnPtr,
    //      3=GuardCFDispatchFnPtr, 4=GuardCFFunctionTable,
    //      5=GuardCFFunctionCount
    const auto fieldOff = [&](uint64_t id) -> uint64_t {
        return is64 ? kOff64[id] : kOff32[id];
    };
    const uint64_t fieldSize = is64 ? 8 : 4;
    // Reads field `id` when the directory's Size version covers it.
    const auto readField = [&](uint64_t id, uint64_t& v) -> bool {
        const uint64_t off = fieldOff(id);
        if (structSize < off + fieldSize) return false;
        uint8_t b[8];
        if (!img.readAtRva(dirRva + off, b, fieldSize)) return false;
        v = is64 ? read64(b) : read32(b);
        return true;
    };
    // Pointer fields are absolute VAs; accept an already-RVA value too
    // (same convention as parseTls).
    const auto rebase = [&](uint64_t v) -> std::optional<uint64_t> {
        if (v >= img.opt.imageBase) {
            const uint64_t r = v - img.opt.imageBase;
            if (r <= std::numeric_limits<uint32_t>::max()) return r;
        }
        if (v <= std::numeric_limits<uint32_t>::max()) return v;
        return std::nullopt;
    };
    // Dedup against every symbol already emitted (exports/pdata win).
    std::set<uint64_t> seenVa;
    for (const auto& s : out.symbols) seenVa.insert(s.value);
    const auto emitFn = [&](uint64_t rva) {
        if (rva == 0 ||
            img.opt.imageBase >
                std::numeric_limits<uint64_t>::max() - rva) {
            return;
        }
        const PeSection* s = sectionAtRva(img, rva);
        if (!s || !(s->characteristics & kScnMemExecute)) return;
        const uint64_t va = img.opt.imageBase + rva;
        if (!seenVa.insert(va).second) return;
        char name[32];
        std::snprintf(name, sizeof(name), "fn_%llx",
                      static_cast<unsigned long long>(va));
        ImageSymbol is;
        is.name = name;
        is.value = va;
        is.kind = SymbolKind::Function;
        out.symbols.push_back(std::move(is));
    };
    // Walks a table of u32 RVAs (SafeSEH / Guard CF) bounded by count.
    const auto walkRvaTable = [&](uint64_t tableVa, uint64_t count) {
        if (tableVa == 0 || count == 0) return;
        const auto trva = rebase(tableVa);
        if (!trva || *trva == 0) return;
        const uint64_t n = std::min<uint64_t>(count, kMaxDirEntries);
        for (uint64_t i = 0; i < n; ++i) {
            auto e = img.u32AtRva(*trva + i * 4);
            if (!e) break;  // truncated tail: keep what we have
            emitFn(*e);
        }
    };

    uint64_t sehTable = 0, sehCount = 0, cfCheck = 0, cfDispatch = 0,
             cfTable = 0, cfCount = 0;
    const bool haveSehT = readField(0, sehTable);
    const bool haveSehC = readField(1, sehCount);
    readField(2, cfCheck);
    readField(3, cfDispatch);
    const bool haveCfT = readField(4, cfTable);
    const bool haveCfC = readField(5, cfCount);
    if (haveSehT && haveSehC) walkRvaTable(sehTable, sehCount);
    if (haveCfT && haveCfC) walkRvaTable(cfTable, cfCount);
    // The CFG check/dispatch routines are function entry points too.
    if (cfCheck != 0) {
        if (auto r = rebase(cfCheck)) emitFn(*r);
    }
    if (cfDispatch != 0) {
        if (auto r = rebase(cfDispatch)) emitFn(*r);
    }
    return Result<void>::success();
}

// Parses base relocations (dir 5) -> RelocEntry records. Application is
// deferred: PE fixups are in-place (no explicit addend), so target stays
// 0 and the image bytes keep their preferred-base contents.
Result<void> parseRelocs(PeImage& img, BinaryImage& out) {
    const auto [dirRva, dirSize] = img.dir(kDirReloc);
    if (dirRva == 0 || dirSize == 0) return Result<void>::success();
    // IMAGE_FILE_RELOCS_STRIPPED: the directory may be absent or stale.
    if (img.characteristics & kCharRelocsStripped) {
        return Result<void>::success();
    }
    const uint64_t dirEnd = static_cast<uint64_t>(dirRva) + dirSize;
    uint64_t cursor = dirRva;
    uint64_t relocCount = out.relocations.size();

    while (cursor < dirEnd) {
        // IMAGE_BASE_RELOCATION header: PageRVA u32, BlockSize u32.
        auto pageRva = img.u32AtRva(cursor);
        auto blockSize = img.u32AtRva(cursor + 4);
        if (!pageRva || !blockSize) {
            return Result<void>::failure(
                "base relocation block header out of bounds");
        }
        if (*blockSize < 8 || (*blockSize & 1) != 0) {
            return Result<void>::failure("malformed base relocation block");
        }
        const uint64_t entriesOff = cursor + 8;
        const uint64_t entriesLen = *blockSize - 8;
        if (*blockSize > dirEnd - cursor) {
            return Result<void>::failure(
                "base relocation block exceeds directory");
        }
        const uint64_t blockEnd = cursor + *blockSize;
        // Translate the whole entry array once; per-entry reads still
        // go through u16AtRva for uniform bounds checking.
        auto entriesFileOff = img.rvaToOff(entriesOff);
        if (!entriesFileOff ||
            !rangeInside(*entriesFileOff, entriesLen, img.fsz)) {
            return Result<void>::failure(
                "base relocation entries out of bounds");
        }
        const uint64_t nEntries = entriesLen / 2;
        if (relocCount > kMaxRelocEntries ||
            nEntries > kMaxRelocEntries - relocCount) {
            return Result<void>::failure("PE relocation table too large");
        }
        for (uint64_t i = 0; i < nEntries; ++i) {
            auto ent = img.u16AtRva(entriesOff + i * 2);
            if (!ent) {
                return Result<void>::failure(
                    "base relocation entry out of bounds");
            }
            const uint16_t type = *ent >> 12;
            const uint16_t off12 = *ent & 0x0fff;
            if (type == kRelocAbsolute) continue;  // alignment padding
            const uint64_t fixupRva = static_cast<uint64_t>(*pageRva) + off12;
            if (fixupRva > std::numeric_limits<uint64_t>::max() - img.opt.imageBase) {
                return Result<void>::failure("base relocation VA overflow");
            }
            RelocEntry re;
            // VMA of the fixup word at the preferred base.
            re.offset = img.opt.imageBase + fixupRva;
            if (type == kRelocHighLow) {
                re.kind = RelocKind::Absolute32;
                if (auto w = img.u32AtRva(fixupRva)) re.target = *w;
            } else if (type == kRelocDir64) {
                re.kind = RelocKind::Absolute64;
                uint8_t buf[8] = {};
                if (img.readAtRva(fixupRva, buf, 8)) re.target = read64(buf);
            } else {
                re.kind = RelocKind::Other;
            }
            re.addend = 0;
            out.relocations.push_back(std::move(re));
            ++relocCount;
        }
        cursor = blockEnd;
    }
    return Result<void>::success();
}

// Parses the debug directory (dir 6) for the first CodeView RSDS
// record -> BinaryImage::pdbPath/pdbGuid/pdbAge. NB10 (pre-RSDS) and
// non-CodeView entries are skipped; a missing/truncated directory is
// not an error (many stripped PEs have none).
Result<void> parseDebugDir(PeImage& img, BinaryImage& out) {
    const auto [dirRva, dirSize] = img.dir(kDirDebug);
    if (dirRva == 0 || dirSize == 0) return Result<void>::success();
    const uint64_t maxEnt =
        std::min<uint64_t>(dirSize / kDebugDirEntrySize, kMaxDebugEntries);
    for (uint64_t i = 0; i < maxEnt; ++i) {
        const uint64_t entRva =
            static_cast<uint64_t>(dirRva) + i * kDebugDirEntrySize;
        uint8_t ent[28];
        if (!img.readAtRva(entRva, ent, 28)) {
            return Result<void>::failure("debug directory truncated");
        }
        if (read32(ent + 12) != kDebugTypeCodeview) continue;
        const uint32_t sizeOfData = read32(ent + 16);
        const uint32_t rawRva = read32(ent + 20);        // AddressOfRawData
        const uint32_t rawOff = read32(ent + 24);        // PointerToRawData
        // The RSDS record is "RSDS" + GUID(16) + age(4) + path; it may
        // sit in a section's raw data or the header area. Translate the
        // RVA first (spec-conformant), falling back to the raw file
        // offset for producers that leave AddressOfRawData stale.
        uint64_t dataOff = 0;
        bool haveOff = false;
        if (rawRva != 0) {
            if (auto o = img.rvaToOff(rawRva)) {
                dataOff = *o;
                haveOff = true;
            }
        }
        if (!haveOff && rawOff != 0 && rangeInside(rawOff, 1, img.fsz)) {
            dataOff = rawOff;
            haveOff = true;
        }
        if (!haveOff || !rangeInside(dataOff, 4, img.fsz)) continue;
        if (std::memcmp(img.d.data() + dataOff, "RSDS", 4) != 0) continue;
        // Need signature + GUID + age before the path string.
        if (!rangeInside(dataOff, 24, img.fsz)) continue;
        out.pdbGuid = PdbFile::guidToHex(img.d.data() + dataOff + 4);
        out.pdbAge = read32(img.d.data() + dataOff + 20);
        out.pdbPath = cstringAt(img.d, dataOff + 24);
        if (out.pdbPath.empty()) {
            // Path may be truncated by the record's SizeOfData rather
            // than NUL-terminated; accept a bounded raw read.
            if (sizeOfData > 24 &&
                rangeInside(dataOff + 24, sizeOfData - 24, img.fsz)) {
                const size_t avail =
                    static_cast<size_t>(sizeOfData - 24);
                size_t n = 0;
                while (n < avail && img.d[dataOff + 24 + n] != 0) ++n;
                out.pdbPath.assign(
                    reinterpret_cast<const char*>(img.d.data() + dataOff +
                                                  24),
                    n);
            }
        }
        return Result<void>::success();  // first RSDS record wins
    }
    return Result<void>::success();
}

Result<BinaryImage> parseImage(const std::vector<uint8_t>& d) {
    const uint64_t fsz = static_cast<uint64_t>(d.size());
    if (fsz < 0x40) {
        return Result<BinaryImage>::failure(
            "file is too small to be a PE image");
    }
    if (d[0] != 'M' || d[1] != 'Z') {
        return Result<BinaryImage>::failure("not a PE image (missing 'MZ')");
    }
    const uint32_t lfanew = read32(d.data() + 0x3c);
    if (!rangeInside(lfanew, 4 + 20, fsz)) {
        return Result<BinaryImage>::failure(
            "e_lfanew points outside the file");
    }
    const uint64_t peOff = lfanew;
    if (d[peOff] != 'P' || d[peOff + 1] != 'E' ||
        d[peOff + 2] != 0 || d[peOff + 3] != 0) {
        return Result<BinaryImage>::failure(
            "missing 'PE\\0\\0' signature at e_lfanew");
    }

    PeImage img(d);
    const uint8_t* coff = d.data() + peOff + 4;
    img.machine = read16(coff + 0);
    const uint16_t numSections = read16(coff + 2);
    const uint16_t optSize = read16(coff + 16);
    img.characteristics = read16(coff + 18);

    const uint64_t coffOff = peOff + 4;
    auto optRes = parseOptional(d, coffOff + 20, optSize, fsz);
    if (!optRes) return Result<BinaryImage>::failure(optRes.error);
    img.opt = optRes.value;

    const uint64_t sectTableOff = coffOff + 20 + optSize;
    auto sectRes = parseSections(d, sectTableOff, numSections, fsz);
    if (!sectRes) return Result<BinaryImage>::failure(sectRes.error);
    img.sections = std::move(sectRes.value);

    // ---- arch ----
    BinaryImage out;
    switch (img.machine) {
        case kMachineI386: out.setArch(ArchId::X86); break;
        case kMachineAmd64: out.setArch(ArchId::X64); break;
        case kMachineArm:
        case kMachineArmNt:
            out.setArch(ArchId::ARM); break;
        case kMachineArm64: out.setArch(ArchId::AARCH64); break;
        default:
            // No "unknown" ArchId exists; keep the RV32 default and let
            // consumers treat the image as metadata-only.
            break;
    }

    // ---- scalar properties ----
    out.setImageBase(img.opt.imageBase);
    if (img.opt.addressOfEntryPoint != 0) {
        if (img.opt.imageBase >
            std::numeric_limits<uint64_t>::max() -
                img.opt.addressOfEntryPoint) {
            return Result<BinaryImage>::failure(
                "entry point address overflow");
        }
        out.entryPoints.push_back(
            img.opt.imageBase + img.opt.addressOfEntryPoint);
    }

    // ---- sections + segments ----
    uint64_t totalImageBytes = 0;
    for (const auto& s : img.sections) {
        const bool uninit =
            (s.characteristics & kScnCntUninitData) != 0;
        const uint64_t vsize =
            s.virtualSize != 0 ? s.virtualSize : s.sizeOfRawData;
        // File-backed extent: uninitialized sections and rawPtr==0 carry
        // no file bytes (rawPtr==0 with rawSize>0 would alias the DOS
        // header — treated as absent per spec intent).
        uint64_t filesz = 0;
        if (!uninit && s.sizeOfRawData != 0 && s.pointerToRawData != 0) {
            const uint64_t rawPtr = s.pointerToRawData;
            if (rawPtr < fsz) {
                filesz = std::min<uint64_t>(s.sizeOfRawData,
                                            fsz - rawPtr);
            }
            // rawPtr >= fsz -> filesz stays 0 (zero-filled section).
        }
        // memsz covers the virtual size AND any file bytes past a short
        // VirtualSize so no file content is silently dropped.
        const uint64_t memsz = std::max<uint64_t>(vsize, filesz);
        Perm p = sectionPerms(s.characteristics, uninit);
        if (memsz == 0) {
            // Header-only / empty section: record metadata, no segment.
            ImageSection is;
            is.name = s.name;
            is.addr = img.opt.imageBase + s.virtualAddress;
            is.size = 0;
            is.perms = p;
            is.fileBacked = false;
            is.fileOffset = s.pointerToRawData;
            out.sections.push_back(std::move(is));
            continue;
        }
        if (memsz > kMaxImageBytes ||
            totalImageBytes > kMaxImageBytes - memsz) {
            return Result<BinaryImage>::failure(
                "PE image exceeds the " +
                std::to_string(kMaxImageBytes) + " byte segment limit");
        }
        totalImageBytes += memsz;
        if (img.opt.imageBase >
                std::numeric_limits<uint64_t>::max() -
                    s.virtualAddress ||
            img.opt.imageBase + s.virtualAddress >
                std::numeric_limits<uint64_t>::max() - memsz) {
            return Result<BinaryImage>::failure(
                "section address overflow");
        }

        ImageSegment seg;
        seg.vaddr = img.opt.imageBase + s.virtualAddress;
        seg.memsz = memsz;
        seg.filesz = filesz;
        seg.perms = p;
        seg.space = AddrSpace::Ram;
        if (filesz > 0) {
            out.addSegment(seg,
                std::span<const uint8_t>(
                    d.data() + s.pointerToRawData,
                    static_cast<size_t>(filesz)));
        } else {
            out.addSegment(seg, std::vector<uint8_t>{});
        }

        ImageSection is;
        is.name = s.name;
        is.addr = seg.vaddr;
        is.size = memsz;
        is.perms = p;
        is.fileBacked = filesz > 0;
        is.fileOffset = s.pointerToRawData;
        out.sections.push_back(std::move(is));
    }

    // ---- imports / exports / relocations ----
    // `seen` dedups "dll.func" names across the regular and delay-import
    // directories (a function imported both ways is listed once).
    std::set<std::string> importNames;
    auto impRes = parseImports(img, out, importNames);
    if (!impRes) return Result<BinaryImage>::failure(impRes.error);
    auto dlRes = parseDelayImports(img, out, importNames);
    if (!dlRes) return Result<BinaryImage>::failure(dlRes.error);
    auto expRes = parseExports(img, out);
    if (!expRes) return Result<BinaryImage>::failure(expRes.error);
    auto pdataRes = parsePdata(img, out);
    if (!pdataRes) return Result<BinaryImage>::failure(pdataRes.error);
    auto lcRes = parseLoadConfig(img, out);
    if (!lcRes) return Result<BinaryImage>::failure(lcRes.error);
    auto boundRes = parseBoundImports(img, out, importNames);
    if (!boundRes) return Result<BinaryImage>::failure(boundRes.error);
    auto tlsRes = parseTls(img, out);
    if (!tlsRes) return Result<BinaryImage>::failure(tlsRes.error);
    auto relRes = parseRelocs(img, out);
    if (!relRes) return Result<BinaryImage>::failure(relRes.error);
    auto dbgRes = parseDebugDir(img, out);
    if (!dbgRes) return Result<BinaryImage>::failure(dbgRes.error);

    return Result<BinaryImage>::success(std::move(out));
}

}  // namespace

Result<BinaryImage> BinaryImage::loadPe(const std::string& path) {
    auto dataRes = readFile(path);
    if (!dataRes) {
        return Result<BinaryImage>::failure(dataRes.error);
    }
    try {
        auto res = parseImage(dataRes.value);
        if (res) {
            // Retain the file bytes for patched-binary export (PE
            // relocations are recorded, not applied, so the buffer is
            // still the on-disk image).
            res->setSourceFormat("pe");
            res->setSourceBytes(std::move(dataRes.value));
        }
        return res;
    } catch (const std::bad_alloc&) {
        return Result<BinaryImage>::failure(
            "out of memory while loading PE image");
    } catch (...) {
        return Result<BinaryImage>::failure(
            "internal error while parsing PE image");
    }
}

}  // namespace dc
