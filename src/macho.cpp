// Mach-O loader for BinaryImage (BUILD_PLAN Phase 1, Workstream 1).
//
// This is a SEPARATE parser matching pe.cpp/elf64.cpp/firmware.cpp: a
// standalone format parser that feeds BinaryImage for the db/disasm
// layers. Mach-O images loaded here are metadata only — there is no
// Mach-O backend yet (ARM/x86 disassembly is Phase 2), so
// analyze()/lifter remain ELF32-only.
//
// Coverage:
//   - Thin Mach-O: MH_MAGIC/MH_CIGAM (32-bit) and MH_MAGIC_64/MH_CIGAM_64
//     (64-bit), BOTH byte orders. Detected by the on-disk byte pattern:
//     little-endian files start CF FA ED FE (64) / CE FA ED FE (32),
//     big-endian files FE ED FA CF / FE ED FA CE. (The CIGAM names are
//     the byte-swapped magic values you get reading the header in the
//     wrong order; BE Mach-O is rare but supported via endian-aware
//     field reads.)
//   - Fat/universal binaries: FAT_MAGIC/FAT_CIGAM (fat_arch, 20 bytes)
//     and FAT_MAGIC_64/FAT_CIGAM_64 (fat_arch_64, 32 bytes), all fields
//     in the fat header's byte order. Slice preference when several
//     architectures are present, best first:
//       arm64 (CPU_TYPE_ARM64, plain subtype) > x86_64 >
//       arm64e (CPU_SUBTYPE_ARM64E) > i386 > first slice.
//     A single-arch file uses its only slice. Ties keep the earliest
//     slice in the table.
//   - LC_SEGMENT/LC_SEGMENT_64 -> ImageSegment(s) + ImageSection per
//     section (sectname, addr, size, offset, flags). Segment perms come
//     from initprot (VM_PROT_READ/WRITE/EXEC — the load-time protection,
//     the closest Mach-O analogue of ELF p_flags); a section adds Exec
//     for S_ATTR_PURE_INSTRUCTIONS/S_ATTR_SOME_INSTRUCTIONS and Nobits
//     for S_ZEROFILL/S_GB_ZEROFILL/S_THREAD_LOCAL_ZEROFILL. Segments
//     with no file content AND no permissions (__PAGEZERO-style guard
//     regions: filesize==0, initprot==0) are not materialized — their
//     vmsize would otherwise allocate gigabytes of zeros — but their
//     section metadata is still recorded. fileBytes are clamped to the
//     file extent; memsz = max(vmsize, fileBytes) so no file content is
//     silently dropped.
//   - LC_SYMTAB -> nlist/nlist_64 walk: N_UNDF/N_PBUD -> External
//     imports; N_SECT/N_ABS/N_INDR -> defined symbols (Function when
//     the value lands in an exec section else Object); defined N_EXT
//     symbols additionally populate exports. (Mach-O's real export list
//     is the dyld export trie — deferred; symtab is the fallback real
//     executables still carry.)
//   - LC_LOAD_DYLIB/LC_LOAD_WEAK_DYLIB/LC_REEXPORT_DYLIB/
//     LC_LOAD_UPWARD_DYLIB/LC_LAZY_LOAD_DYLIB -> imports entries named
//     by the dylib install name verbatim (e.g. "@rpath/libfoo.dylib" or
//     "/usr/lib/libSystem.B.dylib") — they are library dependencies, not
//     symbol names, so they go to imports[] only (unlike ELF/PE undefined
//     symbols which also land in symbols[]). LC_ID_DYLIB is skipped: the
//     image's own install name has no BinaryImage field.
//   - LC_DYSYMTAB -> indirect symbol table: sections of type
//     S_SYMBOL_STUBS / S_LAZY_SYMBOL_POINTERS carry a reserved1 index
//     into the indirect table (u32 nlist indices) and a reserved2
//     stride; each slot resolves to a symbol name surfaced as a
//     Function (stub code) or Object (lazy-pointer slot) ImageSymbol
//     at its address — the Mach-O analogue of ELF PLT/GOT naming.
//   - LC_MAIN -> entryPoints[0] = __TEXT.vmaddr + entryoff (LC_MAIN's
//     entryoff is relative to the __TEXT segment's file start, which
//     coincides with its vmaddr whenever fileoff==0 — the universal case
//     for executables/dylibs; without a __TEXT segment the lowest
//     materialized vmaddr is used as the base). LC_UNIXTHREAD is
//     deferred: its entry lives in a flavor-specific thread state.
//   - arch(): CPU_TYPE_ARM64/ARM64_32 -> AARCH64, X86_64 -> X64,
//     I386 -> X86, ARM -> ARM; unknown cputypes keep the RV32 default
//     (ArchId has no "unknown").
//
// Deferred: the dyld export trie
// (LC_DYLD_INFO/LC_DYLD_INFO_ONLY/LC_DYLD_EXPORTS_TRIE), chained
// fixups (LC_DYLD_CHAINED_FIXUPS), LC_UNIXTHREAD entry state,
// LC_ENCRYPTION_INFO/_64 (cryptid is a packed-binary flag with no
// BinaryImage field — skipped), function starts / data-in-code, code
// signature, LC_ROUTINES. Unknown commands are skipped via cmdsize for
// forward compatibility.
//
// Robustness: every file offset/size is bounds-checked (hostile-input
// discipline per plan §5.2); malformed input yields a Result failure,
// never a crash or an escaping exception. Materialized segment bytes
// are capped at kMaxImageBytes.

#include "dc/image.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <limits>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace dc {
namespace {

// Hostile-input caps, matching pe.cpp/elf64.cpp.
constexpr uint64_t kMaxImageBytes = 1ull << 30;    // 1 GiB segment storage
constexpr uint64_t kMaxFileBytes = 1ull << 30;     // 1 GiB input file
constexpr uint64_t kMaxSymtabEntries = 1ull << 20; // ~1M nlist records
constexpr uint32_t kMaxLoadCommands = 4096;
constexpr uint32_t kMaxFatArches = 256;
constexpr size_t kMaxName = 4096;

// Mach-O CPU types (cputype field, same numeric values in thin headers
// and fat_arch entries).
constexpr uint32_t kCpuI386 = 7;            // CPU_TYPE_I386
constexpr uint32_t kCpuArm = 12;            // CPU_TYPE_ARM
constexpr uint32_t kCpuX8664 = 0x01000007;  // CPU_TYPE_X86_64
constexpr uint32_t kCpuArm64 = 0x0100000c;  // CPU_TYPE_ARM64
constexpr uint32_t kCpuArm64_32 = 0x0200000c;  // CPU_TYPE_ARM64_32

// cpusubtype: low 24 bits are the subtype, top 8 bits are capabilities.
constexpr uint32_t kSubtypingMask = 0x00ffffff;
constexpr uint32_t kSubArm64e = 2;  // CPU_SUBTYPE_ARM64E

// VM_PROT_* protection bits (initprot/maxprot).
constexpr uint32_t kProtRead = 1;
constexpr uint32_t kProtWrite = 2;
constexpr uint32_t kProtExec = 4;

// Load command codes. LC_REQ_DYLD (0x80000000) is a "required by dyld"
// flag OR'd into cmd; commands are compared after masking it off, which
// collapses e.g. LC_DYLD_INFO_ONLY onto LC_DYLD_INFO (both deferred).
constexpr uint32_t kLcCmdMask = 0x7fffffffu;
constexpr uint32_t kLcSegment = 0x1;            // LC_SEGMENT
constexpr uint32_t kLcSymtab = 0x2;             // LC_SYMTAB
constexpr uint32_t kLcUnixthread = 0x5;         // LC_UNIXTHREAD
constexpr uint32_t kLcLoadDylib = 0xc;          // LC_LOAD_DYLIB
constexpr uint32_t kLcIdDylib = 0xd;            // LC_ID_DYLIB
constexpr uint32_t kLcDysymtab = 0xb;           // LC_DYSYMTAB
constexpr uint32_t kLcLoadWeakDylib = 0x18;     // LC_LOAD_WEAK_DYLIB
constexpr uint32_t kLcSegment64 = 0x19;         // LC_SEGMENT_64
constexpr uint32_t kLcReexportDylib = 0x1f;     // LC_REEXPORT_DYLIB
constexpr uint32_t kLcLazyLoadDylib = 0x20;     // LC_LAZY_LOAD_DYLIB
constexpr uint32_t kLcEncryptionInfo = 0x21;    // LC_ENCRYPTION_INFO
constexpr uint32_t kLcDyldInfo = 0x22;          // LC_DYLD_INFO(_ONLY)
constexpr uint32_t kLcLoadUpwardDylib = 0x23;   // LC_LOAD_UPWARD_DYLIB
constexpr uint32_t kLcMain = 0x28;              // LC_MAIN
constexpr uint32_t kLcEncryptionInfo64 = 0x2c;  // LC_ENCRYPTION_INFO_64
constexpr uint32_t kLcDyldExportsTrie = 0x33;   // LC_DYLD_EXPORTS_TRIE
constexpr uint32_t kLcDyldChainedFixups = 0x34; // LC_DYLD_CHAINED_FIXUPS

// Section flags: low byte is the type, high bits are attributes.
constexpr uint32_t kSectTypeMask = 0x000000ff;
constexpr uint32_t kSectZerofill = 0x1;                 // S_ZEROFILL
constexpr uint32_t kSectLazySymbolPointers = 0x7;       // S_LAZY_SYMBOL_POINTERS
constexpr uint32_t kSectSymbolStubs = 0x8;              // S_SYMBOL_STUBS
constexpr uint32_t kSectGbZerofill = 0xc;               // S_GB_ZEROFILL
constexpr uint32_t kSectThreadLocalZerofill = 0x12;     // S_THREAD_LOCAL_ZEROFILL
constexpr uint32_t kSectAttrPureInstructions = 0x80000000;  // S_ATTR_PURE_INSTRUCTIONS
constexpr uint32_t kSectAttrSomeInstructions = 0x00000400;  // S_ATTR_SOME_INSTRUCTIONS

// nlist n_type bits.
constexpr uint8_t kNStab = 0xe0;   // N_STAB: debug/symbol-table entries
constexpr uint8_t kNType = 0x0e;   // N_TYPE mask
constexpr uint8_t kNUndefined = 0x0;  // N_UNDF
constexpr uint8_t kNPbud = 0xc;       // N_PBUD (prebound undefined)
constexpr uint8_t kNExt = 0x01;       // N_EXT

// On-disk magic byte patterns. Thin: LE files start with the magic's
// little-endian bytes, BE files with big-endian bytes. Fat headers are
// detected the same way (FAT_MAGIC/_64 big-endian vs FAT_CIGAM/_64
// little-endian).
enum class MachKind : uint8_t {
    None,
    Thin32LE,  // MH_MAGIC   (bytes CE FA ED FE)
    Thin32BE,  // MH_CIGAM   (bytes FE ED FA CE)
    Thin64LE,  // MH_MAGIC_64(bytes CF FA ED FE)
    Thin64BE,  // MH_CIGAM_64(bytes FE ED FA CF)
    Fat32BE,   // FAT_MAGIC  (bytes CA FE BA BE)
    Fat32LE,   // FAT_CIGAM  (bytes BE BA FE CA)
    Fat64BE,   // FAT_MAGIC_64(bytes CA FE BA BF)
    Fat64LE,   // FAT_CIGAM_64(bytes BF BA FE CA)
};

MachKind detectMachO(std::span<const uint8_t> d) {
    if (d.size() < 4) return MachKind::None;
    const uint8_t* p = d.data();
    if (p[0] == 0xcf && p[1] == 0xfa && p[2] == 0xed && p[3] == 0xfe)
        return MachKind::Thin64LE;
    if (p[0] == 0xfe && p[1] == 0xed && p[2] == 0xfa && p[3] == 0xcf)
        return MachKind::Thin64BE;
    if (p[0] == 0xce && p[1] == 0xfa && p[2] == 0xed && p[3] == 0xfe)
        return MachKind::Thin32LE;
    if (p[0] == 0xfe && p[1] == 0xed && p[2] == 0xfa && p[3] == 0xce)
        return MachKind::Thin32BE;
    if (p[0] == 0xca && p[1] == 0xfe && p[2] == 0xba && p[3] == 0xbe)
        return MachKind::Fat32BE;
    if (p[0] == 0xbe && p[1] == 0xba && p[2] == 0xfe && p[3] == 0xca)
        return MachKind::Fat32LE;
    if (p[0] == 0xca && p[1] == 0xfe && p[2] == 0xba && p[3] == 0xbf)
        return MachKind::Fat64BE;
    if (p[0] == 0xbf && p[1] == 0xba && p[2] == 0xfe && p[3] == 0xca)
        return MachKind::Fat64LE;
    return MachKind::None;
}

bool isThin(MachKind k) {
    return k == MachKind::Thin32LE || k == MachKind::Thin32BE ||
           k == MachKind::Thin64LE || k == MachKind::Thin64BE;
}
bool isFat(MachKind k) {
    return k == MachKind::Fat32BE || k == MachKind::Fat32LE ||
           k == MachKind::Fat64BE || k == MachKind::Fat64LE;
}

// u64-safe range check: [off, off+len) inside [0, total).
bool rangeInside(uint64_t off, uint64_t len, uint64_t total) {
    return off <= total && len <= total - off;
}

// Endian-aware bounds-checked reads over the file image.
std::optional<uint16_t> ru16(std::span<const uint8_t> d, bool le,
                             uint64_t off) {
    if (!rangeInside(off, 2, d.size())) return std::nullopt;
    const uint8_t* p = d.data() + off;
    if (le) return static_cast<uint16_t>(p[0] | (p[1] << 8));
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}

std::optional<uint32_t> ru32(std::span<const uint8_t> d, bool le,
                             uint64_t off) {
    if (!rangeInside(off, 4, d.size())) return std::nullopt;
    const uint8_t* p = d.data() + off;
    if (le) {
        return static_cast<uint32_t>(p[0]) |
               (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) |
               (static_cast<uint32_t>(p[3]) << 24);
    }
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

std::optional<uint64_t> ru64(std::span<const uint8_t> d, bool le,
                             uint64_t off) {
    if (!rangeInside(off, 8, d.size())) return std::nullopt;
    const uint8_t* p = d.data() + off;
    uint64_t v = 0;
    if (le) {
        for (int i = 7; i >= 0; --i)
            v = (v << 8) | p[i];
    } else {
        for (int i = 0; i < 8; ++i)
            v = (v << 8) | p[i];
    }
    return v;
}

// Fixed-width field read helper: u32 fields widen to u64.
std::optional<uint64_t> ruField(std::span<const uint8_t> d, bool le,
                                bool is64, uint64_t off32, uint64_t off64) {
    if (is64) {
        auto v = ru64(d, le, off64);
        return v ? std::optional<uint64_t>(*v) : std::nullopt;
    }
    auto v = ru32(d, le, off32);
    return v ? std::optional<uint64_t>(*v) : std::nullopt;
}

// Bounded NUL-terminated string read: scans [off, limit) for a NUL,
// additionally capped at kMaxName bytes so a missing NUL cannot run
// away. Returns empty on out-of-bounds or unterminated input.
std::string cstringBounded(std::span<const uint8_t> d, uint64_t off,
                           uint64_t limit) {
    if (off >= limit || off >= d.size()) return {};
    const uint64_t scanEnd =
        std::min<uint64_t>({limit, static_cast<uint64_t>(d.size()),
                            off + kMaxName});
    size_t i = static_cast<size_t>(off);
    const size_t e = static_cast<size_t>(scanEnd);
    size_t nul = i;
    while (nul < e && d[static_cast<size_t>(nul)] != 0) ++nul;
    if (nul == e) return {};  // no NUL within bounds/cap
    return std::string(reinterpret_cast<const char*>(d.data() + i),
                       nul - i);
}

// Fixed-width (possibly unterminated) name field, e.g. segname[16].
std::string fixedName(const uint8_t* p, size_t len) {
    size_t n = 0;
    while (n < len && p[n] != 0) ++n;
    return std::string(reinterpret_cast<const char*>(p), n);
}

Perm vmProtToPerm(uint32_t prot) {
    Perm p = static_cast<Perm>(0);
    if (prot & kProtRead) p = p | Perm::Read;
    if (prot & kProtWrite) p = p | Perm::Write;
    if (prot & kProtExec) p = p | Perm::Exec;
    return p;
}

// Mutable parse context: file image plus the state accumulated while
// walking load commands. Symtab/entry payloads are recorded during the
// command loop and applied after it (symbol classification needs the
// section table populated first).
struct MachoCtx {
    std::span<const uint8_t> d;
    bool le = true;
    bool is64 = false;
    uint64_t fsz = 0;

    BinaryImage* out = nullptr;

    // Segment-derived state.
    Addr textVmaddr = 0;                    // first "__TEXT" segment vmaddr
    bool haveText = false;
    Addr minVaddr = std::numeric_limits<Addr>::max();
    uint64_t totalImageBytes = 0;

    // Deferred command payloads.
    bool haveSymtab = false;
    uint64_t symoff = 0;
    uint64_t nsyms = 0;
    uint64_t stroff = 0;
    uint64_t strsize = 0;
    // LC_DYSYMTAB indirect symbol table + the S_SYMBOL_STUBS /
    // S_LAZY_SYMBOL_POINTERS sections that index into it.
    bool haveDysymtab = false;
    uint64_t indirectsymoff = 0;
    uint64_t nindirectsyms = 0;
    struct IndirectSect {
        uint64_t addr = 0;        // section vmaddr
        uint64_t size = 0;        // section size (bytes)
        uint32_t firstIndirect = 0;  // section.reserved1
        uint32_t stride = 0;         // section.reserved2 (stub/pointer size)
        bool isStub = false;         // S_SYMBOL_STUBS vs lazy pointers
    };
    std::vector<IndirectSect> indirectSects;
    // strx per nlist index, filled by parseSymtab so the indirect
    // table can resolve names without re-walking the symtab.
    std::vector<uint32_t> symStrx;
    bool haveEntry = false;
    uint64_t entryoff = 0;
};

// Parses one LC_SEGMENT/LC_SEGMENT_64 command (header + nsects section
// entries, all inside [cmdOff, cmdOff+cmdsize)).
Result<void> parseSegment(MachoCtx& c, uint64_t cmdOff, uint32_t cmdsize) {
    const bool is64 = c.is64;
    const uint64_t fixed = is64 ? 72 : 56;    // segment_command(_64) size
    const uint64_t sectSz = is64 ? 80 : 68;   // section(_64) size
    if (cmdsize < fixed) {
        return Result<void>::failure("segment command smaller than header");
    }
    auto nsectsR = ru32(c.d, c.le, cmdOff + (is64 ? 64 : 48));
    if (!nsectsR) {
        return Result<void>::failure("segment nsects out of bounds");
    }
    const uint64_t nsects = *nsectsR;
    // Division-based bound avoids nsects*sectSz overflow on crafted counts.
    if (nsects > (static_cast<uint64_t>(cmdsize) - fixed) / sectSz) {
        return Result<void>::failure(
            "section table exceeds segment command");
    }

    const std::string segname =
        fixedName(c.d.data() + cmdOff + 8, 16);

    // vmaddr/vmsize/fileoff/filesize are u64 in LC_SEGMENT_64, u32 in
    // LC_SEGMENT; maxprot/initprot/nsects/flags are u32 in both.
    auto vmaddr = ruField(c.d, c.le, is64, cmdOff + 24, cmdOff + 24);
    auto vmsize = ruField(c.d, c.le, is64, cmdOff + 28, cmdOff + 32);
    auto fileoff = ruField(c.d, c.le, is64, cmdOff + 32, cmdOff + 40);
    auto filesize = ruField(c.d, c.le, is64, cmdOff + 36, cmdOff + 48);
    auto maxprot = ru32(c.d, c.le, cmdOff + (is64 ? 56 : 40));
    auto initprot = ru32(c.d, c.le, cmdOff + (is64 ? 60 : 44));
    if (!vmaddr || !vmsize || !fileoff || !filesize || !maxprot ||
        !initprot) {
        return Result<void>::failure("segment fields out of bounds");
    }
    (void)maxprot;  // maxprot is the ceiling; initprot is load-time state.
    const Perm segPerms = vmProtToPerm(*initprot);

    // ---- sections (metadata only; bytes ride in the segment) ----
    for (uint64_t i = 0; i < nsects; ++i) {
        const uint64_t sOff = cmdOff + fixed + i * sectSz;
        const std::string sectname = fixedName(c.d.data() + sOff, 16);
        auto saddr = ruField(c.d, c.le, is64, sOff + 32, sOff + 32);
        auto ssize = ruField(c.d, c.le, is64, sOff + 36, sOff + 40);
        auto soffset = ru32(c.d, c.le, sOff + (is64 ? 48 : 40));
        auto sflags = ru32(c.d, c.le, sOff + (is64 ? 64 : 56));
        // reserved1/reserved2 index the LC_DYSYMTAB indirect symbol
        // table for S_SYMBOL_STUBS / S_LAZY_SYMBOL_POINTERS sections.
        auto sres1 = ru32(c.d, c.le, sOff + (is64 ? 68 : 60));
        auto sres2 = ru32(c.d, c.le, sOff + (is64 ? 72 : 64));
        if (!saddr || !ssize || !soffset || !sflags || !sres1 || !sres2) {
            return Result<void>::failure("section fields out of bounds");
        }
        const uint32_t stype = *sflags & kSectTypeMask;
        if ((stype == kSectSymbolStubs ||
             stype == kSectLazySymbolPointers) &&
            *sres2 != 0 && *ssize != 0) {
            MachoCtx::IndirectSect isect;
            isect.addr = *saddr;
            isect.size = *ssize;
            isect.firstIndirect = *sres1;
            isect.stride = *sres2;
            isect.isStub = stype == kSectSymbolStubs;
            c.indirectSects.push_back(isect);
        }
        const bool zerofill = stype == kSectZerofill ||
                              stype == kSectGbZerofill ||
                              stype == kSectThreadLocalZerofill;
        Perm sp = segPerms;
        if (*sflags & (kSectAttrPureInstructions |
                       kSectAttrSomeInstructions)) {
            sp = sp | Perm::Exec;
        }
        if (zerofill) sp = sp | Perm::Nobits;
        ImageSection is;
        is.name = sectname;
        is.addr = *saddr;
        is.size = *ssize;
        is.perms = sp;
        is.fileBacked = !zerofill && *ssize != 0;
        is.fileOffset = *soffset;
        c.out->sections.push_back(std::move(is));
    }

    // ---- segment storage ----
    // File-backed extent: clamp to what the file actually contains.
    uint64_t fileBytes = 0;
    if (*filesize != 0 && *fileoff < c.fsz) {
        fileBytes = std::min<uint64_t>(*filesize, c.fsz - *fileoff);
    }
    const uint64_t memsz = std::max<uint64_t>(*vmsize, fileBytes);
    // __PAGEZERO-style guard segments carry vmsize but no file bytes and
    // no permissions; materializing them would allocate huge zero pages.
    const bool guardSkip =
        *filesize == 0 && static_cast<uint8_t>(segPerms) == 0;
    if (memsz != 0 && !guardSkip) {
        if (*vmaddr > std::numeric_limits<uint64_t>::max() - memsz) {
            return Result<void>::failure("segment address overflow");
        }
        if (c.totalImageBytes > kMaxImageBytes - memsz) {
            return Result<void>::failure(
                "Mach-O image exceeds the " +
                std::to_string(kMaxImageBytes) + " byte segment limit");
        }
        c.totalImageBytes += memsz;
        c.minVaddr = std::min<Addr>(c.minVaddr, *vmaddr);
        if (segname == "__TEXT" && !c.haveText) {
            c.textVmaddr = *vmaddr;
            c.haveText = true;
        }

        ImageSegment seg;
        seg.vaddr = *vmaddr;
        seg.memsz = memsz;
        seg.filesz = fileBytes;  // <= memsz by construction
        seg.perms = segPerms;
        seg.space = AddrSpace::Ram;
        if (fileBytes > 0) {
            c.out->addSegment(
                seg, std::span<const uint8_t>(
                         c.d.data() + *fileoff,
                         static_cast<size_t>(fileBytes)));
        } else {
            c.out->addSegment(seg, std::vector<uint8_t>{});
        }
    }
    return Result<void>::success();
}

// String-table lookup for LC_SYMTAB: strx indexes into [stroff,
// stroff+strsize); 0 and out-of-range offsets yield empty names.
std::string symName(const MachoCtx& c, uint64_t strx) {
    if (strx == 0 || strx >= c.strsize) return {};
    return cstringBounded(c.d, c.stroff + strx, c.stroff + c.strsize);
}

// Parses the recorded LC_SYMTAB payload: nlist (32-bit, 12 bytes) or
// nlist_64 (16 bytes) records. Called after the command loop so
// sectionAt() can classify defined symbols by section permissions.
Result<void> parseSymtab(MachoCtx& c) {
    if (!c.haveSymtab) return Result<void>::success();
    const uint64_t stride = c.is64 ? 16 : 12;
    const uint64_t fsz = c.fsz;
    if (c.nsyms > kMaxSymtabEntries) {
        return Result<void>::failure("symbol table too large");
    }
    if (!rangeInside(c.symoff, c.nsyms * stride, fsz)) {
        // nsyms*stride can overflow u64 only for absurd nsyms; the cap
        // above bounds it to ~16 MiB, so the multiply is safe.
        return Result<void>::failure("symbol table out of bounds");
    }
    if (!rangeInside(c.stroff, c.strsize, fsz)) {
        return Result<void>::failure("string table out of bounds");
    }
    // strx per nlist index for the LC_DYSYMTAB indirect-table walk
    // (nsyms is capped at kMaxSymtabEntries, so this is <= 4 MiB).
    c.symStrx.assign(static_cast<size_t>(c.nsyms), 0);

    for (uint64_t i = 0; i < c.nsyms; ++i) {
        const uint64_t base = c.symoff + i * stride;
        auto strx = ru32(c.d, c.le, base + 0);
        auto ntype = c.d[static_cast<size_t>(base + 4)];
        auto nvalue = ruField(c.d, c.le, c.is64, base + 8, base + 8);
        if (!strx || !nvalue) {
            return Result<void>::failure("nlist entry out of bounds");
        }
        c.symStrx[static_cast<size_t>(i)] = *strx;
        if ((ntype & kNStab) != 0) continue;  // debug/symbol-table entries
        const std::string name = symName(c, *strx);
        if (name.empty()) continue;
        const uint8_t typeField = static_cast<uint8_t>(ntype & kNType);
        if (typeField == kNUndefined || typeField == kNPbud) {
            // Undefined (or prebound-undefined): an import.
            ImageSymbol is;
            is.name = name;
            is.kind = SymbolKind::External;
            c.out->imports.push_back(is);
            c.out->symbols.push_back(std::move(is));
            continue;
        }
        // Defined (N_SECT/N_ABS/N_INDR): Function when the value lands
        // in an executable section, else Object.
        SymbolKind kind = SymbolKind::Object;
        if (const ImageSection* s = c.out->sectionAt(*nvalue)) {
            if (hasPerm(s->perms, Perm::Exec)) kind = SymbolKind::Function;
        }
        ImageSymbol is;
        is.name = name;
        is.value = *nvalue;
        is.kind = kind;
        c.out->symbols.push_back(is);
        // Mach-O has no symbol-table "export" flag; N_EXT marks symbols
        // visible to other images, which is the closest analogue (the
        // authoritative export list is the deferred dyld export trie).
        if (ntype & kNExt) c.out->exports.push_back(std::move(is));
    }
    return Result<void>::success();
}

// Resolves LC_DYSYMTAB indirect symbols for the S_SYMBOL_STUBS /
// S_LAZY_SYMBOL_POINTERS sections recorded by parseSegment: slot i of
// a section maps through indirect[reserved1 + i] to an nlist index,
// whose name labels the slot. Stubs become Function symbols at their
// code address; lazy-pointer slots become Object symbols at the
// pointer address — the Mach-O analogue of ELF PLT/GOT naming, so
// consumers can resolve calls through stubs without a PLT model.
// Requires LC_SYMTAB (names come from the string table); a missing or
// out-of-bounds indirect table is skipped/fails like other table
// walks. Called after parseSymtab so symStrx is populated.
Result<void> parseIndirectSyms(MachoCtx& c) {
    if (!c.haveDysymtab || c.indirectSects.empty() || !c.haveSymtab) {
        return Result<void>::success();
    }
    if (c.nindirectsyms != 0 &&
        !rangeInside(c.indirectsymoff, c.nindirectsyms * 4, c.fsz)) {
        return Result<void>::failure(
            "indirect symbol table out of bounds");
    }
    std::set<uint64_t> seen;
    for (const auto& sec : c.indirectSects) {
        if (sec.stride == 0) continue;
        // Cap the walk: size/stride is attacker-controlled via the
        // section header (bounded by segment vmsize, but stay cheap).
        const uint64_t count =
            std::min<uint64_t>(sec.size / sec.stride, 1ull << 16);
        for (uint64_t i = 0; i < count; ++i) {
            const uint64_t iidx =
                static_cast<uint64_t>(sec.firstIndirect) + i;
            if (iidx >= c.nindirectsyms) break;
            auto symIdx = ru32(c.d, c.le,
                               c.indirectsymoff + iidx * 4);
            if (!symIdx || *symIdx >= c.nsyms) continue;
            const std::string name =
                symName(c, c.symStrx[static_cast<size_t>(*symIdx)]);
            if (name.empty()) continue;
            const uint64_t delta = i * sec.stride;
            if (sec.addr >
                std::numeric_limits<uint64_t>::max() - delta) {
                break;
            }
            const uint64_t addr = sec.addr + delta;
            if (!seen.insert(addr).second) continue;
            ImageSymbol is;
            is.name = name;
            is.value = addr;
            is.kind = sec.isStub ? SymbolKind::Function
                                 : SymbolKind::Object;
            c.out->symbols.push_back(std::move(is));
        }
    }
    return Result<void>::success();
}

// dylib_command name lookup: lc_str offset is relative to the start of
// the load command and must lie inside it.
Result<std::string> dylibName(const MachoCtx& c, uint64_t cmdOff,
                              uint32_t cmdsize) {
    auto nameOff = ru32(c.d, c.le, cmdOff + 8);
    if (!nameOff) {
        return Result<std::string>::failure("dylib name offset out of bounds");
    }
    if (*nameOff >= cmdsize) {
        return Result<std::string>::failure(
            "dylib name offset outside load command");
    }
    const std::string name = cstringBounded(
        c.d, cmdOff + *nameOff, cmdOff + cmdsize);
    if (name.empty()) {
        return Result<std::string>::failure("dylib install name unreadable");
    }
    return Result<std::string>::success(name);
}

// Parses one thin Mach-O image (header + load commands). `d` must start
// at a thin magic — fat slices are dispatched here by parseFat().
Result<BinaryImage> parseThin(std::span<const uint8_t> d) {
    const MachKind kind = detectMachO(d);
    if (!isThin(kind)) {
        if (isFat(kind)) {
            return Result<BinaryImage>::failure(
                "nested fat Mach-O is not supported");
        }
        return Result<BinaryImage>::failure("not a Mach-O image");
    }
    const bool le = kind == MachKind::Thin32LE || kind == MachKind::Thin64LE;
    const bool is64 =
        kind == MachKind::Thin64LE || kind == MachKind::Thin64BE;
    const uint64_t headerSize = is64 ? 32 : 28;
    if (d.size() < headerSize) {
        return Result<BinaryImage>::failure("truncated Mach-O header");
    }

    MachoCtx c;
    c.d = d;
    c.le = le;
    c.is64 = is64;
    c.fsz = d.size();

    auto cputype = ru32(d, le, 4);
    auto cpusubtype = ru32(d, le, 8);
    auto ncmds = ru32(d, le, 16);
    auto sizeofcmds = ru32(d, le, 20);
    if (!cputype || !cpusubtype || !ncmds || !sizeofcmds) {
        return Result<BinaryImage>::failure("Mach-O header out of bounds");
    }
    if (*ncmds > kMaxLoadCommands) {
        return Result<BinaryImage>::failure("too many Mach-O load commands");
    }
    const uint64_t cmdsOff = headerSize;
    if (!rangeInside(cmdsOff, *sizeofcmds, c.fsz)) {
        return Result<BinaryImage>::failure(
            "load commands out of bounds");
    }
    const uint64_t cmdsEnd = cmdsOff + *sizeofcmds;

    BinaryImage out;
    c.out = &out;

    std::set<std::string> seenDylibs;
    uint64_t cmdOff = cmdsOff;
    for (uint32_t i = 0; i < *ncmds; ++i) {
        if (!rangeInside(cmdOff, 8, cmdsEnd)) {
            return Result<BinaryImage>::failure(
                "load command table truncated");
        }
        auto cmdR = ru32(d, le, cmdOff);
        auto cmdsizeR = ru32(d, le, cmdOff + 4);
        if (!cmdR || !cmdsizeR) {
            return Result<BinaryImage>::failure("load command out of bounds");
        }
        const uint32_t cmd = *cmdR & kLcCmdMask;  // strip LC_REQ_DYLD
        const uint32_t cmdsize = *cmdsizeR;
        if (cmdsize < 8 || cmdOff + cmdsize > cmdsEnd) {
            return Result<BinaryImage>::failure(
                "malformed load command size");
        }
        switch (cmd) {
            case kLcSegment:
            case kLcSegment64: {
                // 32-bit commands carry 32-bit fields; LC_SEGMENT_64
                // carries 64-bit ones. parseSegment keys off c.is64 —
                // a 64-bit image may legally contain LC_SEGMENT (rare),
                // so validate the pairing explicitly.
                const bool want64 = cmd == kLcSegment64;
                if (want64 != is64) {
                    return Result<BinaryImage>::failure(
                        "segment command width does not match Mach-O "
                        "class");
                }
                auto r = parseSegment(c, cmdOff, cmdsize);
                if (!r) return Result<BinaryImage>::failure(r.error);
                break;
            }
            case kLcSymtab: {
                if (cmdsize < 24) {
                    return Result<BinaryImage>::failure(
                        "LC_SYMTAB command too small");
                }
                auto symoff = ru32(d, le, cmdOff + 8);
                auto nsyms = ru32(d, le, cmdOff + 12);
                auto stroff = ru32(d, le, cmdOff + 16);
                auto strsize = ru32(d, le, cmdOff + 20);
                if (!symoff || !nsyms || !stroff || !strsize) {
                    return Result<BinaryImage>::failure(
                        "LC_SYMTAB fields out of bounds");
                }
                c.haveSymtab = true;
                c.symoff = *symoff;
                c.nsyms = *nsyms;
                c.stroff = *stroff;
                c.strsize = *strsize;
                break;
            }
            case kLcMain: {
                if (cmdsize < 24) {
                    return Result<BinaryImage>::failure(
                        "LC_MAIN command too small");
                }
                auto entryoff = ru64(d, le, cmdOff + 8);
                if (!entryoff) {
                    return Result<BinaryImage>::failure(
                        "LC_MAIN entryoff out of bounds");
                }
                c.haveEntry = true;
                c.entryoff = *entryoff;
                break;
            }
            case kLcLoadDylib:
            case kLcLoadWeakDylib:
            case kLcReexportDylib:
            case kLcLazyLoadDylib:
            case kLcLoadUpwardDylib: {
                if (cmdsize < 24) {
                    return Result<BinaryImage>::failure(
                        "dylib command too small");
                }
                auto nameRes = dylibName(c, cmdOff, cmdsize);
                if (!nameRes) {
                    return Result<BinaryImage>::failure(nameRes.error);
                }
                if (seenDylibs.insert(nameRes.value).second) {
                    ImageSymbol is;
                    is.name = std::move(nameRes.value);
                    is.kind = SymbolKind::External;
                    out.imports.push_back(std::move(is));
                }
                break;
            }
            case kLcIdDylib:
                // The image's own install name — no BinaryImage field
                // records it; skipped.
                break;
            case kLcDysymtab: {
                // dysymtab_command is 80 bytes; only the indirect
                // symbol table fields (offsets 56/60) are consumed.
                if (cmdsize < 64) {
                    return Result<BinaryImage>::failure(
                        "LC_DYSYMTAB command too small");
                }
                auto isymoff = ru32(d, le, cmdOff + 56);
                auto nisyms = ru32(d, le, cmdOff + 60);
                if (!isymoff || !nisyms) {
                    return Result<BinaryImage>::failure(
                        "LC_DYSYMTAB fields out of bounds");
                }
                c.haveDysymtab = true;
                c.indirectsymoff = *isymoff;
                c.nindirectsyms = *nisyms;
                break;
            }
            case kLcUnixthread:
            case kLcDyldInfo:
            case kLcEncryptionInfo:
            case kLcEncryptionInfo64:
            case kLcDyldExportsTrie:
            case kLcDyldChainedFixups:
                // Deferred (see file header): dyld export trie /
                // chained fixups, encryption cryptid, and
                // flavor-specific LC_UNIXTHREAD entry state.
                break;
            default:
                // Unknown commands (incl. LC_FUNCTION_STARTS,
                // LC_DATA_IN_CODE, LC_CODE_SIGNATURE, LC_ROUTINES, ...)
                // are skipped by cmdsize for forward compatibility.
                break;
        }
        cmdOff += cmdsize;
    }

    auto symRes = parseSymtab(c);
    if (!symRes) return Result<BinaryImage>::failure(symRes.error);
    auto indRes = parseIndirectSyms(c);
    if (!indRes) return Result<BinaryImage>::failure(indRes.error);

    // ---- scalar properties ----
    out.setArch([&] {
        switch (*cputype) {
            case kCpuArm64:
            case kCpuArm64_32: return ArchId::AARCH64;
            case kCpuX8664: return ArchId::X64;
            case kCpuI386: return ArchId::X86;
            case kCpuArm: return ArchId::ARM;
            default:
                // No "unknown" ArchId exists; keep the RV32 default and
                // let consumers treat the image as metadata-only.
                return ArchId::RV32;
        }
    }());
    out.setImageBase(c.minVaddr == std::numeric_limits<Addr>::max()
                         ? Addr{0}
                         : c.minVaddr);
    if (c.haveEntry) {
        // LC_MAIN entryoff is relative to the __TEXT segment's file
        // start (== vmaddr when fileoff==0, the normal case).
        const Addr base = c.haveText
                              ? c.textVmaddr
                              : (c.minVaddr ==
                                         std::numeric_limits<Addr>::max()
                                     ? Addr{0}
                                     : c.minVaddr);
        if (base > std::numeric_limits<uint64_t>::max() - c.entryoff) {
            return Result<BinaryImage>::failure("entry point overflow");
        }
        out.entryPoints.push_back(base + c.entryoff);
    }
    (void)cpusubtype;  // retained for future subtype-specific handling
    return Result<BinaryImage>::success(std::move(out));
}

// Fat/universal slice ranking: arm64 > x86_64 > arm64e > i386 > other.
// Higher wins; ties keep the earliest slice (strict > comparison).
int fatSliceRank(uint32_t cputype, uint32_t cpusubtype) {
    const uint32_t sub = cpusubtype & kSubtypingMask;
    if (cputype == kCpuArm64) {
        if (sub == 0) return 40;   // plain arm64
        if (sub == kSubArm64e) return 20;  // arm64e
        return 0;
    }
    if (cputype == kCpuX8664) return 30;
    if (cputype == kCpuI386) return 10;
    return 0;
}

// Parses a fat/universal binary and dispatches the selected slice to
// parseThin(). `le`/`is64` describe the FAT HEADER's field order, which
// may differ from the contained slices' (each slice re-detects its own
// magic).
Result<BinaryImage> parseFat(std::span<const uint8_t> d, bool le,
                             bool is64) {
    if (d.size() < 8) {
        return Result<BinaryImage>::failure("truncated fat Mach-O header");
    }
    auto nfatR = ru32(d, le, 4);
    if (!nfatR) {
        return Result<BinaryImage>::failure("fat arch count out of bounds");
    }
    const uint64_t nfat = *nfatR;
    if (nfat == 0) {
        return Result<BinaryImage>::failure("fat Mach-O has no slices");
    }
    if (nfat > kMaxFatArches) {
        return Result<BinaryImage>::failure("too many fat Mach-O slices");
    }
    const uint64_t esz = is64 ? 32 : 20;  // fat_arch(_64) size
    if (!rangeInside(8, nfat * esz, d.size())) {
        return Result<BinaryImage>::failure("fat arch table out of bounds");
    }

    int bestRank = -1;
    uint64_t bestOff = 0, bestSize = 0;
    for (uint64_t i = 0; i < nfat; ++i) {
        const uint64_t e = 8 + i * esz;
        auto cpu = ru32(d, le, e + 0);
        auto sub = ru32(d, le, e + 4);
        uint64_t off = 0, size = 0;
        if (is64) {
            auto o = ru64(d, le, e + 8);
            auto s = ru64(d, le, e + 16);
            if (!o || !s) {
                return Result<BinaryImage>::failure(
                    "fat_arch_64 fields out of bounds");
            }
            off = *o;
            size = *s;
        } else {
            auto o = ru32(d, le, e + 8);
            auto s = ru32(d, le, e + 12);
            if (!o || !s) {
                return Result<BinaryImage>::failure(
                    "fat_arch fields out of bounds");
            }
            off = *o;
            size = *s;
        }
        if (!cpu || !sub) {
            return Result<BinaryImage>::failure(
                "fat_arch fields out of bounds");
        }
        if (!rangeInside(off, size, d.size())) {
            return Result<BinaryImage>::failure(
                "fat Mach-O slice out of bounds");
        }
        const int rank = fatSliceRank(*cpu, *sub);
        if (rank > bestRank) {
            bestRank = rank;
            bestOff = off;
            bestSize = size;
        }
    }
    // bestRank is always set: nfat >= 1 and rank >= 0 > -1.
    auto res = parseThin(d.subspan(static_cast<size_t>(bestOff),
                                   static_cast<size_t>(bestSize)));
    if (res) {
        // Section file offsets are slice-relative; rebasing them onto
        // the fat file lets exportPatchedBinary() overlay patches at
        // true file offsets.
        for (auto& s : res->sections) s.fileOffset += bestOff;
    }
    return res;
}

Result<BinaryImage> parseImage(std::span<const uint8_t> d) {
    const MachKind kind = detectMachO(d);
    switch (kind) {
        case MachKind::Thin32LE:
        case MachKind::Thin32BE:
        case MachKind::Thin64LE:
        case MachKind::Thin64BE:
            return parseThin(d);
        case MachKind::Fat32BE: return parseFat(d, false, false);
        case MachKind::Fat32LE: return parseFat(d, true, false);
        case MachKind::Fat64BE: return parseFat(d, false, true);
        case MachKind::Fat64LE: return parseFat(d, true, true);
        default:
            return Result<BinaryImage>::failure("not a Mach-O image");
    }
}

// Reads a whole file as bytes (same shape as pe.cpp's readFile).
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

}  // namespace

Result<BinaryImage> BinaryImage::loadMachO(const std::string& path) {
    auto dataRes = readFile(path);
    if (!dataRes) {
        return Result<BinaryImage>::failure(dataRes.error);
    }
    try {
        auto res = parseImage(
            std::span<const uint8_t>(dataRes.value.data(),
                                     dataRes.value.size()));
        if (res) {
            // Retain the file bytes for patched-binary export.
            res->setSourceFormat("macho");
            res->setSourceBytes(std::move(dataRes.value));
        }
        return res;
    } catch (const std::bad_alloc&) {
        return Result<BinaryImage>::failure(
            "out of memory while loading Mach-O image");
    } catch (...) {
        return Result<BinaryImage>::failure(
            "internal error while parsing Mach-O image");
    }
}

}  // namespace dc
