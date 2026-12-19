// ELF64 loader for BinaryImage (BUILD_PLAN Phase 1, Workstream 1).
//
// This is a SEPARATE parser from src/elf.cpp: ElfFile stays ELF32/RV32-only
// (the x86-32 backend does not exist, so EM_386 ELF32 files are still
// rejected there), while loadElf64() feeds BinaryImage directly for the
// db/disasm/--image layers.
//
// Coverage:
//   - ELF64 header: EI_CLASS=2, EI_DATA=1 (little-endian only),
//     ET_EXEC/ET_DYN/ET_REL; EM_RISCV -> RV64, EM_X86_64 -> X64,
//     EM_AARCH64 -> AARCH64 (other e_machine values are rejected).
//   - Program headers: PT_LOAD -> ImageSegment (p_flags -> Perm,
//     filesz file bytes + memsz-filesz zero-fill via addSegment).
//   - Section headers: SHF_* -> Perms, SHT_NOBITS -> Nobits, names via
//     shstrtab. Extended section numbering (e_shnum==0, e_shstrndx==
//     SHN_XINDEX, e_phnum==PN_XNUM) resolved through section header 0.
//   - Symbols (.symtab/.dynsym): STT_FUNC -> Function, STT_OBJECT ->
//     Object, other defined types -> Label, SHN_UNDEF -> External
//     (imports); defined non-local symbols also populate exports.
//   - Entry point: e_entry (nonzero). .init_array secondary entries are
//     deferred.
//   - Relocations: SHT_RELA/SHT_REL are recorded into `relocations`
//     (offset/kind/addend/symbol name; target = referenced symbol value
//     or the RELATIVE addend). Application is DEFERRED — the image bytes
//     stay unrelocated, unlike ElfFile::load() which patches in place.
//
// Robustness: every offset/size is bounds-checked against the file length
// (hostile-input discipline per plan §5.2); malformed input yields a
// Result failure, never a crash. Materialized segment bytes are capped at
// kMaxImageBytes so a hostile p_memsz cannot trigger a giant allocation.

#include "dc/image.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <limits>
#include <set>
#include <string>
#include <vector>

namespace dc {
namespace {

// ELF64 constants (values identical to ELF32 where they overlap).
constexpr uint16_t ET_REL = 1;
constexpr uint16_t ET_EXEC = 2;
constexpr uint16_t ET_DYN = 3;
constexpr uint16_t EM_X86_64 = 62;
constexpr uint16_t EM_AARCH64 = 183;
constexpr uint16_t EM_RISCV = 243;
constexpr uint64_t PT_LOAD = 1;
constexpr uint32_t SHT_SYMTAB = 2;
constexpr uint32_t SHT_STRTAB = 3;
constexpr uint32_t SHT_RELA = 4;
constexpr uint32_t SHT_NOBITS = 8;
constexpr uint32_t SHT_REL = 9;
constexpr uint32_t SHT_DYNSYM = 11;
constexpr uint64_t SHF_WRITE = 0x1;
constexpr uint64_t SHF_ALLOC = 0x2;
constexpr uint64_t SHF_EXECINSTR = 0x4;
constexpr uint32_t PF_X = 1;
constexpr uint32_t PF_W = 2;
constexpr uint32_t PF_R = 4;
constexpr uint16_t SHN_UNDEF = 0;
constexpr uint16_t SHN_XINDEX = 0xffff;
constexpr uint16_t PN_XNUM = 0xffff;
constexpr uint8_t STB_LOCAL = 0;
constexpr uint8_t STT_OBJECT = 1;
constexpr uint8_t STT_FUNC = 2;
constexpr uint8_t STT_SECTION = 3;
// RISC-V dynamic relocation types (same numbering as ELF32).
constexpr uint32_t R_RISCV_32 = 1;
constexpr uint32_t R_RISCV_64 = 2;
constexpr uint32_t R_RISCV_RELATIVE = 3;
constexpr uint32_t R_RISCV_COPY = 4;
constexpr uint32_t R_RISCV_JUMP_SLOT = 5;
constexpr uint32_t R_RISCV_32_PCREL = 57;
constexpr uint32_t R_RISCV_IRELATIVE = 58;
// x86-64 (SysV psABI) dynamic relocation types.
constexpr uint32_t R_X86_64_64 = 1;
constexpr uint32_t R_X86_64_PC32 = 2;
constexpr uint32_t R_X86_64_GOT32 = 3;
constexpr uint32_t R_X86_64_PLT32 = 4;
constexpr uint32_t R_X86_64_COPY = 5;
constexpr uint32_t R_X86_64_GLOB_DAT = 6;
constexpr uint32_t R_X86_64_JUMP_SLOT = 7;
constexpr uint32_t R_X86_64_RELATIVE = 8;
constexpr uint32_t R_X86_64_GOTPCREL = 9;
constexpr uint32_t R_X86_64_32 = 10;
constexpr uint32_t R_X86_64_32S = 11;
constexpr uint32_t R_X86_64_PC64 = 24;
constexpr uint32_t R_X86_64_IRELATIVE = 37;
constexpr uint32_t R_X86_64_GOTPCRELX = 41;
constexpr uint32_t R_X86_64_REX_GOTPCRELX = 42;
// AArch64 (AAPCS64) dynamic relocation types.
constexpr uint32_t R_AARCH64_ABS64 = 257;
constexpr uint32_t R_AARCH64_ABS32 = 258;
constexpr uint32_t R_AARCH64_PREL64 = 260;
constexpr uint32_t R_AARCH64_PREL32 = 261;
constexpr uint32_t R_AARCH64_COPY = 1024;
constexpr uint32_t R_AARCH64_GLOB_DAT = 1025;
constexpr uint32_t R_AARCH64_JUMP_SLOT = 1026;
constexpr uint32_t R_AARCH64_RELATIVE = 1027;
constexpr uint32_t R_AARCH64_IRELATIVE = 1032;

// Hostile-input caps. The whole image is resident in memory, so the
// materialized byte total is bounded well below address-space sizes;
// a crafted p_memsz/sh_size of 2^64-1 must fail, not allocate.
constexpr uint64_t kMaxImageBytes = 1ull << 30;   // 1 GiB of segment storage
constexpr uint64_t kMaxRelocEntries = 1ull << 22;  // ~4M fixup records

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

void write32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
}

void write64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i)
        p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xffu);
}

struct PendingSeg {
    ImageSegment desc;
    std::vector<uint8_t> data;
};

bool readPendingSeg(const std::vector<PendingSeg>& segs, uint64_t addr,
                    uint8_t* out, size_t len) {
    for (const auto& ps : segs) {
        if (addr < ps.desc.vaddr) continue;
        const uint64_t off = addr - ps.desc.vaddr;
        if (off > ps.data.size() || len > ps.data.size() - off) continue;
        std::memcpy(out, ps.data.data() + static_cast<size_t>(off), len);
        return true;
    }
    return false;
}

bool writePendingSeg(std::vector<PendingSeg>& segs, uint64_t addr,
                     const uint8_t* src, size_t len) {
    for (auto& ps : segs) {
        if (addr < ps.desc.vaddr) continue;
        const uint64_t off = addr - ps.desc.vaddr;
        if (off > ps.data.size() || len > ps.data.size() - off) continue;
        std::memcpy(ps.data.data() + static_cast<size_t>(off), src, len);
        return true;
    }
    return false;
}

// Same bounded-string discipline as elf.cpp: a malformed string table
// without a NUL must not copy the entire remaining table per name.
std::string cstring(const std::vector<uint8_t>& table, uint32_t offset) {
    if (offset >= table.size()) return {};
    constexpr size_t kMaxName = 4096;
    const size_t limit =
        std::min(table.size(), static_cast<size_t>(offset) + kMaxName);
    size_t end = offset;
    while (end < limit && table[end] != 0) ++end;
    if (end == limit) return {};  // unterminated within the cap
    return std::string(reinterpret_cast<const char*>(table.data() + offset),
                       end - offset);
}

// u64-safe range check: [off, off+len) inside [0, total). Written as
// subtraction to avoid off+len overflow on hostile 64-bit offsets.
bool rangeInside(uint64_t off, uint64_t len, uint64_t total) {
    return off <= total && len <= total - off;
}

struct Elf64Shdr {
    uint32_t name = 0;
    uint32_t type = 0;
    uint64_t flags = 0;
    uint64_t addr = 0;
    uint64_t offset = 0;
    uint64_t size = 0;
    uint32_t link = 0;
    uint32_t info = 0;
    uint64_t align = 0;
    uint64_t entsize = 0;
};

struct Elf64Phdr {
    uint32_t type = 0;
    uint32_t flags = 0;
    uint64_t offset = 0;
    uint64_t vaddr = 0;
    uint64_t paddr = 0;
    uint64_t filesz = 0;
    uint64_t memsz = 0;
    uint64_t align = 0;
};

Elf64Shdr readShdr(const uint8_t* p) {
    Elf64Shdr s;
    s.name = read32(p + 0);
    s.type = read32(p + 4);
    s.flags = read64(p + 8);
    s.addr = read64(p + 16);
    s.offset = read64(p + 24);
    s.size = read64(p + 32);
    s.link = read32(p + 40);
    s.info = read32(p + 44);
    s.align = read64(p + 48);
    s.entsize = read64(p + 56);
    return s;
}

Elf64Phdr readPhdr(const uint8_t* p) {
    Elf64Phdr g;
    g.type = read32(p + 0);
    g.flags = read32(p + 4);
    g.offset = read64(p + 8);
    g.vaddr = read64(p + 16);
    g.paddr = read64(p + 24);
    g.filesz = read64(p + 32);
    g.memsz = read64(p + 40);
    g.align = read64(p + 48);
    return g;
}

Perm sectionPerms(const Elf64Shdr& s) {
    Perm p = static_cast<Perm>(0);
    if (s.flags & SHF_ALLOC) p = p | Perm::Read;
    if (s.flags & SHF_WRITE) p = p | Perm::Write;
    if (s.flags & SHF_EXECINSTR) p = p | Perm::Exec;
    if (s.type == SHT_NOBITS) p = p | Perm::Nobits;
    return p;
}

Perm segmentPerms(uint32_t flags) {
    Perm p = static_cast<Perm>(0);
    if (flags & PF_R) p = p | Perm::Read;
    if (flags & PF_W) p = p | Perm::Write;
    if (flags & PF_X) p = p | Perm::Exec;
    return p;
}

// Relocation numbers are per-e_machine; r_info is unpacked uniformly
// (sym = high 32 bits, type = low 32) on every ELF64 target we accept.
// The RelocKind classes are deliberately coarse — arch-specific fixup
// shapes not covered here report Other.
RelocKind relocKind(uint16_t machine, uint32_t type) {
    switch (machine) {
        case EM_RISCV:
            switch (type) {
                case R_RISCV_32: return RelocKind::Absolute32;
                case R_RISCV_64: return RelocKind::Absolute64;
                case R_RISCV_RELATIVE:
                case R_RISCV_IRELATIVE: return RelocKind::Relative;
                case R_RISCV_JUMP_SLOT: return RelocKind::JumpSlot;
                case R_RISCV_32_PCREL: return RelocKind::PCRelative32;
                default: return RelocKind::Other;
            }
        case EM_X86_64:
            switch (type) {
                case R_X86_64_64: return RelocKind::Absolute64;
                case R_X86_64_32:
                case R_X86_64_32S: return RelocKind::Absolute32;
                case R_X86_64_PC32:
                case R_X86_64_GOT32:
                case R_X86_64_PLT32:
                case R_X86_64_GOTPCREL:
                case R_X86_64_GOTPCRELX:
                case R_X86_64_REX_GOTPCRELX: return RelocKind::PCRelative32;
                case R_X86_64_GLOB_DAT:
                case R_X86_64_JUMP_SLOT: return RelocKind::JumpSlot;
                case R_X86_64_RELATIVE:
                case R_X86_64_IRELATIVE: return RelocKind::Relative;
                default: return RelocKind::Other;
            }
        case EM_AARCH64:
            switch (type) {
                case R_AARCH64_ABS64: return RelocKind::Absolute64;
                case R_AARCH64_ABS32: return RelocKind::Absolute32;
                case R_AARCH64_PREL32: return RelocKind::PCRelative32;
                case R_AARCH64_GLOB_DAT:
                case R_AARCH64_JUMP_SLOT: return RelocKind::JumpSlot;
                case R_AARCH64_RELATIVE:
                case R_AARCH64_IRELATIVE: return RelocKind::Relative;
                default: return RelocKind::Other;
            }
        default: return RelocKind::Other;
    }
}

bool isCopyReloc(uint16_t machine, uint32_t type) {
    switch (machine) {
        case EM_RISCV: return type == R_RISCV_COPY;
        case EM_X86_64: return type == R_X86_64_COPY;
        case EM_AARCH64: return type == R_AARCH64_COPY;
        default: return false;
    }
}

bool isPcRel64(uint16_t machine, uint32_t type) {
    return (machine == EM_X86_64 && type == R_X86_64_PC64) ||
           (machine == EM_AARCH64 && type == R_AARCH64_PREL64);
}

// Only direct PC-relative fixups follow S + A - P; GOT-relative forms
// (GOT32 / GOTPCREL*) reference a GOT slot offset and must not be
// overwritten with S + A - P directly.
bool isDirectPcRel32(uint16_t machine, uint32_t type) {
    switch (machine) {
        case EM_RISCV: return type == R_RISCV_32_PCREL;
        case EM_X86_64: return type == R_X86_64_PC32 || type == R_X86_64_PLT32;
        case EM_AARCH64: return type == R_AARCH64_PREL32;
        default: return false;
    }
}

Result<BinaryImage> parseImage(const std::vector<uint8_t>& d) {
    const uint64_t fsz = static_cast<uint64_t>(d.size());
    if (fsz < 64) {
        return Result<BinaryImage>::failure(
            "file is too small to be an ELF64 file");
    }
    if (d[0] != 0x7f || d[1] != 'E' || d[2] != 'L' || d[3] != 'F') {
        return Result<BinaryImage>::failure("not an ELF file");
    }
    if (d[4] != 2) {
        return Result<BinaryImage>::failure(
            "only 64-bit ELF files are supported by loadElf64");
    }
    if (d[5] != 1) {
        return Result<BinaryImage>::failure(
            "only little-endian ELF files are supported");
    }

    const uint16_t type = read16(d.data() + 16);
    if (type != ET_REL && type != ET_EXEC && type != ET_DYN) {
        return Result<BinaryImage>::failure(
            "unsupported ELF type " + std::to_string(type) +
            " (expected ET_REL, ET_EXEC or ET_DYN)");
    }
    const uint16_t machine = read16(d.data() + 18);
    ArchId arch;
    switch (machine) {
        case EM_RISCV: arch = ArchId::RV64; break;
        case EM_X86_64: arch = ArchId::X64; break;
        case EM_AARCH64: arch = ArchId::AARCH64; break;
        default:
            return Result<BinaryImage>::failure(
                "unsupported ELF64 machine " + std::to_string(machine) +
                " (supported: EM_RISCV, EM_X86_64, EM_AARCH64)");
    }

    const uint64_t entry = read64(d.data() + 24);
    const uint64_t phoff = read64(d.data() + 32);
    const uint64_t shoff = read64(d.data() + 40);
    const uint16_t phentsize = read16(d.data() + 54);
    const uint16_t phnum16 = read16(d.data() + 56);
    const uint16_t shentsize = read16(d.data() + 58);
    const uint16_t shnum16 = read16(d.data() + 60);
    const uint16_t shstrndx16 = read16(d.data() + 62);

    // Extended numbering: e_phnum==PN_XNUM, e_shnum==0 and
    // e_shstrndx==SHN_XINDEX defer to fields of section header 0. Read
    // section 0 first when any of them is set (it sits at shoff
    // regardless of the real count).
    uint64_t phnum = phnum16;
    uint64_t shnum = shnum16;
    uint32_t shstrndx = shstrndx16;
    const bool needShdr0 = shnum16 == 0 || shstrndx16 == SHN_XINDEX ||
                           phnum16 == PN_XNUM;
    if (needShdr0 && shoff != 0) {
        if (shentsize < 64 || !rangeInside(shoff, shentsize, fsz)) {
            return Result<BinaryImage>::failure(
                "malformed section header table");
        }
        const Elf64Shdr s0 = readShdr(d.data() + shoff);
        if (shnum16 == 0) shnum = s0.size;
        if (shstrndx16 == SHN_XINDEX) shstrndx = s0.link;
        if (phnum16 == PN_XNUM) phnum = s0.info;
    }

    // ---- program headers ----
    // Division-based bound avoids phentsize*phnum u64 overflow on
    // crafted extended counts.
    std::vector<Elf64Phdr> phdrs;
    if (phnum > 0) {
        if (phentsize < 56 || phoff > fsz ||
            phnum > (fsz - phoff) / phentsize) {
            return Result<BinaryImage>::failure(
                "malformed program header table");
        }
        phdrs.reserve(static_cast<size_t>(phnum));
        for (uint64_t i = 0; i < phnum; ++i) {
            phdrs.push_back(readPhdr(
                d.data() + phoff + i * phentsize));
        }
    }

    BinaryImage img;
    img.setArch(arch);

    // ---- PT_LOAD segments ----
    // Buffered in `pendingSegs` so SHT_RELA/SHT_REL fixups can patch the
    // materialized bytes in place before addSegment() without polluting
    // BinaryImage::patchLog_ or modifying sourceBytes_.
    // imageBase follows fromElf's convention: lowest PT_LOAD vaddr.
    std::vector<PendingSeg> pendingSegs;
    uint64_t imageBase = 0;
    bool haveBase = false;
    uint64_t totalImageBytes = 0;
    size_t loadCount = 0;
    for (const auto& g : phdrs) {
        if (g.type != PT_LOAD) continue;
        ++loadCount;
        if (!haveBase || g.vaddr < imageBase) {
            imageBase = g.vaddr;
            haveBase = true;
        }
        if (g.memsz > kMaxImageBytes ||
            totalImageBytes > kMaxImageBytes - g.memsz) {
            return Result<BinaryImage>::failure(
                "ELF64 image exceeds the " +
                std::to_string(kMaxImageBytes) + " byte segment limit");
        }
        totalImageBytes += g.memsz;
        // A PT_LOAD whose file range escapes the file is malformed —
        // reject rather than materialize a partially-zero segment.
        if (!rangeInside(g.offset, g.filesz, fsz)) {
            return Result<BinaryImage>::failure(
                "PT_LOAD file range out of bounds");
        }
        ImageSegment seg;
        seg.vaddr = g.vaddr;
        seg.memsz = g.memsz;
        seg.filesz = std::min<uint64_t>(g.filesz, g.memsz);
        seg.perms = segmentPerms(g.flags);
        seg.space = AddrSpace::Ram;
        std::vector<uint8_t> storage(static_cast<size_t>(seg.memsz), 0);
        const size_t copyLen = static_cast<size_t>(seg.filesz);
        if (copyLen > 0) {
            std::memcpy(storage.data(), d.data() + g.offset, copyLen);
        }
        pendingSegs.push_back(PendingSeg{seg, std::move(storage)});
    }
    img.setImageBase(imageBase);
    if (entry != 0) img.entryPoints.push_back(entry);

    // ---- section headers ----
    std::vector<Elf64Shdr> shdrs;
    if (shnum > 0) {
        if (shoff == 0 || shentsize < 64 || shoff > fsz ||
            shnum > (fsz - shoff) / shentsize) {
            return Result<BinaryImage>::failure(
                "malformed section header table");
        }
        shdrs.reserve(static_cast<size_t>(shnum));
        for (uint64_t i = 0; i < shnum; ++i) {
            shdrs.push_back(readShdr(
                d.data() + shoff + i * shentsize));
        }
    }

    std::vector<uint8_t> shstrtab;
    if (shstrndx < shdrs.size()) {
        const auto& s = shdrs[static_cast<size_t>(shstrndx)];
        if (s.type != SHT_NOBITS && rangeInside(s.offset, s.size, fsz)) {
            shstrtab.assign(d.begin() + static_cast<size_t>(s.offset),
                            d.begin() + static_cast<size_t>(s.offset + s.size));
        }
    }
    img.sections.reserve(shdrs.size());
    for (const auto& s : shdrs) {
        ImageSection is;
        is.name = cstring(shstrtab, s.name);
        is.addr = s.addr;
        is.size = s.size;
        is.perms = sectionPerms(s);
        is.fileBacked = s.type != SHT_NOBITS && s.size != 0 &&
                        rangeInside(s.offset, s.size, fsz);
        is.fileOffset = s.offset;
        img.sections.push_back(std::move(is));
    }

    // ---- fallback: no PT_LOAD (stripped phdr table, ET_REL-ish) ----
    // Mirror fromElf: synthesize one Ram segment per allocated section so
    // view()/patches still work. Skipped for ET_REL, whose sh_addr fields
    // are all 0 (section-relative) and would collapse into overlapping
    // segments at vaddr 0.
    if (loadCount == 0 && type != ET_REL) {
        for (const auto& s : shdrs) {
            if (!(s.flags & SHF_ALLOC) || s.size == 0) continue;
            if (s.size > kMaxImageBytes ||
                totalImageBytes > kMaxImageBytes - s.size) {
                return Result<BinaryImage>::failure(
                    "ELF64 image exceeds the " +
                    std::to_string(kMaxImageBytes) + " byte segment limit");
            }
            totalImageBytes += s.size;
            ImageSegment seg;
            seg.vaddr = s.addr;
            seg.memsz = s.size;
            seg.space = AddrSpace::Ram;
            Perm p = sectionPerms(s);
            seg.perms = p & ~Perm::Nobits;
            std::vector<uint8_t> storage(static_cast<size_t>(s.size), 0);
            if (s.type == SHT_NOBITS || !rangeInside(s.offset, s.size, fsz)) {
                seg.filesz = 0;
            } else {
                seg.filesz = s.size;
                std::memcpy(storage.data(), d.data() + s.offset,
                            static_cast<size_t>(s.size));
            }
            pendingSegs.push_back(PendingSeg{seg, std::move(storage)});
        }
    }

    // ---- symbols: .symtab + .dynsym ----
    // STT_FUNC -> Function, STT_OBJECT -> Object, other defined types ->
    // Label, SHN_UNDEF -> External/imports. Defined non-local (bind !=
    // STB_LOCAL) symbols also populate exports. Dedup by content key so
    // overlapping .symtab/.dynsym copies do not double-list.
    std::set<std::string> seenDefined;
    std::set<std::string> seenImports;
    for (const auto& sec : shdrs) {
        if (sec.type != SHT_SYMTAB && sec.type != SHT_DYNSYM) continue;
        if (sec.link >= shdrs.size()) continue;
        const auto& strSec = shdrs[static_cast<size_t>(sec.link)];
        if (strSec.type == SHT_NOBITS ||
            !rangeInside(strSec.offset, strSec.size, fsz)) continue;
        std::vector<uint8_t> strtab(
            d.begin() + static_cast<size_t>(strSec.offset),
            d.begin() + static_cast<size_t>(strSec.offset + strSec.size));

        // Elf64_Sym is 24 bytes; sh_entsize may be larger (stride) but
        // never smaller for well-formed tables.
        const uint64_t ent = sec.entsize >= 24 ? sec.entsize : 24;
        if (!rangeInside(sec.offset, sec.size, fsz)) continue;
        const uint64_t count = sec.size / ent;
        for (uint64_t i = 0; i < count; ++i) {
            const uint8_t* p =
                d.data() + sec.offset + i * ent;
            const std::string name = cstring(strtab, read32(p));
            if (name.empty()) continue;
            const uint8_t info = p[4];
            const uint8_t symType = info & 0x0f;
            if (symType == STT_SECTION) continue;
            const uint16_t shndx = read16(p + 6);
            const uint64_t value = read64(p + 8);
            const uint64_t size = read64(p + 16);

            if (shndx == SHN_UNDEF) {
                // Undefined symbol: an import. value stays 0 — an
                // External has no image address.
                if (!seenImports.insert(name).second) continue;
                ImageSymbol is;
                is.name = name;
                is.kind = SymbolKind::External;
                img.imports.push_back(is);
                img.symbols.push_back(std::move(is));
                continue;
            }

            SymbolKind kind = SymbolKind::Label;
            if (symType == STT_FUNC) kind = SymbolKind::Function;
            else if (symType == STT_OBJECT) kind = SymbolKind::Object;
            ImageSymbol is;
            is.name = name;
            is.value = value;
            is.size = size;
            is.kind = kind;
            const std::string key = name + '|' + std::to_string(value) +
                                    '|' + std::to_string(size) + '|' +
                                    std::to_string(static_cast<int>(kind));
            if (!seenDefined.insert(key).second) continue;
            img.symbols.push_back(is);
            if ((info >> 4) != STB_LOCAL) {
                img.exports.push_back(std::move(is));
            }
        }
    }

    // ---- relocations: SHT_RELA / SHT_REL ----
    // Recorded into img.relocations AND applied (load bias 0, matching
    // ElfFile::applyRelocations) into pendingSegs for ET_EXEC/ET_DYN
    // before committing segments via addSegment(). sourceBytes_ stays
    // pristine for exportPatchedBinary() and patchLog_ stays empty.
    uint64_t relocCount = 0;
    for (const auto& sec : shdrs) {
        if (sec.type != SHT_RELA && sec.type != SHT_REL) continue;
        const bool isRela = sec.type == SHT_RELA;
        const uint64_t minEnt = isRela ? 24 : 16;
        const uint64_t ent = sec.entsize >= minEnt ? sec.entsize : minEnt;
        if (!rangeInside(sec.offset, sec.size, fsz)) continue;
        const uint64_t count = sec.size / ent;
        if (count > kMaxRelocEntries - relocCount) {
            return Result<BinaryImage>::failure(
                "ELF64 relocation table too large");
        }
        relocCount += count;

        // Linked symbol table + its string table (sec.link -> symtab,
        // symtab.link -> strtab), same convention as the symbol pass.
        const Elf64Shdr* symSec = nullptr;
        std::vector<uint8_t> strtab;
        uint64_t symEnt = 24;
        if (sec.link < shdrs.size()) {
            const auto& cand = shdrs[static_cast<size_t>(sec.link)];
            if ((cand.type == SHT_SYMTAB || cand.type == SHT_DYNSYM) &&
                cand.link < shdrs.size()) {
                const auto& strSec = shdrs[static_cast<size_t>(cand.link)];
                if (strSec.type != SHT_NOBITS &&
                    rangeInside(strSec.offset, strSec.size, fsz)) {
                    strtab.assign(
                        d.begin() + static_cast<size_t>(strSec.offset),
                        d.begin() +
                            static_cast<size_t>(strSec.offset + strSec.size));
                }
                symEnt = cand.entsize >= 24 ? cand.entsize : 24;
                if (rangeInside(cand.offset, cand.size, fsz))
                    symSec = &cand;
            }
        }
        const uint64_t symCount =
            symSec ? symSec->size / symEnt : 0;

        for (uint64_t i = 0; i < count; ++i) {
            const uint8_t* p = d.data() + sec.offset + i * ent;
            const uint64_t rOffset = read64(p);
            const uint64_t rInfo = read64(p + 8);
            int64_t addend = isRela
                ? static_cast<int64_t>(read64(p + 16)) : 0;
            // Elf64_Rela(r)_Info: sym = high 32 bits, type = low 32.
            const uint32_t symIdx = static_cast<uint32_t>(rInfo >> 32);
            const uint32_t rtype = static_cast<uint32_t>(rInfo);
            const RelocKind kind = relocKind(machine, rtype);

            if (!isRela && type != ET_REL && rtype != 0 &&
                !isCopyReloc(machine, rtype)) {
                const bool is64 = kind == RelocKind::Absolute64 ||
                                  kind == RelocKind::Relative ||
                                  kind == RelocKind::JumpSlot ||
                                  isPcRel64(machine, rtype);
                uint8_t raw[8] = {};
                const size_t aw = is64 ? 8u : 4u;
                if (readPendingSeg(pendingSegs, rOffset, raw, aw)) {
                    addend = is64
                        ? static_cast<int64_t>(read64(raw))
                        : static_cast<int64_t>(
                              static_cast<int32_t>(read32(raw)));
                }
            }

            RelocEntry re;
            re.offset = rOffset;
            re.kind = kind;
            re.addend = addend;

            bool haveSym = false;
            uint64_t symVal = 0;
            if (symSec && symIdx > 0 && symIdx < symCount) {
                const uint8_t* sp =
                    d.data() + symSec->offset + symIdx * symEnt;
                if (!strtab.empty())
                    re.symbol = cstring(strtab, read32(sp));
                // st_shndx != SHN_UNDEF marks a defined symbol whose
                // st_value is the link-time target (load bias 0).
                if (read16(sp + 6) != SHN_UNDEF) {
                    symVal = read64(sp + 8);
                    re.target = symVal;
                    haveSym = true;
                }
            }
            if (!haveSym && kind == RelocKind::Relative) {
                // B + A with zero load bias resolves to the addend.
                re.target = static_cast<uint64_t>(addend);
            }

            if (type != ET_REL && rtype != 0 && !isCopyReloc(machine, rtype)) {
                uint8_t buf[8] = {};
                if (kind == RelocKind::Relative) {
                    write64(buf, static_cast<uint64_t>(addend));
                    writePendingSeg(pendingSegs, rOffset, buf, 8);
                } else if (kind == RelocKind::JumpSlot && haveSym) {
                    write64(buf, symVal);
                    writePendingSeg(pendingSegs, rOffset, buf, 8);
                } else if (kind == RelocKind::Absolute64 && haveSym) {
                    write64(buf, symVal + static_cast<uint64_t>(addend));
                    writePendingSeg(pendingSegs, rOffset, buf, 8);
                } else if (kind == RelocKind::Absolute32 && haveSym) {
                    write32(buf, static_cast<uint32_t>(
                                     symVal + static_cast<uint64_t>(addend)));
                    writePendingSeg(pendingSegs, rOffset, buf, 4);
                } else if (isDirectPcRel32(machine, rtype) && haveSym) {
                    const uint64_t deltaU =
                        symVal + static_cast<uint64_t>(addend) - rOffset;
                    const int64_t delta = static_cast<int64_t>(deltaU);
                    if (delta >= std::numeric_limits<int32_t>::min() &&
                        delta <= std::numeric_limits<int32_t>::max()) {
                        write32(buf, static_cast<uint32_t>(
                                         static_cast<int32_t>(delta)));
                        writePendingSeg(pendingSegs, rOffset, buf, 4);
                    }
                } else if (isPcRel64(machine, rtype) && haveSym) {
                    write64(buf,
                            symVal + static_cast<uint64_t>(addend) - rOffset);
                    writePendingSeg(pendingSegs, rOffset, buf, 8);
                }
            }

            img.relocations.push_back(std::move(re));
        }
    }

    for (auto& ps : pendingSegs) {
        img.addSegment(ps.desc, std::move(ps.data));
    }

    return Result<BinaryImage>::success(std::move(img));
}

// Reads a whole file (same 4 GiB bound as loadElf64) for source-image
// retention on the ELF32 dispatch path of BinaryImage::load().
Result<std::vector<uint8_t>> readWholeFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Result<std::vector<uint8_t>>::failure(
            "cannot open '" + path + "'");
    }
    in.seekg(0, std::ios::end);
    const auto end = in.tellg();
    if (end <= 0 || end > 0xffffffffll) {
        return Result<std::vector<uint8_t>>::failure(
            "empty or oversized file");
    }
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> data(static_cast<size_t>(end));
    if (!in.read(reinterpret_cast<char*>(data.data()), end)) {
        return Result<std::vector<uint8_t>>::failure("failed to read file");
    }
    return Result<std::vector<uint8_t>>::success(std::move(data));
}

}  // namespace

// Raw bytes of a named section for the DWARF/metadata consumers:
// file-backed sections are sliced out of the retained source image at
// their recorded file offset (non-alloc .debug_* sections never enter a
// materialized segment); segment-backed sections fall back to view()
// when no source image was retained (hand-built images, .reproj).
// Returns nullopt for absent/empty/out-of-range sections.
std::optional<std::span<const uint8_t>> BinaryImage::sectionBytes(
    const std::string& name) const {
    for (const auto& s : sections) {
        if (s.name != name) continue;
        if (s.fileBacked && s.size != 0 && !sourceBytes_.empty() &&
            s.fileOffset <= sourceBytes_.size() &&
            s.size <= sourceBytes_.size() - s.fileOffset) {
            return std::span<const uint8_t>(
                sourceBytes_.data() + s.fileOffset,
                static_cast<size_t>(s.size));
        }
        if (auto bytes = view(s.addr, static_cast<size_t>(s.size)))
            return bytes;
        return std::nullopt;
    }
    return std::nullopt;
}

Result<BinaryImage> BinaryImage::loadElf64(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Result<BinaryImage>::failure("cannot open '" + path + "'");
    }
    in.seekg(0, std::ios::end);
    const auto end = in.tellg();
    if (end <= 0) {
        return Result<BinaryImage>::failure("empty or unreadable file");
    }
    // Same 4 GiB resident-file bound as ElfFile::load.
    if (end > 0xffffffffll) {
        return Result<BinaryImage>::failure("file too large");
    }
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> data(static_cast<size_t>(end));
    if (!in.read(reinterpret_cast<char*>(data.data()), end)) {
        return Result<BinaryImage>::failure("failed to read file");
    }
    // addSegment() allocates memsz bytes per segment; a hostile ELF64
    // could otherwise throw std::bad_alloc out of the loader.
    try {
        auto res = parseImage(data);
        if (res) {
            // Retain the pristine file bytes for patched-binary export
            // (ELF64 relocations are recorded, not applied, so `data`
            // is still the on-disk image).
            res->setSourceFormat("elf64");
            res->setSourceBytes(std::move(data));
        }
        return res;
    } catch (const std::bad_alloc&) {
        return Result<BinaryImage>::failure(
            "out of memory while loading ELF64 image");
    } catch (...) {
        return Result<BinaryImage>::failure(
            "internal error while parsing ELF64 image");
    }
}

Result<BinaryImage> BinaryImage::load(const std::string& path) {
    // Sniff EI_CLASS: 1 -> ELF32 via the existing ElfFile pipeline +
    // fromElf adapter, 2 -> the ELF64 loader. Non-ELF input is sniffed
    // for the text firmware formats (Phase 1 WS1): first non-whitespace
    // byte ':' -> Intel HEX, 'S' -> Motorola S-Record. Bare binary is
    // deliberately NOT auto-detected — its load base is unknowable — so
    // it fails with a pointer to the explicit raw loader.
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Result<BinaryImage>::failure("cannot open '" + path + "'");
    }
    uint8_t ident[6] = {};
    in.read(reinterpret_cast<char*>(ident), sizeof(ident));
    const bool isElf = in.gcount() >= 4 && ident[0] == 0x7f &&
                       ident[1] == 'E' && ident[2] == 'L' && ident[3] == 'F';
    if (isElf) {
        if (ident[4] == 2) return loadElf64(path);
        if (ident[4] == 1) {
            auto elf = ElfFile::load(path);
            if (!elf) {
                return Result<BinaryImage>::failure(elf.error);
            }
            BinaryImage img = BinaryImage::fromElf(*elf);
            img.setSourceFormat("elf32");
            // Retain PRISTINE file bytes for patched-binary export:
            // ElfFile::data_ is relocated in place during load(), so a
            // fresh read keeps the overlay base byte-identical to the
            // input file (only analyst patches are written back).
            if (auto bytes = readWholeFile(path)) {
                img.setSourceBytes(std::move(bytes.value));
            }
            return Result<BinaryImage>::success(std::move(img));
        }
        return Result<BinaryImage>::failure(
            "unsupported ELF class " + std::to_string(ident[4]) +
            " in '" + path + "'");
    }

    // PE/PE+ (Phase 1 WS1): 'MZ' DOS magic. Checked before the text-format
    // sniff — MZ is unambiguous, and a raw binary starting with those two
    // bytes is claimed here and fails PE validation (documented trade-off;
    // such input was already undetectable as raw anyway).
    if (in.gcount() >= 2 && ident[0] == 'M' && ident[1] == 'Z') {
        return loadPe(path);
    }

    // Mach-O (Phase 1 WS1): thin MH_MAGIC/MH_MAGIC_64 and byte-swapped
    // CIGAM variants, plus fat/universal FAT_MAGIC/FAT_CIGAM(+_64). All
    // eight magics are distinct 4-byte patterns checked before the
    // text-format sniff. 0xCAFEBABE collides with the Java .class magic
    // — we claim it as a fat Mach-O; a real .class file fails fat_arch
    // bounds validation and returns a clean error rather than a crash.
    if (in.gcount() >= 4) {
        const uint8_t m0 = ident[0], m1 = ident[1], m2 = ident[2],
                      m3 = ident[3];
        const bool isMachO =
            (m0 == 0xcf && m1 == 0xfa && m2 == 0xed && m3 == 0xfe) ||
            (m0 == 0xfe && m1 == 0xed && m2 == 0xfa && m3 == 0xcf) ||
            (m0 == 0xce && m1 == 0xfa && m2 == 0xed && m3 == 0xfe) ||
            (m0 == 0xfe && m1 == 0xed && m2 == 0xfa && m3 == 0xce) ||
            (m0 == 0xca && m1 == 0xfe && m2 == 0xba &&
             (m3 == 0xbe || m3 == 0xbf)) ||
            (m0 == 0xbe && m1 == 0xba && m2 == 0xfe && m3 == 0xca) ||
            (m0 == 0xbf && m1 == 0xba && m2 == 0xfe && m3 == 0xca);
        if (isMachO) return loadMachO(path);
    }

    // Static archives (Phase 1): "!<arch>\n" (GNU ar / COFF .lib) and
    // "!<thin>\n" (thin). Archive members are relocatable objects
    // (ET_REL / COFF .obj) that BinaryImage cannot represent, so the
    // dispatcher fails cleanly and points at ArchiveFile for member
    // enumeration/extraction (include/dc/archive.hpp).
    if (in.gcount() >= 6 && ident[0] == '!' && ident[1] == '<' &&
        (std::memcmp(ident + 2, "arch", 4) == 0 ||
         std::memcmp(ident + 2, "thin", 4) == 0)) {
        return Result<BinaryImage>::failure(
            "static archive in '" + path +
            "' (members are relocatable objects); use ArchiveFile::load "
            "to enumerate or extract members");
    }

    // Text-format sniff: scan the head of the file for the first
    // non-whitespace byte. 4 KiB is generous — records start on line 1
    // in every real producer.
    in.clear();
    in.seekg(0, std::ios::beg);
    char head[4096];
    in.read(head, sizeof(head));
    const std::streamsize headLen = in.gcount();
    char tag = 0;
    for (std::streamsize i = 0; i < headLen; ++i) {
        const char c = head[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
            c == '\v' || c == '\f') continue;
        tag = c;
        break;
    }
    if (tag == ':') return loadIntelHex(path);
    if (tag == 'S') return loadSRecord(path);
    return Result<BinaryImage>::failure(
        "unrecognized binary format in '" + path +
        "' (not ELF, PE, Intel HEX, or S-Record); for raw binaries call "
        "loadRawImage()/use --raw ADDR");
}

}  // namespace dc
