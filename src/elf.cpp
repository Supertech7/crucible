#include "dc/elf.hpp"

#include <algorithm>
#include <fstream>
#include <limits>
#include <unordered_map>
#include <utility>

namespace dc {
namespace {

constexpr uint32_t SHT_PROGBITS = 1;
constexpr uint32_t SHT_SYMTAB = 2;
constexpr uint32_t SHT_STRTAB = 3;
constexpr uint32_t SHT_RELA = 4;
constexpr uint32_t SHT_NOBITS = 8;
constexpr uint32_t SHT_REL = 9;
constexpr uint32_t SHT_DYNSYM = 11;
constexpr uint32_t SHF_ALLOC = 0x2;
constexpr uint32_t SHF_WRITE = 0x1;
constexpr uint32_t SHF_EXECINSTR = 0x4;
constexpr uint32_t PT_LOAD = 1;
constexpr uint16_t EM_RISCV = 243;
constexpr uint16_t SHN_UNDEF = 0;
constexpr uint16_t SHN_ABS = 0xfff1;
constexpr uint16_t SHN_COMMON = 0xfff2;
constexpr uint8_t STT_SECTION = 3;
// RISC-V dynamic relocation types (ELF psABI). Only word-sized data relocs
// that a decompiler can resolve statically are handled; instruction-field
// and TLS relocations never appear in .rela.dyn of a linked image.
constexpr uint32_t R_RISCV_32 = 1;           // word32: S + A
constexpr uint32_t R_RISCV_64 = 2;           // word64: S + A
constexpr uint32_t R_RISCV_RELATIVE = 3;     // wordclass: B + A
constexpr uint32_t R_RISCV_COPY = 4;         // skipped: copies from another object
constexpr uint32_t R_RISCV_JUMP_SLOT = 5;    // wordclass: S
constexpr uint32_t R_RISCV_32_PCREL = 57;    // word32: S + A - P

uint16_t read16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

uint32_t read32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

void write32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

std::string cstring(const std::vector<uint8_t>& table, uint32_t offset) {
    if (offset >= table.size()) return {};
    // A malformed string table can omit the NUL terminator; without a bound
    // every "name" would copy the entire remaining table (tens of GB across
    // a max-sized section/symbol table). Real ELF names are far smaller.
    constexpr size_t kMaxName = 4096;
    const size_t limit =
        std::min(table.size(), static_cast<size_t>(offset) + kMaxName);
    size_t end = offset;
    while (end < limit && table[end] != 0) ++end;
    if (end == limit) return {};  // unterminated within the cap
    return std::string(reinterpret_cast<const char*>(table.data() + offset), end - offset);
}

bool rangeInside(size_t offset, size_t length, size_t total) {
    return offset <= total && length <= total - offset;
}

}  // namespace

Result<ElfFile> ElfFile::load(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Result<ElfFile>::failure("cannot open '" + path + "'");
    }
    in.seekg(0, std::ios::end);
    const auto end = in.tellg();
    if (end <= 0) {
        return Result<ElfFile>::failure("empty or unreadable file");
    }
    in.seekg(0, std::ios::beg);

    ElfFile elf;
    elf.path_ = path;
    // Same bound as loadRaw: the whole image is resident, so a multi-GB
    // file would exhaust memory before parsing begins.
    if (end > 0xffffffffll) {
        return Result<ElfFile>::failure("file too large");
    }
    elf.data_.resize(static_cast<size_t>(end));
    if (!in.read(reinterpret_cast<char*>(elf.data_.data()), end)) {
        return Result<ElfFile>::failure("failed to read file");
    }

    const auto& d = elf.data_;
    if (d.size() < 52) {
        return Result<ElfFile>::failure("file is too small to be an ELF32 file");
    }
    if (d[0] != 0x7f || d[1] != 'E' || d[2] != 'L' || d[3] != 'F') {
        return Result<ElfFile>::failure("not an ELF file");
    }
    if (d[4] != 1) {
        return Result<ElfFile>::failure("only 32-bit ELF files are supported");
    }
    if (d[5] != 1) {
        return Result<ElfFile>::failure("only little-endian ELF files are supported");
    }
    if (read16(d.data() + 18) != EM_RISCV) {
        return Result<ElfFile>::failure("not a RISC-V ELF file (e_machine != EM_RISCV)");
    }

    elf.type_ = read16(d.data() + 16);
    // ET_REL (1) is accepted: relocatable objects get synthetic section
    // addresses below so symbols/relocations resolve in one flat space.
    if (elf.type_ != 1 && elf.type_ != 2 && elf.type_ != 3) {
        return Result<ElfFile>::failure("unsupported ELF type " + std::to_string(elf.type_) + " (expected ET_REL, ET_EXEC or ET_DYN)");
    }
    elf.entry_ = read32(d.data() + 24);
    const uint32_t phoff = read32(d.data() + 28);
    const uint32_t shoff = read32(d.data() + 32);
    const uint16_t phentsize = read16(d.data() + 42);
    const uint16_t phnum = read16(d.data() + 44);
    const uint16_t shentsize = read16(d.data() + 46);
    const uint16_t shnum = read16(d.data() + 48);
    const uint16_t shstrndx = read16(d.data() + 50);

    std::optional<Addr> loadBase;
    if (phnum > 0) {
        if (phentsize < 32 || !rangeInside(phoff, static_cast<size_t>(phentsize) * phnum, d.size())) {
            return Result<ElfFile>::failure("malformed program header table");
        }
        for (uint16_t i = 0; i < phnum; ++i) {
            const uint8_t* p = d.data() + phoff + static_cast<size_t>(i) * phentsize;
            ElfSegment seg;
            seg.type = read32(p);
            seg.offset = read32(p + 4);
            seg.vaddr = read32(p + 8);
            seg.filesz = read32(p + 16);
            seg.memsz = read32(p + 20);
            seg.flags = read32(p + 24);
            if (seg.type == PT_LOAD) {
                if (!loadBase || seg.vaddr < *loadBase) loadBase = seg.vaddr;
            }
            elf.segments_.push_back(seg);
        }
    }
    elf.imageBase_ = loadBase.value_or(0);

    if (shnum == 0) {
        // e_shnum == 0 means either a section-header-less (fully stripped)
        // image or extended section numbering (real count in sh_size of
        // section 0); both are unsupported.
        return Result<ElfFile>::failure("ELF file has no usable section headers (stripped or extended-numbering images are not supported)");
    }
    if (shentsize < 40 || !rangeInside(shoff, static_cast<size_t>(shentsize) * shnum, d.size())) {
        return Result<ElfFile>::failure("malformed section header table");
    }

    elf.sections_.reserve(shnum);
    for (uint16_t i = 0; i < shnum; ++i) {
        const uint8_t* p = d.data() + shoff + static_cast<size_t>(i) * shentsize;
        ElfSection s;
        s.type = read32(p + 4);
        s.flags = read32(p + 8);
        s.addr = read32(p + 12);
        s.offset = read32(p + 16);
        s.size = read32(p + 20);
        s.link = read32(p + 24);
        // Elf32_Shdr.sh_info (offset 28): for SHT_REL/SHT_RELA this is the
        // index of the section the relocations apply to — needed for ET_REL,
        // where r_offset is a section-relative offset, not a virtual address.
        elf.sectionInfo_.push_back(read32(p + 28));
        s.entsize = read32(p + 36);
        elf.sections_.push_back(s);
    }

    std::vector<uint8_t> shstrtab;
    if (shstrndx < elf.sections_.size()) {
        const auto& s = elf.sections_[shstrndx];
        if (s.type != SHT_NOBITS && rangeInside(s.offset, s.size, d.size())) {
            shstrtab.assign(d.begin() + s.offset, d.begin() + s.offset + s.size);
        }
    }
    for (size_t i = 0; i < elf.sections_.size(); ++i) {
        auto& s = elf.sections_[i];
        const uint8_t* p = d.data() + shoff + i * shentsize;
        s.name = cstring(shstrtab, read32(p));
    }

    // ET_REL synthetic address layout: relocatable sections carry
    // sh_addr == 0 and both symbol st_value and relocation r_offset are
    // section-relative offsets, so they cannot address anything until a
    // layout is invented. Assign every SHF_ALLOC SHT_PROGBITS/SHT_NOBITS
    // section a synthetic virtual address by laying them out
    // consecutively in section-header order starting at base 0x1000,
    // each 4-byte aligned (alignment is cosmetic — no page granularity
    // is implied). The base is deliberately nonzero: addr 0 is the
    // invalid/empty sentinel across the pipeline (buildResig,
    // buildSignatures, viewTargets all skip addr==0 targets), so a
    // function at offset 0 of the first section must not land on it.
    // Non-alloc and other-type sections keep sh_addr (0).
    // Everything downstream — view(), isExecutableAddress(),
    // sectionEnd(), symbol rebasing, and the relocation pass — then
    // works on this flat address space unchanged.
    if (elf.type_ == 1) {  // ET_REL
        Addr next = 0x1000;
        for (auto& s : elf.sections_) {
            if (!(s.flags & SHF_ALLOC) ||
                (s.type != SHT_PROGBITS && s.type != SHT_NOBITS)) continue;
            next = (next + 3) & ~Addr{3};
            s.addr = next;
            next += s.size;
        }
    }

    std::unordered_map<Addr, bool> seen;
    std::unordered_map<Addr, bool> seenObj;
    for (const auto& section : elf.sections_) {
        if (section.type != SHT_SYMTAB && section.type != SHT_DYNSYM) continue;
        if (section.link >= elf.sections_.size()) continue;
        const auto& strtabSection = elf.sections_[section.link];
        if (strtabSection.type == SHT_NOBITS || !rangeInside(strtabSection.offset, strtabSection.size, d.size())) continue;
        std::vector<uint8_t> strtab(d.begin() + strtabSection.offset, d.begin() + strtabSection.offset + strtabSection.size);

        const uint32_t entsize = section.entsize ? section.entsize : 16;
        if (entsize < 16 || !rangeInside(section.offset, section.size, d.size())) continue;
        const uint32_t count = static_cast<uint32_t>(section.size / entsize);
        for (uint32_t i = 0; i < count; ++i) {
            const uint8_t* p = d.data() + section.offset + static_cast<size_t>(i) * entsize;
            ElfSymbol sym;
            sym.name = cstring(strtab, read32(p));
            sym.value = read32(p + 4);
            sym.size = read32(p + 8);
            sym.info = p[12];
            sym.other = p[13];
            sym.shndx = read16(p + 14);

            // ET_REL: st_value is an offset into the symbol's section;
            // rebase it onto the section's synthetic address so
            // symbols_/objects_ carry flat virtual addresses like
            // ET_EXEC/ET_DYN symbols do. SHN_UNDEF (0) and absolute/
            // common indices (which exceed the section count in any
            // sane image) keep the raw value.
            if (elf.type_ == 1 && sym.shndx != SHN_UNDEF &&
                sym.shndx < elf.sections_.size()) {
                sym.value += elf.sections_[sym.shndx].addr;
            }

            const uint8_t type = sym.info & 0x0f;
            if (type == 1) {  // STT_OBJECT: named data for absolute accesses
                if (sym.name.empty() || sym.shndx == 0 ||
                    sym.shndx >= elf.sections_.size()) continue;
                const auto& dataSec = elf.sections_[sym.shndx];
                if (!(dataSec.flags & SHF_ALLOC) || (dataSec.flags & SHF_EXECINSTR)) continue;
                if (seenObj.count(sym.value)) continue;
                seenObj[sym.value] = true;
                elf.objects_.push_back(sym);
                continue;
            }
            if (type != 2) continue;  // STT_FUNC
            // Only EXEC/DYN images treat a zero symbol value as
            // unusable; ET_REL symbols are rebased onto the nonzero
            // synthetic layout anyway, but keep the relaxation so a
            // pathological all-zero layout can't drop functions.
            if ((sym.value == 0 && elf.type_ != 1) || sym.shndx == 0 ||
                sym.shndx >= elf.sections_.size()) continue;
            const auto& target = elf.sections_[sym.shndx];
            if (!(target.flags & SHF_EXECINSTR) && target.name.rfind(".text", 0) != 0) continue;

            if (sym.name.empty()) sym.name = "sub_" + std::to_string(sym.value);
            if (seen.count(sym.value)) continue;
            seen[sym.value] = true;
            elf.symbols_.push_back(std::move(sym));
        }
    }

    std::sort(elf.symbols_.begin(), elf.symbols_.end(), [](const ElfSymbol& a, const ElfSymbol& b) {
        if (a.value != b.value) return a.value < b.value;
        return a.size > b.size;
    });
    std::sort(elf.objects_.begin(), elf.objects_.end(), [](const ElfSymbol& a, const ElfSymbol& b) {
        return a.value < b.value;
    });

    // Apply dynamic relocations before scanning strings / folding data:
    // consumers read through view(), which serves data_ verbatim, so the
    // relocated bytes become visible everywhere for free.
    elf.applyRelocations();

    // Defined-string recovery: printable NUL-terminated runs in allocated,
    // read-only, file-backed sections that no named object already covers.
    // Jump tables and other binary blobs fail the printable test naturally.
    const auto isStrChar = [](uint8_t c) {
        return c == '\n' || c == '\t' || c == '\r' ||
               (c >= 0x20 && c <= 0x7e);
    };
    const auto overlapsObject = [&elf](Addr addr, uint32_t len) {
        const uint64_t end = addr + len;
        for (const auto& o : elf.objects_) {
            if (o.size == 0) continue;
            if (addr < static_cast<uint64_t>(o.value) + o.size && end > o.value) return true;
        }
        return false;
    };
    constexpr size_t kMaxStrings = 512;
    constexpr size_t kMaxStringLen = 512;
    for (const auto& s : elf.sections_) {
        if (elf.strings_.size() >= kMaxStrings) break;
        if (!(s.flags & SHF_ALLOC) || (s.flags & (SHF_WRITE | SHF_EXECINSTR)) ||
            s.type == SHT_NOBITS) continue;
        auto bytes = elf.view(s.addr, s.size);
        if (!bytes) continue;
        size_t i = 0;
        while (i + 4 <= bytes->size() && elf.strings_.size() < kMaxStrings) {
            if (!isStrChar((*bytes)[i])) { ++i; continue; }
            size_t j = i;
            while (j < bytes->size() && isStrChar((*bytes)[j])) ++j;
            const size_t len = j - i;
            if (len >= 4 && len <= kMaxStringLen && j < bytes->size() &&
                (*bytes)[j] == 0) {
                // RV32 wrap: s.addr + i was uint32_t arithmetic before the
                // Addr migration; keep the same 32-bit wrap for crafted
                // section addr/size pairs that overflow the address space.
                const Addr addr = maskAddr(s.addr + static_cast<Addr>(i),
                                           rv32Arch().addrBits);
                if (!overlapsObject(addr, static_cast<uint32_t>(len + 1))) {
                    elf.strings_.push_back({addr,
                        std::string(reinterpret_cast<const char*>(bytes->data() + i), len)});
                }
                i = j + 1;
            } else {
                i = j > i ? j : i + 1;
            }
        }
    }
    std::sort(elf.strings_.begin(), elf.strings_.end(),
              [](const ElfString& a, const ElfString& b) { return a.addr < b.addr; });

    return Result<ElfFile>::success(std::move(elf));
}

std::vector<const ElfSymbol*> ElfFile::functions() const {
    std::vector<const ElfSymbol*> result;
    result.reserve(symbols_.size());
    for (const auto& s : symbols_) result.push_back(&s);
    return result;
}

const ElfSymbol* ElfFile::functionAt(Addr addr) const {
    for (const auto& s : symbols_) {
        if (s.value == addr) return &s;
    }
    for (const auto& s : symbols_) {
        if (s.size != 0 && addr > s.value && static_cast<uint64_t>(addr) < static_cast<uint64_t>(s.value) + s.size) return &s;
    }
    for (const auto& s : discovered_) {
        if (s.value == addr) return &s;
    }
    for (const auto& s : discovered_) {
        if (s.size != 0 && addr > s.value && static_cast<uint64_t>(addr) < static_cast<uint64_t>(s.value) + s.size) return &s;
    }
    return nullptr;
}

const ElfSymbol* ElfFile::objectAt(Addr addr) const {
    for (const auto& s : objects_) {
        if (s.value == addr) return &s;
    }
    for (const auto& s : objects_) {
        if (s.size != 0 && addr > s.value && static_cast<uint64_t>(addr) < static_cast<uint64_t>(s.value) + s.size) return &s;
    }
    return nullptr;
}

const ElfString* ElfFile::stringAt(Addr addr) const {
    auto it = std::lower_bound(strings_.begin(), strings_.end(), addr,
        [](const ElfString& s, Addr a) { return s.addr < a; });
    if (it != strings_.end() && it->addr == addr) return &*it;
    // Interior reference: an address inside a recorded string still
    // identifies that string (e.g. a pointer into the middle of a literal).
    if (it != strings_.begin()) {
        const ElfString& prev = *(it - 1);
        const uint64_t end = static_cast<uint64_t>(prev.addr) + prev.text.size();
        if (addr >= prev.addr && addr < end) return &prev;
    }
    return nullptr;
}

namespace {

template <typename Sym>
bool renameIn(std::vector<Sym>& syms, const std::string& match,
              const std::string& newName) {
    bool found = false;
    for (auto& s : syms) {
        if (s.name == match) {
            s.name = newName;
            found = true;
        }
    }
    return found;
}

bool renameAtIn(std::vector<ElfSymbol>& syms, Addr addr,
                const std::string& newName) {
    bool found = false;
    for (auto& s : syms) {
        if (s.value == addr) {
            s.name = newName;
            found = true;
        }
    }
    return found;
}

}  // namespace

bool ElfFile::renameSymbol(const std::string& name, const std::string& newName) {
    bool found = renameIn(symbols_, name, newName) |
                 renameIn(objects_, name, newName) |
                 renameIn(discovered_, name, newName) |
                 renameIn(externals_, name, newName);
    return found;
}

bool ElfFile::renameSymbolAt(Addr addr, const std::string& newName) {
    bool found = renameAtIn(symbols_, addr, newName) |
                 renameAtIn(objects_, addr, newName) |
                 renameAtIn(discovered_, addr, newName);
    return found;
}

bool ElfFile::renameExternal(const std::string& name,
                             const std::string& newName) {
    bool found = false;
    for (auto& e : externals_) {
        if (e.name == name) {
            e.name = newName;
            found = true;
        }
    }
    return found;
}

uint64_t ElfFile::fingerprint() const {
    uint64_t h = 14695981039346656037ull;  // FNV-1a 64
    const auto mix64 = [&h](uint64_t v) {
        for (int i = 0; i < 8; ++i) {
            h ^= static_cast<uint8_t>(v >> (8 * i));
            h *= 1099511628211ull;
        }
    };
    const auto mixBytes = [&h](const uint8_t* p, size_t n) {
        for (size_t i = 0; i < n; ++i) {
            h ^= p[i];
            h *= 1099511628211ull;
        }
    };
    mix64(data_.size());
    mix64(entry_);
    mix64(type_);
    mix64(imageBase_);
    for (const auto& g : segments_) {
        mix64(g.type);
        mix64(g.offset);
        mix64(g.vaddr);
        mix64(g.filesz);
        mix64(g.memsz);
        mix64(g.flags);
    }
    for (const auto& s : sections_) {
        mixBytes(reinterpret_cast<const uint8_t*>(s.name.data()), s.name.size());
        mix64(s.type);
        mix64(s.flags);
        mix64(s.addr);
        mix64(s.offset);
        mix64(s.size);
        mix64(s.link);
        mix64(s.entsize);
    }
    // Content sample: the head of every allocated section (bounded per
    // section and in total), so a rebuilt binary that changes only .rodata,
    // .data, or .text past the first bytes still produces a different
    // fingerprint. Sections beyond the cap contribute their size only —
    // this is a sanity check for "a different binary was loaded", not a
    // cryptographic content hash.
    size_t budget = 65536;
    for (const auto& s : sections_) {
        if (s.type == SHT_NOBITS || !(s.flags & SHF_ALLOC) || s.size == 0)
            continue;
        const size_t n = std::min<size_t>({s.size, 2048, budget});
        if (n > 0) {
            if (auto bytes = view(s.addr, n)) mixBytes(bytes->data(), bytes->size());
            budget -= n;
        }
    }
    return h;
}

Result<ElfFile> ElfFile::loadRaw(const std::string& path, Addr base) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Result<ElfFile>::failure("cannot open '" + path + "'");
    }
    in.seekg(0, std::ios::end);
    const auto end = in.tellg();
    if (end <= 0) {
        return Result<ElfFile>::failure("empty or unreadable file");
    }
    // Reject oversized inputs before allocating/reading them, and keep the
    // fabricated section inside the 32-bit address space: sectionEnd() and
    // the discovery sweep compute addr+size in uint32_t and would wrap.
    if (static_cast<uint64_t>(end) > 0xffffffffull) {
        return Result<ElfFile>::failure("raw input exceeds 4 GiB");
    }
    if (static_cast<uint64_t>(base) + static_cast<uint64_t>(end) >
        0xffffffffull) {
        return Result<ElfFile>::failure("raw base + size exceeds the 32-bit address space");
    }
    in.seekg(0, std::ios::beg);
    ElfFile elf;
    elf.path_ = path;
    elf.data_.resize(static_cast<size_t>(end));
    if (!in.read(reinterpret_cast<char*>(elf.data_.data()), end)) {
        return Result<ElfFile>::failure("failed to read file");
    }
    ElfSection text;
    text.name = ".text";
    text.type = 1;  // SHT_PROGBITS
    text.flags = SHF_ALLOC | SHF_EXECINSTR;
    text.addr = base;
    text.offset = 0;
    text.size = static_cast<Addr>(elf.data_.size());
    elf.sections_.push_back(text);
    elf.imageBase_ = base;
    elf.entry_ = base;
    elf.type_ = 2;  // ET_EXEC
    return Result<ElfFile>::success(std::move(elf));
}

std::optional<std::span<const uint8_t>> ElfFile::sectionBytes(const std::string& name) const {
    for (const auto& s : sections_) {
        if (s.name != name || s.type == SHT_NOBITS) continue;
        if (!rangeInside(s.offset, s.size, data_.size())) return std::nullopt;
        return std::span<const uint8_t>(data_.data() + s.offset, s.size);
    }
    return std::nullopt;
}

std::optional<std::span<const uint8_t>> ElfFile::sectionImage(const ElfSection& s) const {
    if (s.type == SHT_NOBITS || !(s.flags & SHF_ALLOC) || s.size == 0)
        return std::nullopt;
    if (!rangeInside(s.offset, s.size, data_.size())) return std::nullopt;
    return std::span<const uint8_t>(data_.data() + s.offset, s.size);
}

std::optional<std::span<const uint8_t>> ElfFile::view(Addr addr, size_t length) const {
    if (length == 0) return std::span<const uint8_t>{};
    const uint64_t begin = addr;
    if (length > std::numeric_limits<uint64_t>::max() - begin)
        return std::nullopt;
    const uint64_t end = begin + length;

    for (const auto& s : sections_) {
        // Only allocated sections may satisfy address lookups: a crafted
        // non-alloc section could otherwise shadow .text/.rodata bytes.
        if (s.type == SHT_NOBITS || !(s.flags & SHF_ALLOC)) continue;
        const uint64_t sbegin = s.addr;
        const uint64_t send = sbegin + s.size;
        if (begin >= sbegin && end <= send) {
            const size_t offset = s.offset + static_cast<size_t>(begin - sbegin);
            // A matching section with an out-of-file range does not end the
            // search: a later overlapping section or PT_LOAD may still back
            // these bytes.
            if (rangeInside(offset, length, data_.size()))
                return std::span<const uint8_t>(data_.data() + offset, length);
        }
    }

    for (const auto& s : segments_) {
        if (s.type != PT_LOAD) continue;
        const uint64_t sbegin = s.vaddr;
        const uint64_t send = sbegin + s.filesz;
        if (begin >= sbegin && end <= send) {
            const size_t offset = s.offset + static_cast<size_t>(begin - sbegin);
            if (rangeInside(offset, length, data_.size()))
                return std::span<const uint8_t>(data_.data() + offset, length);
        }
    }
    return std::nullopt;
}

bool ElfFile::isReadOnlyData(Addr addr, size_t length) const {
    const uint64_t begin = addr;
    if (length > std::numeric_limits<uint64_t>::max() - begin) return false;
    const uint64_t end = begin + length;
    bool covered = false;
    for (const auto& s : sections_) {
        if (s.type == SHT_NOBITS || !(s.flags & SHF_ALLOC)) continue;
        if (!(begin >= s.addr && end <= static_cast<uint64_t>(s.addr) + s.size))
            continue;
        // Any writable or executable section covering the range makes the
        // bytes mutable or code — overlapping sections must not let a
        // read-only twin fold them as constants.
        if (s.flags & (SHF_WRITE | SHF_EXECINSTR)) return false;
        // The backing bytes must actually exist in the file image.
        const size_t off = s.offset + static_cast<size_t>(begin - s.addr);
        if (!rangeInside(off, length, data_.size())) continue;
        covered = true;
    }
    return covered;
}

std::optional<uint32_t> ElfFile::readU32(Addr addr) const {
    auto bytes = view(addr, 4);
    if (!bytes) return std::nullopt;
    return read32(bytes->data());
}

std::optional<uint16_t> ElfFile::readU16(Addr addr) const {
    auto bytes = view(addr, 2);
    if (!bytes) return std::nullopt;
    return read16(bytes->data());
}

bool ElfFile::isExecutableAddress(Addr addr) const {
    // Prefer an executable section when allocated sections overlap in
    // address space (crafted ELFs): a non-exec section listed first must
    // not shadow .text and report code addresses as non-executable.
    for (int pass = 0; pass < 2; ++pass) {
        for (const auto& s : sections_) {
            if (!(s.flags & SHF_ALLOC)) continue;
            if (pass == 0 && !(s.flags & SHF_EXECINSTR)) continue;
            if (static_cast<uint64_t>(addr) >= s.addr &&
                static_cast<uint64_t>(addr) <
                    static_cast<uint64_t>(s.addr) + s.size)
                return pass == 0;
        }
    }
    return false;
}

Addr ElfFile::sectionEnd(Addr addr) const {
    // Same overlap preference as isExecutableAddress: an exec section
    // containing the address wins over a non-exec section listed first.
    for (int pass = 0; pass < 2; ++pass) {
        for (const auto& s : sections_) {
            if (!(s.flags & SHF_ALLOC)) continue;
            if (pass == 0 && !(s.flags & SHF_EXECINSTR)) continue;
            if (static_cast<uint64_t>(addr) >= s.addr &&
                static_cast<uint64_t>(addr) <
                    static_cast<uint64_t>(s.addr) + s.size) {
                // u64 math + saturate at the ELF32 address-space top:
                // addr+size can exceed 4 GiB on a crafted section header;
                // clamping keeps the section extent bounded for function
                // decode (ELF32 images never address above 4 GiB).
                const uint64_t end = static_cast<uint64_t>(s.addr) + s.size;
                return end > 0xffffffffull ? Addr{0xffffffffull} : end;
            }
        }
    }
    return 0;
}

void ElfFile::applyRelocations() {
    // Canonical load model: the decompiler addresses everything in the ELF's
    // own link-time virtual address space (section.addr, st_value, view()).
    // That is equivalent to a zero load bias, so R_RISCV_RELATIVE stores its
    // addend verbatim — dynamic-linker addends are already absolute
    // link-time virtual addresses. For a typical PIE/shared object
    // imageBase_ is 0 anyway, making this choice invisible.
    constexpr uint32_t kLoadBias = 0;

    // Maps a virtual address + width to a writable file offset inside data_,
    // using the same lookup order as view(): allocated sections first, then
    // PT_LOAD segments. Returns false when the range is not file-backed.
    const auto fileOffsetOf = [this](Addr addr, uint32_t width,
                                     size_t& out) -> bool {
        const uint64_t begin = addr;
        const uint64_t end = begin + width;
        for (const auto& s : sections_) {
            if (s.type == SHT_NOBITS || !(s.flags & SHF_ALLOC)) continue;
            if (begin >= s.addr && end <= static_cast<uint64_t>(s.addr) + s.size) {
                const size_t off = s.offset + static_cast<size_t>(begin - s.addr);
                if (rangeInside(off, width, data_.size())) {
                    out = off;
                    return true;
                }
            }
        }
        for (const auto& s : segments_) {
            if (s.type != PT_LOAD) continue;
            if (begin >= s.vaddr && end <= static_cast<uint64_t>(s.vaddr) + s.filesz) {
                const size_t off = s.offset + static_cast<size_t>(begin - s.vaddr);
                if (rangeInside(off, width, data_.size())) {
                    out = off;
                    return true;
                }
            }
        }
        return false;
    };

    // Parses one Elf32_Sym out of a symbol table section. Returns false when
    // the index is out of range or the entry is not fully file-backed.
    const auto readSym = [this](const ElfSection& symSec, const std::vector<uint8_t>& strtab,
                                uint32_t index, ElfSymbol& sym) -> bool {
        const uint32_t entsize = symSec.entsize >= 16 ? symSec.entsize : 16;
        if (index == 0 || symSec.type == SHT_NOBITS ||
            index >= symSec.size / entsize ||
            !rangeInside(symSec.offset, symSec.size, data_.size())) return false;
        const uint64_t off = static_cast<uint64_t>(symSec.offset) +
                             static_cast<uint64_t>(index) * entsize;
        if (off + 16 > static_cast<uint64_t>(data_.size())) return false;
        const uint8_t* p = data_.data() + off;
        sym.name = cstring(strtab, read32(p));
        sym.value = read32(p + 4);
        sym.size = read32(p + 8);
        sym.info = p[12];
        sym.other = p[13];
        sym.shndx = read16(p + 14);
        return true;
    };

    // Resolves the "S" operand of a relocation: the link-time virtual
    // address a symbol denotes. Undefined symbols resolve to 0; section
    // symbols (STT_SECTION) resolve to their section's address.
    const auto symbolValue = [this](const ElfSymbol& sym) -> Addr {
        if (sym.shndx == SHN_UNDEF) return 0;
        if (sym.shndx == SHN_ABS || sym.shndx == SHN_COMMON) return sym.value;
        if (sym.shndx < sections_.size()) {
            if ((sym.info & 0x0f) == STT_SECTION) return sections_[sym.shndx].addr;
            // ET_REL st_value is section-relative; sections already carry
            // synthetic addresses, so rebase S the same way the symbol
            // table pass did for symbols_/objects_.
            if (type_ == 1) return sections_[sym.shndx].addr + sym.value;
        }
        return sym.value;
    };

    for (size_t secIndex = 0; secIndex < sections_.size(); ++secIndex) {
        const auto& sec = sections_[secIndex];
        if (sec.type != SHT_RELA && sec.type != SHT_REL) continue;
        const bool isRela = sec.type == SHT_RELA;
        const uint32_t minEntsize = isRela ? 12 : 8;
        uint32_t entsize = sec.entsize >= minEntsize ? sec.entsize : minEntsize;
        // RELA entries are only well-formed at entsize 12 (nonstandard
        // 32-bit addend) or 16 (standard 64-bit addend); 13-15 would
        // stride mid-field and misparse every subsequent entry. REL
        // entries are fixed at 8 (r_offset + r_info); anything else
        // strides mid-entry the same way.
        if (isRela ? (entsize != 12 && entsize != 16) : entsize != 8)
            continue;
        if (sec.link >= sections_.size() ||
            !rangeInside(sec.offset, sec.size, data_.size())) continue;
        const ElfSection& symSec = sections_[sec.link];
        if (symSec.type != SHT_SYMTAB && symSec.type != SHT_DYNSYM) continue;

        std::vector<uint8_t> strtab;
        if (symSec.link < sections_.size()) {
            const auto& strSec = sections_[symSec.link];
            if (strSec.type != SHT_NOBITS &&
                rangeInside(strSec.offset, strSec.size, data_.size())) {
                strtab.assign(data_.begin() + strSec.offset,
                              data_.begin() + strSec.offset + strSec.size);
            }
        }

        // ET_REL: r_offset is a section-relative offset into the section
        // named by this relocation section's sh_info, not a virtual
        // address. relocBase is that section's synthetic address (0 for
        // EXEC/DYN, where r_offset already is a virtual address), so
        // rAddr below is always the flat patch address.
        Addr relocBase = 0;
        if (type_ == 1) {
            if (secIndex >= sectionInfo_.size()) continue;
            const uint32_t targetIdx = sectionInfo_[secIndex];
            if (targetIdx >= sections_.size()) continue;
            relocBase = sections_[targetIdx].addr;
        }

        const uint32_t count = static_cast<uint32_t>(sec.size / entsize);
        for (uint32_t i = 0; i < count; ++i) {
            const size_t entOff = sec.offset + static_cast<size_t>(i) * entsize;
            const uint8_t* p = data_.data() + entOff;
            const uint32_t rOffset = read32(p);
            const Addr rAddr = relocBase + static_cast<Addr>(rOffset);
            const uint32_t rInfo = read32(p + 4);
            // Elf32_Rel(a).r_info packs the symbol index in the high 24 bits
            // and the type in the low 8 (ELF32_R_SYM / ELF32_R_TYPE).
            const uint32_t type = rInfo & 0xffu;
            const uint32_t symIndex = rInfo >> 8;
            if (type == 0) continue;  // R_RISCV_NONE

            // REL entries carry no addend: the in-place value is the addend.
            // RELA addends are signed; sign-extend so 64-bit results
            // (R_RISCV_64) and negative addends stay correct.
            int64_t addend = 0;
            if (isRela) {
                // Elf32_Rela.r_addend is a signed 64-bit field; standard
                // entsize is 16. Some producers emit 12-byte entries with a
                // 32-bit addend — read the width the entry actually has.
                if (entsize >= 16) {
                    const uint64_t u =
                        static_cast<uint64_t>(read32(p + 8)) |
                        (static_cast<uint64_t>(read32(p + 12)) << 32);
                    addend = static_cast<int64_t>(u);
                } else {
                    addend = static_cast<int32_t>(read32(p + 8));
                }
            } else {
                // REL addend is the in-place value, as wide as the
                // relocation itself: 8 bytes for R_RISCV_64, else 4.
                const uint32_t aw = (type == R_RISCV_64) ? 8u : 4u;
                size_t curOff = 0;
                if (fileOffsetOf(rAddr, aw, curOff)) {
                    if (aw == 8) {
                        const uint64_t u =
                            static_cast<uint64_t>(
                                read32(data_.data() + curOff)) |
                            (static_cast<uint64_t>(
                                 read32(data_.data() + curOff + 4))
                             << 32);
                        addend = static_cast<int64_t>(u);
                    } else {
                        addend = static_cast<int32_t>(
                            read32(data_.data() + curOff));
                    }
                }
            }

            // Read the referenced symbol once: its value feeds the "S"
            // operand, and SHN_UNDEF entries are recorded as externals so
            // the emitter can name GOT/data slots and PLT targets.
            Addr sym = 0;
            ElfSymbol relocSym;
            bool undefSym = false;
            if (type != R_RISCV_RELATIVE &&
                readSym(symSec, strtab, symIndex, relocSym)) {
                sym = symbolValue(relocSym);
                undefSym = relocSym.shndx == SHN_UNDEF && !relocSym.name.empty();
            }

            uint64_t value = 0;
            uint32_t width = 0;
            switch (type) {
                case R_RISCV_32:
                    value = static_cast<uint64_t>(sym) + static_cast<uint64_t>(addend);
                    width = 4;
                    break;
                case R_RISCV_64:
                    value = static_cast<uint64_t>(sym) + static_cast<uint64_t>(addend);
                    width = 8;
                    break;
                case R_RISCV_RELATIVE:
                    value = static_cast<uint64_t>(kLoadBias) + static_cast<uint64_t>(addend);
                    width = 4;
                    break;
                case R_RISCV_JUMP_SLOT:
                    value = sym;
                    width = 4;
                    break;
                case R_RISCV_32_PCREL:
                    value = static_cast<uint64_t>(sym) + static_cast<uint64_t>(addend) -
                            rAddr;
                    width = 4;
                    break;
                default:
                    continue;  // COPY, TLS, instruction-field relocs: unhandled
            }

            size_t targetOff = 0;
            if (!fileOffsetOf(rAddr, width, targetOff)) continue;
            if (undefSym) {
                // Applied relocation against an undefined symbol: remember
                // name + slot so the emitter can render `extern` decls and
                // resolve references through externAt()/pltExternAt().
                uint32_t extIdx = static_cast<uint32_t>(externals_.size());
                for (uint32_t ei = 0; ei < externals_.size(); ++ei) {
                    if (externals_[ei].name == relocSym.name) {
                        extIdx = ei;
                        break;
                    }
                }
                if (extIdx == externals_.size()) {
                    externals_.push_back(
                        {relocSym.name,
                         (relocSym.info & 0x0f) == 2 || type == R_RISCV_JUMP_SLOT});
                } else if (((relocSym.info & 0x0f) == 2 ||
                            type == R_RISCV_JUMP_SLOT) &&
                           !externals_[extIdx].function) {
                    // A later reloc may reveal the same name is a function.
                    externals_[extIdx].function = true;
                }
                // Only absolute-address relocations (32/64/JUMP_SLOT) store
                // the symbol address itself; 32_PCREL stores S+A-P, an
                // offset that must not resolve through externAt(). JUMP_SLOT
                // has no meaningful addend (S only) — record 0 so a crafted
                // nonzero addend cannot corrupt externCalleeSym lookups.
                // Assignment (not emplace) keeps the LAST reloc for a slot,
                // matching the later data_ write.
                if (type == R_RISCV_32 || type == R_RISCV_64 ||
                    type == R_RISCV_JUMP_SLOT) {
                    externSlots_[rAddr] = std::make_pair(
                        extIdx,
                        type == R_RISCV_JUMP_SLOT
                            ? 0
                            : static_cast<int32_t>(addend));
                }
            }
            if (width == 8) {
                write32(data_.data() + targetOff, static_cast<uint32_t>(value));
                write32(data_.data() + targetOff + 4, static_cast<uint32_t>(value >> 32));
            } else {
                write32(data_.data() + targetOff, static_cast<uint32_t>(value));
            }
        }
    }

    // PLT stubs: RV32 .plt/.plt.sec entries have the shape
    //   auipc rd, hi20 ; lw rd2, lo12(rd) ; jr rd2        (jalr x0, rd2, 0)
    // computing the address of a GOT slot. When that slot was tied to an
    // undefined symbol above, record stub pc -> extern so direct
    // `jal`/`jalr` targets print the symbol name. The `jr` terminator
    // requirement keeps ordinary `auipc`+`lw` GOT-address sequences inside
    // real functions from being mistaken for stubs.
    if (!externSlots_.empty()) {
        for (const auto& sec : sections_) {
            if (sec.type == SHT_NOBITS || !(sec.flags & SHF_ALLOC) ||
                !(sec.flags & SHF_EXECINSTR)) continue;
            auto bytes = view(sec.addr, sec.size);
            if (!bytes || bytes->size() < 12) continue;
            // Stride by 2, not 4: compressed (c.*) instructions inside
            // .plt/.plt.sec shift stub alignment off the 4-byte grid.
            const size_t pairs = bytes->size() / 2;
            for (size_t i = 0; i + 6 <= pairs; ++i) {
                const uint8_t* p = bytes->data() + i * 2;
                const uint32_t w0 = read32(p);
                const uint32_t w1 = read32(p + 4);
                const uint32_t w2 = read32(p + 8);
                if ((w0 & 0x7f) != 0x17) continue;                 // auipc
                if ((w1 & 0x7f) != 0x03 || ((w1 >> 12) & 0x7) != 2) continue;  // lw
                // jalr x0, rs1, 0 — opcode 0x67, funct3 0, rd x0, imm 0.
                if ((w2 & 0x707f) != 0x67 || ((w2 >> 7) & 0x1f) != 0 ||
                    (w2 >> 20) != 0) continue;
                const uint32_t auipcRd = (w0 >> 7) & 0x1f;
                const uint32_t lwRs1 = (w1 >> 15) & 0x1f;
                const uint32_t lwRd = (w1 >> 7) & 0x1f;
                const uint32_t jrRs1 = (w2 >> 15) & 0x1f;
                // x0 produces no usable address; reject degenerate chains.
                if (auipcRd == 0 || lwRd == 0) continue;
                if (lwRs1 != auipcRd || jrRs1 != lwRd) continue;
                const int64_t pc = static_cast<int64_t>(sec.addr) +
                                    static_cast<int64_t>(i * 2);
                const int64_t hi = static_cast<int32_t>(w0 & 0xfffff000u);
                const int64_t lo = static_cast<int32_t>(w1) >> 20;
                const uint32_t got =
                    static_cast<uint32_t>(pc + hi + lo);
                const auto it = externSlots_.find(got);
                if (it != externSlots_.end()) {
                    // RV32 wrap: sec.addr + i*2 was uint32_t arithmetic
                    // before the Addr migration.
                    pltSlots_.emplace(
                        maskAddr(sec.addr + static_cast<Addr>(i * 2),
                                 rv32Arch().addrBits),
                        it->second.first);
                }
            }
        }
    }
}

const ElfExternal* ElfFile::externAt(Addr addr, int32_t* addend) const {
    const auto it = externSlots_.find(addr);
    if (it == externSlots_.end() || it->second.first >= externals_.size())
        return nullptr;
    if (addend) *addend = it->second.second;
    return &externals_[it->second.first];
}

const ElfExternal* ElfFile::pltExternAt(Addr addr) const {
    const auto it = pltSlots_.find(addr);
    if (it == pltSlots_.end() || it->second >= externals_.size())
        return nullptr;
    return &externals_[it->second];
}

}  // namespace dc
