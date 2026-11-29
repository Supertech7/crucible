// COFF (.obj / MSVC .lib member) parser — see include/dc/coff.hpp for
// the format scope, the function-symbol heuristic, and the documented
// no-relocation-application limitation.

#include "dc/coff.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <limits>

namespace dc {
namespace {

// ---- IMAGE_FILE_HEADER / IMAGE_SECTION_HEADER / IMAGE_SYMBOL ---------

constexpr uint16_t kFileHeaderSize = 20;
constexpr uint32_t kSectionHeaderSize = 40;
constexpr uint32_t kSymbolSize = 18;

// COFF machine types we can map onto an ArchId backend.
constexpr uint16_t kMachI386 = 0x014c;
constexpr uint16_t kMachArm = 0x01c0;    // IMAGE_FILE_MACHINE_ARM
constexpr uint16_t kMachArmNt = 0x01c4;  // IMAGE_FILE_MACHINE_ARMNT
constexpr uint16_t kMachAmd64 = 0x8664;
constexpr uint16_t kMachArm64 = 0xaa64;

// IMAGE_SCN_* section characteristics.
constexpr uint32_t kScnCntCode = 0x00000020;
constexpr uint32_t kScnCntUninitializedData = 0x00000080;
constexpr uint32_t kScnMemExecute = 0x20000000;
constexpr uint32_t kScnMemRead = 0x40000000;
constexpr uint32_t kScnMemWrite = 0x80000000;
constexpr uint32_t kScnMemMask =
    kScnMemExecute | kScnMemRead | kScnMemWrite;

// IMAGE_SYM_CLASS_* storage classes accepted as function candidates.
constexpr uint8_t kSymClassExternal = 2;        // IMAGE_SYM_CLASS_EXTERNAL
constexpr uint8_t kSymClassStatic = 3;          // IMAGE_SYM_CLASS_STATIC
constexpr uint8_t kSymClassWeakExternal = 105;  // IMAGE_SYM_CLASS_WEAK_EXTERNAL

// IMAGE_SYM_TYPE encodings observed for functions (see header comment).
constexpr uint16_t kSymTypeFunction = 0x0020;   // base-type FUNCTION<<4
constexpr uint16_t kSymDTypeFunction = 0x0002;  // derived DT_FCN (low nibble)

uint16_t read16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}
uint32_t read32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}
int16_t read16s(const uint8_t* p) { return static_cast<int16_t>(read16(p)); }

// NUL-terminated string inside [begin, end); returns "" when absent.
std::string cstr(const uint8_t* begin, const uint8_t* end) {
    const uint8_t* p = begin;
    while (p < end && *p != 0) ++p;
    return std::string(reinterpret_cast<const char*>(begin),
                       static_cast<size_t>(p - begin));
}

// COFF long-name resolution: an 8-byte field that is all zeroes in the
// first four bytes holds a u32 offset (bytes 4..7) into the string
// table; a field starting with '/' followed by decimal digits is also
// a string-table offset (section names only). `strtab` is the string
// table bytes INCLUDING its 4-byte size header (offset 0 is the size
// field, so valid name offsets start at 4).
std::string coffName(const uint8_t* field8, const uint8_t* strtab,
                     size_t strtabSize) {
    if (field8[0] == '/' && field8[1] != 0) {
        // "/<decimal offset>" — section-name form.
        char tmp[16];
        size_t n = 0;
        while (n + 1 < sizeof(tmp) && field8[n] != 0 && n < 8 &&
               std::isdigit(static_cast<unsigned char>(field8[n]))) {
            tmp[n] = static_cast<char>(field8[n]);
            ++n;
        }
        tmp[n] = 0;
        if (n == 0) return {};
        const long off = std::strtol(tmp, nullptr, 10);
        if (off < 4 || static_cast<size_t>(off) >= strtabSize) return {};
        return cstr(strtab + off, strtab + strtabSize);
    }
    if (field8[0] == 0 && field8[1] == 0 && field8[2] == 0 &&
        field8[3] == 0) {
        // Long name: u32 offset into string table (bytes 4..7).
        const uint32_t off = read32(field8 + 4);
        if (!strtab || off < 4 || off >= strtabSize) return {};
        return cstr(strtab + off, strtab + strtabSize);
    }
    return cstr(field8, field8 + 8);
}

bool isFunctionType(uint16_t type) {
    if (type == kSymTypeFunction) return true;
    if ((type & 0x000f) == kSymDTypeFunction) return true;
    return type == 0;  // untyped externals in exec sections (see header)
}

// Machine -> ArchId / diagnostic name. Returns false for machines with
// no backend mapping (caller fails the parse).
bool archForMachine(uint16_t machine, ArchId& arch, const char*& name) {
    switch (machine) {
        case kMachAmd64:
            arch = ArchId::X64;
            name = "x64";
            return true;
        case kMachI386:
            arch = ArchId::X86;
            name = "i386";
            return true;
        case kMachArm64:
            arch = ArchId::AARCH64;
            name = "arm64";
            return true;
        case kMachArm:
        case kMachArmNt:
            arch = ArchId::ARM;
            name = "arm";
            return true;
        default:
            return false;
    }
}

}  // namespace

Result<CoffObject> CoffObject::load(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return Result<CoffObject>::failure("cannot open " + path);
    const std::streamoff size = in.tellg();
    if (size < 0)
        return Result<CoffObject>::failure(path + ": bad size");
    const size_t fileSize = static_cast<size_t>(size);
    std::vector<uint8_t> bytes(fileSize);
    in.seekg(0);
    if (!bytes.empty())
        in.read(reinterpret_cast<char*>(bytes.data()),
                static_cast<std::streamsize>(bytes.size()));
    if (!in && !bytes.empty())
        return Result<CoffObject>::failure(path + ": short read");
    return parse(std::move(bytes));
}

bool CoffObject::looksLikeCoff(const uint8_t* data, size_t size) {
    if (!data || size < kFileHeaderSize + kSectionHeaderSize) return false;
    const uint16_t machine = read16(data);
    ArchId arch;
    const char* name = nullptr;
    if (!archForMachine(machine, arch, name)) return false;
    const uint16_t nsec = read16(data + 2);
    if (nsec == 0 || nsec > 8192) return false;
    const uint32_t optSize = read16(data + 16);
    if (optSize > 4096) return false;
    const uint64_t secTabEnd =
        static_cast<uint64_t>(kFileHeaderSize) + optSize +
        static_cast<uint64_t>(nsec) * kSectionHeaderSize;
    if (secTabEnd > size) return false;
    const uint32_t symPtr = read32(data + 8);
    const uint32_t numSyms = read32(data + 12);
    if (numSyms != 0) {
        // Symbol table must fit; the string table follows it.
        const uint64_t symEnd =
            static_cast<uint64_t>(symPtr) +
            static_cast<uint64_t>(numSyms) * kSymbolSize;
        if (symPtr == 0 || symEnd > size || symEnd + 4 > size) return false;
        const uint32_t strSize = read32(data + symEnd);
        // The string-table size includes its own 4-byte length field.
        if (strSize < 4) return false;
    }
    return true;
}

Result<CoffObject> CoffObject::parse(std::vector<uint8_t> bytes) {
    if (bytes.size() < kFileHeaderSize + kSectionHeaderSize) {
        return Result<CoffObject>::failure(
            "file too small for COFF header");
    }
    const uint8_t* d = bytes.data();
    const size_t n = bytes.size();

    CoffObject obj;
    obj.bytes_ = std::move(bytes);
    d = obj.bytes_.data();

    obj.machine_ = read16(d);
    ArchId arch;
    const char* mname = nullptr;
    if (!archForMachine(obj.machine_, arch, mname)) {
        char buf[64];
        std::snprintf(buf, sizeof(buf),
                      "unsupported COFF machine 0x%04x", obj.machine_);
        return Result<CoffObject>::failure(buf);
    }
    obj.arch_ = arch;

    const uint16_t nsec = read16(d + 2);
    if (nsec == 0) return Result<CoffObject>::failure("COFF: no sections");
    const uint32_t optSize = read16(d + 16);
    const uint32_t symPtr = read32(d + 8);
    const uint32_t numSyms = read32(d + 12);

    const uint64_t secTabOff = kFileHeaderSize + optSize;
    if (secTabOff > n ||
        static_cast<uint64_t>(nsec) * kSectionHeaderSize >
            n - secTabOff) {
        return Result<CoffObject>::failure(
            "COFF: section table out of range");
    }

    // String table: u32 size (including itself) immediately after the
    // symbol table. Absent when numSyms == 0.
    const uint8_t* strtab = nullptr;
    size_t strtabSize = 0;
    uint64_t symTabEnd = 0;
    if (numSyms != 0) {
        symTabEnd = static_cast<uint64_t>(symPtr) +
                    static_cast<uint64_t>(numSyms) * kSymbolSize;
        if (symPtr == 0 || symTabEnd > n) {
            return Result<CoffObject>::failure(
                "COFF: symbol table out of range");
        }
        // The 4-byte string-table size may itself be truncated/absent;
        // that only costs long-name resolution, not the parse.
        if (symTabEnd + 4 <= n) {
            const uint32_t strSize = read32(d + symTabEnd);
            if (strSize >= 4 && symTabEnd + strSize <= n) {
                strtab = d + symTabEnd;
                strtabSize = strSize;
            }
        }
        // Otherwise the string table is absent/truncated: long names
        // degrade to "" — short names still resolve.
    }

    // ---- section headers ----
    obj.sections_.reserve(nsec);
    for (uint32_t i = 0; i < nsec; ++i) {
        const uint8_t* sh = d + secTabOff +
                            static_cast<size_t>(i) * kSectionHeaderSize;
        CoffObject::Section s;
        s.name = coffName(sh, strtab, strtabSize);
        s.virtualSize = read32(sh + 8);
        /* vaddr (sh+12) unused: .obj sections carry 0 */
        const uint32_t rawSize = read32(sh + 16);
        const uint32_t rawPtr = read32(sh + 20);
        s.characteristics = read32(sh + 36);
        s.rawSize = rawSize;
        s.fileOffset = rawPtr;

        const bool uninit =
            (s.characteristics & kScnCntUninitializedData) != 0;
        s.alloc = (s.characteristics & kScnMemMask) != 0;
        s.exec = (s.characteristics &
                  (kScnCntCode | kScnMemExecute)) != 0;
        // File-backed iff it has raw bytes in the file: initialized
        // data with a nonzero raw extent AND a nonzero file pointer.
        s.fileBacked = !uninit && rawSize != 0 && rawPtr != 0;
        if (s.fileBacked) {
            if (static_cast<uint64_t>(rawPtr) + rawSize > n) {
                return Result<CoffObject>::failure(
                    "COFF: section '" + s.name +
                    "' raw data out of range");
            }
        }
        const uint64_t content = s.fileBacked ? rawSize : 0;
        s.memSize = std::max<uint64_t>(s.virtualSize, content);
        obj.sections_.push_back(std::move(s));
    }

    // ---- synthetic address layout (ET_REL-style, base 0x1000) ----
    {
        Addr next = 0x1000;
        for (CoffObject::Section& s : obj.sections_) {
            if (!s.alloc || s.memSize == 0) continue;
            // COFF section headers carry no alignment field (unlike
            // ELF); 16 bytes is a safe uniform stride for the synthetic
            // relocatable layout — it only affects cosmetics since no
            // page granularity is implied.
            constexpr Addr kAlign = 16;
            next = (next + kAlign - 1) & ~(kAlign - 1);
            s.syntheticAddr = next;
            next += s.memSize;
        }
    }

    // ---- symbol table ----
    if (numSyms != 0) {
        // First pass: collect candidate function records per section so
        // sizes can be synthesized as gaps to the next function.
        struct Cand {
            std::string name;
            uint32_t value = 0;   // section-relative offset
            int32_t section = 0;  // 1-based COFF section number
            uint16_t type = 0;
            uint8_t klass = 0;
        };
        std::vector<Cand> cands;
        cands.reserve(numSyms / 4 + 1);

        uint64_t p = symPtr;
        for (uint32_t i = 0; i < numSyms;) {
            if (p + kSymbolSize > n) break;  // truncated tail: stop
            const uint8_t* sym = d + p;
            const uint8_t aux = sym[17];
            Cand c;
            c.name = coffName(sym, strtab, strtabSize);
            c.value = read32(sym + 8);
            c.section = read16s(sym + 12);
            c.type = read16(sym + 14);
            c.klass = sym[16];
            const bool klassOk = c.klass == kSymClassExternal ||
                                 c.klass == kSymClassStatic ||
                                 c.klass == kSymClassWeakExternal;
            if (klassOk && aux == 0 && c.section > 0 &&
                static_cast<uint32_t>(c.section) <= nsec) {
                const CoffObject::Section& sec =
                    obj.sections_[static_cast<size_t>(c.section - 1)];
                const bool execSec = sec.exec;
                const uint64_t content =
                    sec.fileBacked ? sec.rawSize : sec.memSize;
                if (execSec && sec.syntheticAddr != 0 &&
                    isFunctionType(c.type) && c.value < content) {
                    cands.push_back(std::move(c));
                }
            }
            const uint32_t step = 1u + aux;
            i += step;
            p += static_cast<uint64_t>(step) * kSymbolSize;
        }

        // Sort candidates per section by offset, then emit ImageSymbols
        // with synthesized sizes (gap to next function, else section
        // remainder — always nonzero by the value<content filter).
        std::sort(cands.begin(), cands.end(),
                  [](const Cand& a, const Cand& b) {
                      if (a.section != b.section) return a.section < b.section;
                      return a.value < b.value;
                  });
        for (size_t i = 0; i < cands.size(); ++i) {
            const Cand& c = cands[i];
            const CoffObject::Section& sec =
                obj.sections_[static_cast<size_t>(c.section - 1)];
            const uint64_t content =
                sec.fileBacked ? sec.rawSize : sec.memSize;
            uint64_t size;
            if (i + 1 < cands.size() &&
                cands[i + 1].section == c.section &&
                cands[i + 1].value > c.value) {
                size = cands[i + 1].value - c.value;
            } else {
                size = content - c.value;
            }
            if (size == 0 || size > std::numeric_limits<uint64_t>::max() -
                                  sec.syntheticAddr) {
                continue;
            }
            ImageSymbol sym;
            sym.name = c.name;
            // .resig names are capped at 1 KiB (kMaxNameLen); deeply
            // nested MSVC decorated names can exceed it — truncate
            // rather than lose the whole bundle at save time.
            if (sym.name.size() > 1000) sym.name.resize(1000);
            sym.value = sec.syntheticAddr + c.value;
            sym.size = size;
            sym.kind = SymbolKind::Function;
            obj.functions_.push_back(std::move(sym));
        }
        std::sort(obj.functions_.begin(), obj.functions_.end(),
                  [](const ImageSymbol& a, const ImageSymbol& b) {
                      if (a.value != b.value) return a.value < b.value;
                      return a.size > b.size;
                  });
        obj.functions_.erase(
            std::unique(obj.functions_.begin(), obj.functions_.end(),
                        [](const ImageSymbol& a, const ImageSymbol& b) {
                            return a.value == b.value;
                        }),
            obj.functions_.end());
    }

    return Result<CoffObject>::success(std::move(obj));
}

const char* CoffObject::machineName() const {
    ArchId a;
    const char* n = nullptr;
    if (archForMachine(machine_, a, n)) return n;
    return "unknown";
}

BinaryImage CoffObject::toImage() const {
    BinaryImage img;
    img.setArch(arch_);
    img.symbols = functions_;
    for (const Section& s : sections_) {
        if (!s.alloc || s.memSize == 0) continue;
        ImageSection isec;
        isec.name = s.name;
        isec.addr = s.syntheticAddr;
        isec.size = s.memSize;
        isec.fileBacked = s.fileBacked;
        isec.fileOffset = s.fileOffset;
        Perm perms = Perm::Read;
        if (s.exec) perms = perms | Perm::Exec;
        if ((s.characteristics & kScnMemWrite) != 0)
            perms = perms | Perm::Write;
        isec.perms = perms;
        img.sections.push_back(isec);

        ImageSegment seg;
        seg.vaddr = s.syntheticAddr;
        seg.memsz = s.memSize;
        seg.filesz = s.fileBacked ? s.rawSize : 0;
        seg.perms = perms;
        if (s.fileBacked) {
            img.addSegment(seg, std::span<const uint8_t>(
                                      bytes_.data() + s.fileOffset,
                                      static_cast<size_t>(s.rawSize)));
        } else {
            img.addSegment(seg, std::vector<uint8_t>{});
        }
    }
    return img;
}

}  // namespace dc
