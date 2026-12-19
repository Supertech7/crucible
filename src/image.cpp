#include "dc/image.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <limits>
#include <unordered_map>
#include <unordered_set>

namespace dc {
namespace {

// Compact SHA-256 (FIPS 180-4), public-domain style. One-shot use only —
// BinaryImage hashes whole segments/sections, so streaming update() calls
// are internal.
class Sha256 {
public:
    Sha256() { reset(); }

    void reset() {
        h_[0] = 0x6a09e667; h_[1] = 0xbb67ae85;
        h_[2] = 0x3c6ef372; h_[3] = 0xa54ff53a;
        h_[4] = 0x510e527f; h_[5] = 0x9b05688c;
        h_[6] = 0x1f83d9ab; h_[7] = 0x5be0cd19;
        total_ = 0;
        buflen_ = 0;
    }

    void update(const uint8_t* data, size_t len) {
        total_ += len;
        while (len > 0) {
            const size_t take = std::min(len, sizeof(buf_) - buflen_);
            std::memcpy(buf_ + buflen_, data, take);
            buflen_ += take;
            data += take;
            len -= take;
            if (buflen_ == sizeof(buf_)) {
                block(buf_);
                buflen_ = 0;
            }
        }
    }

    void update(std::span<const uint8_t> data) {
        update(data.data(), data.size());
    }

    std::array<uint8_t, 32> finish() {
        // Pad: 0x80, zeros, then 64-bit big-endian bit length.
        const uint64_t bits = total_ * 8;
        uint8_t pad = 0x80;
        update(&pad, 1);
        uint8_t zero = 0;
        while (buflen_ != 56) update(&zero, 1);
        uint8_t lenBuf[8];
        for (int i = 0; i < 8; ++i)
            lenBuf[i] = static_cast<uint8_t>(bits >> (56 - 8 * i));
        // update() would count the padding toward total_; the length field
        // must be the PRE-padding count, so write the block directly.
        std::memcpy(buf_ + buflen_, lenBuf, 8);
        block(buf_);
        buflen_ = 0;

        std::array<uint8_t, 32> out{};
        for (int i = 0; i < 8; ++i) {
            out[i * 4 + 0] = static_cast<uint8_t>(h_[i] >> 24);
            out[i * 4 + 1] = static_cast<uint8_t>(h_[i] >> 16);
            out[i * 4 + 2] = static_cast<uint8_t>(h_[i] >> 8);
            out[i * 4 + 3] = static_cast<uint8_t>(h_[i]);
        }
        return out;
    }

private:
    static uint32_t rotr(uint32_t x, int n) {
        return (x >> n) | (x << (32 - n));
    }

    void block(const uint8_t* p) {
        static constexpr uint32_t K[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
            0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
            0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
            0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
            0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
            0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
            0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
            0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(p[i * 4]) << 24) |
                   (static_cast<uint32_t>(p[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(p[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(p[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^
                                (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^
                                (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        uint32_t e = h_[4], f = h_[5], g = h_[6], hh = h_[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ (~e & g);
            const uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            const uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d;
        h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += hh;
    }

    uint32_t h_[8];
    uint64_t total_;
    uint8_t buf_[64];
    size_t buflen_;
};

std::string toHex(const std::array<uint8_t, 32>& digest) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (uint8_t b : digest) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0xf]);
    }
    return out;
}

// ELF constants needed by the adapter (mirrors elf.cpp's anonymous
// namespace — kept private there, so the small set is duplicated here).
constexpr uint32_t PT_LOAD = 1;
constexpr uint32_t SHT_NOBITS = 8;
constexpr uint32_t SHF_WRITE = 0x1;
constexpr uint32_t SHF_ALLOC = 0x2;
constexpr uint32_t SHF_EXECINSTR = 0x4;
// ELF p_flags bits (PF_X=1, PF_W=2, PF_R=4).
constexpr uint32_t PF_X = 1;
constexpr uint32_t PF_W = 2;
constexpr uint32_t PF_R = 4;

Perm elfSectionPerms(const ElfSection& s) {
    Perm p = static_cast<Perm>(0);
    if (s.flags & SHF_ALLOC) p = p | Perm::Read;
    if (s.flags & SHF_WRITE) p = p | Perm::Write;
    if (s.flags & SHF_EXECINSTR) p = p | Perm::Exec;
    if (s.type == SHT_NOBITS) p = p | Perm::Nobits;
    return p;
}

Perm elfSegmentPerms(uint32_t flags) {
    Perm p = static_cast<Perm>(0);
    if (flags & PF_R) p = p | Perm::Read;
    if (flags & PF_W) p = p | Perm::Write;
    if (flags & PF_X) p = p | Perm::Exec;
    return p;
}

// Saturating add for address arithmetic on hostile metadata (a wrapped
// vaddr+memsz must not silently shrink a range).
Addr satAdd(Addr a, uint64_t b) {
    return b > std::numeric_limits<uint64_t>::max() - a
               ? std::numeric_limits<uint64_t>::max()
               : a + b;
}

// Cap for flat-image reconstruction: sparse segment layouts can span
// far more address space than the materialized bytes warrant (two IHex
// runs at 0x0 and 0xFFFF0000 would otherwise demand a 4 GiB output).
// Loader materialization caps are far lower, so 1 GiB is generous.
constexpr uint64_t kMaxFlatExportBytes = 1ull << 30;

}  // namespace

void BinaryImage::addSegment(const ImageSegment& desc, std::span<const uint8_t> bytes) {
    ImageSegment d = desc;
    if (d.filesz > d.memsz) d.filesz = d.memsz;
    segments.push_back(d);
    std::vector<uint8_t> storage(d.memsz, 0);
    const size_t n = std::min<size_t>(bytes.size(), storage.size());
    if (n > 0) std::memcpy(storage.data(), bytes.data(), n);
    segmentData_.push_back(std::move(storage));
}

void BinaryImage::addSegment(const ImageSegment& desc, std::vector<uint8_t>&& bytes) {
    ImageSegment d = desc;
    if (d.filesz > d.memsz) d.filesz = d.memsz;
    segments.push_back(d);
    if (bytes.size() < d.memsz) bytes.resize(d.memsz, 0);
    else if (bytes.size() > d.memsz) bytes.resize(d.memsz);
    segmentData_.push_back(std::move(bytes));
}

int BinaryImage::findSegment(Addr addr, size_t length, Perm need) const {
    const size_t n = std::min(segments.size(), segmentData_.size());
    for (size_t i = 0; i < n; ++i) {
        const auto& s = segments[i];
        if (!hasPerm(s.perms, need)) continue;
        if (addr < s.vaddr) continue;
        const uint64_t off = addr - s.vaddr;
        // length==0: point query — require addr inside [vaddr, vaddr+memsz).
        if (off >= s.memsz) continue;
        if (length > 0 && length - 1 >= s.memsz - off) continue;
        return static_cast<int>(i);
    }
    return -1;
}

std::optional<std::span<const uint8_t>> BinaryImage::view(Addr addr,
                                                        size_t length) const {
    if (length == 0) return std::span<const uint8_t>{};
    const int idx = findSegment(addr, length, Perm::Read);
    if (idx < 0) return std::nullopt;
    const auto& s = segments[static_cast<size_t>(idx)];
    const auto& data = segmentData_[static_cast<size_t>(idx)];
    const size_t off = static_cast<size_t>(addr - s.vaddr);
    if (off + length > data.size()) return std::nullopt;
    return std::span<const uint8_t>(data.data() + off, length);
}

std::optional<uint32_t> BinaryImage::readU32(Addr addr) const {
    auto bytes = view(addr, 4);
    if (!bytes) return std::nullopt;
    const uint8_t* p = bytes->data();
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

std::optional<uint16_t> BinaryImage::readU16(Addr addr) const {
    auto bytes = view(addr, 2);
    if (!bytes) return std::nullopt;
    const uint8_t* p = bytes->data();
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

bool BinaryImage::isReadable(Addr addr, size_t length) const {
    return findSegment(addr, length, Perm::Read) >= 0;
}
bool BinaryImage::isWritable(Addr addr, size_t length) const {
    return findSegment(addr, length, Perm::Write) >= 0;
}
bool BinaryImage::isExecutable(Addr addr, size_t length) const {
    return findSegment(addr, length, Perm::Exec) >= 0;
}

const ImageSection* BinaryImage::sectionAt(Addr addr) const {
    // Same overlap preference as ElfFile::isExecutableAddress: an exec
    // section containing the address wins over a non-exec section listed
    // first (crafted images can overlap section ranges).
    for (int pass = 0; pass < 2; ++pass) {
        for (const auto& s : sections) {
            if (s.size == 0) continue;
            if (pass == 0 && !hasPerm(s.perms, Perm::Exec)) continue;
            if (addr >= s.addr && addr - s.addr < s.size) return &s;
        }
    }
    return nullptr;
}

const ImageSegment* BinaryImage::segmentAt(Addr addr) const {
    for (const auto& s : segments) {
        if (s.memsz == 0) continue;
        if (addr >= s.vaddr && addr - s.vaddr < s.memsz) return &s;
    }
    return nullptr;
}

bool BinaryImage::writeBytes(Addr addr, std::span<const uint8_t> bytes) {
    if (bytes.empty()) return true;
    // Patchability is storage-backed, not perm-gated: analysis patches must
    // reach RX segments (see header comment). Perm::Read is still required
    // because every materialized segment carries it; the check doubles as
    // the "is this address backed by storage" test.
    const int idx = findSegment(addr, bytes.size(), Perm::Read);
    if (idx < 0) return false;
    auto& data = segmentData_[static_cast<size_t>(idx)];
    const size_t off = static_cast<size_t>(addr - segments[static_cast<size_t>(idx)].vaddr);
    if (off + bytes.size() > data.size()) return false;
    std::memcpy(data.data() + off, bytes.data(), bytes.size());
    patchLog_.push_back({addr, std::vector<uint8_t>(bytes.begin(), bytes.end())});
    return true;
}

std::optional<std::vector<uint8_t>> BinaryImage::patchBytes(
    Addr addr, std::span<const uint8_t> bytes) {
    if (bytes.empty()) return std::vector<uint8_t>{};
    const int idx = findSegment(addr, bytes.size(), Perm::Read);
    if (idx < 0) return std::nullopt;
    const auto& data = segmentData_[static_cast<size_t>(idx)];
    const size_t off = static_cast<size_t>(addr - segments[static_cast<size_t>(idx)].vaddr);
    if (off + bytes.size() > data.size()) return std::nullopt;
    std::vector<uint8_t> original(data.begin() + static_cast<std::ptrdiff_t>(off),
                                  data.begin() + static_cast<std::ptrdiff_t>(off + bytes.size()));
    if (!writeBytes(addr, bytes)) return std::nullopt;
    return original;
}

bool BinaryImage::restoreBytes(Addr addr, std::span<const uint8_t> bytes) {
    return writeBytes(addr, bytes);
}

std::string BinaryImage::sha256Hex(std::span<const uint8_t> data) {
    Sha256 h;
    h.update(data.data(), data.size());
    return toHex(h.finish());
}

std::string BinaryImage::sha256() const {
    Sha256 h;
    const size_t n = std::min(segments.size(), segmentData_.size());
    for (size_t i = 0; i < n; ++i)
        h.update(segmentData_[i].data(), segmentData_[i].size());
    return toHex(h.finish());
}

std::string BinaryImage::sectionHash(const std::string& name) const {
    for (const auto& s : sections) {
        if (s.name != name) continue;
        // view() covers mapped (segment-backed) bytes including zero-fill;
        // sections outside the image (debug info etc.) hash as empty input.
        if (auto bytes = view(s.addr, static_cast<size_t>(s.size)))
            return sha256Hex(*bytes);
        return sha256Hex({});
    }
    return sha256Hex({});
}

uint64_t BinaryImage::fingerprint() const {
    // FNV-1a 64 — same construction as ElfFile::fingerprint(): metadata
    // fully, content bounded per segment (2 KiB) and in total (64 KiB).
    // Kept as the cheap "same binary?" check; sha256() is the strong hash.
    uint64_t h = 14695981039346656037ull;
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
    const auto mixStr = [&h, &mixBytes, &mix64](const std::string& s) {
        mixBytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
        mix64(s.size());
    };
    mix64(static_cast<uint64_t>(arch_));
    mix64(imageBase_);
    mix64(entryPoints.size());
    for (Addr a : entryPoints) mix64(a);
    for (const auto& s : segments) {
        mix64(s.vaddr);
        mix64(s.memsz);
        mix64(s.filesz);
        mix64(static_cast<uint8_t>(s.perms));
        mix64(static_cast<uint8_t>(s.space));
    }
    for (const auto& s : sections) {
        mixStr(s.name);
        mix64(s.addr);
        mix64(s.size);
        mix64(static_cast<uint8_t>(s.perms));
        mix64(s.fileBacked ? 1 : 0);
        mix64(s.fileOffset);
    }
    const auto mixSymbols = [&](const std::vector<ImageSymbol>& v) {
        mix64(v.size());
        for (const auto& s : v) {
            mixStr(s.name);
            mix64(s.value);
            mix64(s.size);
            mix64(static_cast<uint8_t>(s.kind));
        }
    };
    mixSymbols(symbols);
    mixSymbols(imports);
    mixSymbols(exports);
    mix64(relocations.size());
    for (const auto& r : relocations) {
        mix64(r.offset);
        mix64(r.target);
        mix64(static_cast<uint8_t>(r.kind));
        mix64(static_cast<uint64_t>(r.addend));
        mixStr(r.symbol);
    }
    mix64(patchLog_.size());
    for (const auto& p : patchLog_) {
        mix64(p.addr);
        mixBytes(p.bytes.data(), p.bytes.size());
    }
    // Bounded content sample over mapped segments.
    size_t budget = 65536;
    const size_t n = std::min(segments.size(), segmentData_.size());
    for (size_t i = 0; i < n && budget > 0; ++i) {
        const size_t take = std::min<size_t>({segmentData_[i].size(), 2048, budget});
        if (take > 0) {
            mixBytes(segmentData_[i].data(), take);
            budget -= take;
        }
    }
    return h;
}

BinaryImage BinaryImage::fromElf(const ElfFile& elf) {
    BinaryImage img;
    img.arch_ = ArchId::RV32;
    img.imageBase_ = elf.imageBase();
    img.entryPoints.push_back(elf.entry());

    // ---- segments: PT_LOAD program headers become Ram segments ----
    // view() serves the relocated image bytes (ElfFile patches data_ during
    // load), so the image carries post-relocation contents like the rest of
    // the pipeline sees them.
    size_t loadSegments = 0;
    for (const auto& g : elf.segments()) {
        if (g.type != PT_LOAD) continue;
        ++loadSegments;
        ImageSegment seg;
        seg.vaddr = g.vaddr;
        seg.memsz = g.memsz;
        seg.filesz = g.filesz;
        seg.perms = elfSegmentPerms(g.flags);
        seg.space = AddrSpace::Ram;
        // Materialize memsz bytes: file image for [vaddr, vaddr+filesz),
        // zeros for the BSS tail. view() requires the whole filesz range to
        // be file-backed; on a malformed ELF that fails we fall back to an
        // all-zero segment rather than dropping the mapping.
        std::vector<uint8_t> storage(seg.memsz, 0);
        const uint64_t fileBytes = std::min<uint64_t>(g.filesz, g.memsz);
        if (fileBytes > 0) {
            if (auto bytes = elf.view(g.vaddr, static_cast<size_t>(fileBytes))) {
                const size_t n = std::min<size_t>(bytes->size(), storage.size());
                std::memcpy(storage.data(), bytes->data(), n);
            }
        }
        img.addSegment(seg, std::move(storage));
    }

    // ---- fallback: no usable PT_LOAD (e.g. ElfFile::loadRaw) ----
    // Synthesize one Ram segment per allocated section so view()/patches
    // still work over the flat image.
    if (loadSegments == 0) {
        for (const auto& s : elf.sections()) {
            if (!(s.flags & SHF_ALLOC) || s.size == 0) continue;
            ImageSegment seg;
            seg.vaddr = s.addr;
            seg.memsz = s.size;
            seg.space = AddrSpace::Ram;
            Perm p = elfSectionPerms(s);
            seg.perms = p & ~Perm::Nobits;
            if (s.type == SHT_NOBITS) {
                seg.filesz = 0;
                img.addSegment(seg, std::vector<uint8_t>(static_cast<size_t>(s.size), 0));
            } else {
                seg.filesz = s.size;
                std::vector<uint8_t> storage(static_cast<size_t>(s.size), 0);
                if (auto bytes = elf.sectionImage(s)) {
                    const size_t n = std::min<size_t>(bytes->size(), storage.size());
                    std::memcpy(storage.data(), bytes->data(), n);
                }
                img.addSegment(seg, std::move(storage));
            }
        }
    }

    // ---- sections ----
    img.sections.reserve(elf.sections().size());
    for (const auto& s : elf.sections()) {
        ImageSection is;
        is.name = s.name;
        is.addr = s.addr;
        is.size = s.size;
        is.perms = elfSectionPerms(s);
        is.fileBacked = s.type != SHT_NOBITS && s.size != 0;
        is.fileOffset = s.offset;
        img.sections.push_back(std::move(is));
    }

    // ---- symbols: unified superset of the ElfFile tables ----
    const auto addDefined = [&](const ElfSymbol& s, SymbolKind kind) {
        ImageSymbol is;
        is.name = s.name;
        is.value = s.value;
        is.size = s.size;
        is.kind = kind;
        img.symbols.push_back(std::move(is));
    };
    // STB_LOCAL=0, STB_GLOBAL=1, STB_WEAK=2 in the bind nibble (info>>4).
    const auto isGlobal = [](const ElfSymbol& s) { return (s.info >> 4) != 0; };
    for (const auto& s : elf.symbols()) {
        addDefined(s, SymbolKind::Function);
        if (isGlobal(s)) {
            ImageSymbol e{s.name, s.value, s.size, SymbolKind::Function, {}};
            img.exports.push_back(e);
        }
    }
    for (const auto& s : elf.objects()) {
        addDefined(s, SymbolKind::Object);
        if (isGlobal(s)) {
            ImageSymbol e{s.name, s.value, s.size, SymbolKind::Object, {}};
            img.exports.push_back(e);
        }
    }
    // Undefined dynamic symbols are the image's imports.
    for (const auto& e : elf.externals()) {
        ImageSymbol is;
        is.name = e.name;
        is.kind = SymbolKind::External;
        img.symbols.push_back(is);
        img.imports.push_back(is);
    }
    // Defined strings: text rides in `demangled` (kind==String marks it).
    for (const auto& str : elf.strings()) {
        ImageSymbol is;
        is.value = str.addr;
        is.size = str.text.size() + 1;  // include the NUL terminator
        is.kind = SymbolKind::String;
        is.demangled = str.text;
        img.symbols.push_back(std::move(is));
    }
    // Traversal-discovered functions: keep those not already covered by a
    // defined symbol at the same address.
    for (const auto& s : elf.discoveredSymbols()) {
        bool dup = false;
        for (const auto& have : img.symbols) {
            if (have.kind == SymbolKind::Function && have.value == s.value) {
                dup = true;
                break;
            }
        }
        if (!dup) addDefined(s, SymbolKind::Function);
    }

    // Relocations are intentionally empty: ElfFile consumes SHT_REL(A)
    // during load() and retains no raw fixup table. A future loader that
    // exposes relocations populates `relocations` directly.
    return img;
}

Result<BinaryExportInfo> BinaryImage::exportPatchedBinary(
    const std::string& path) const {
    BinaryExportInfo info;
    info.patchRecords = patchLog_.size();

    const bool fileFormat =
        sourceFormat_ == "elf32" || sourceFormat_ == "elf64" ||
        sourceFormat_ == "pe" || sourceFormat_ == "macho";
    bool anyFileBacked = false;
    for (const auto& s : sections) {
        if (s.fileBacked && s.size != 0) {
            anyFileBacked = true;
            break;
        }
    }

    std::vector<uint8_t> out;
    if (fileFormat && anyFileBacked) {
        // ---- overlay path: verbatim source + patch deltas ----
        if (sourceBytes_.empty()) {
            return Result<BinaryExportInfo>::failure(
                "image has no retained source bytes (hand-built image or "
                "loaded before source retention); cannot overlay patches "
                "onto the original file");
        }
        out = sourceBytes_;
        for (const auto& p : patchLog_) {
            const Addr start = p.addr;
            const size_t total = p.bytes.size();
            const Addr pend = satAdd(start, total);
            if (total == 0 || pend <= start) continue;  // empty/wrapped
            size_t off = 0;
            while (off < total) {
                const Addr cur = start + off;
                // First segment containing cur (same rule as view()).
                const ImageSegment* seg = nullptr;
                for (const auto& s : segments) {
                    if (cur >= s.vaddr && cur - s.vaddr < s.memsz) {
                        seg = &s;
                        break;
                    }
                }
                if (!seg) break;  // patch outside all segments
                // File-backed extent of this segment: [vaddr,
                // vaddr+filesz). The memsz tail (BSS/NOBITS) has no file
                // bytes — patches there are skipped.
                const uint64_t fileLen =
                    std::min<uint64_t>(seg->filesz, seg->memsz);
                const Addr segFileEnd = satAdd(seg->vaddr, fileLen);
                if (cur >= segFileEnd) {
                    const Addr lim =
                        std::min<Addr>(satAdd(seg->vaddr, seg->memsz), pend);
                    const size_t adv = static_cast<size_t>(
                        std::min<uint64_t>(lim - cur, total - off));
                    info.skippedBytes += adv;
                    off += adv;
                    continue;
                }
                // First file-backed section containing cur wins on
                // overlap (matches sectionAt's first-match policy).
                const ImageSection* sec = nullptr;
                for (const auto& s : sections) {
                    if (s.fileBacked && s.size != 0 && cur >= s.addr &&
                        cur - s.addr < s.size) {
                        sec = &s;
                        break;
                    }
                }
                if (!sec) {
                    // No file-backed section claims this byte: skip to
                    // the next file-backed section start, the segment's
                    // file-backed end, or the patch end — whichever is
                    // nearest.
                    Addr next = std::min<Addr>(segFileEnd, pend);
                    for (const auto& s : sections) {
                        if (s.fileBacked && s.size != 0 && s.addr > cur &&
                            s.addr < next) {
                            next = s.addr;
                        }
                    }
                    const size_t adv = static_cast<size_t>(
                        std::min<uint64_t>(next - cur, total - off));
                    info.skippedBytes += adv;
                    off += adv;
                    continue;
                }
                const uint64_t fpos64 = sec->fileOffset + (cur - sec->addr);
                if (fpos64 >= out.size()) {
                    // Section metadata points outside the retained file
                    // (truncated/foreign source): skip this byte.
                    ++info.skippedBytes;
                    ++off;
                    continue;
                }
                const size_t fpos = static_cast<size_t>(fpos64);
                // Clip to: patch remainder, section end, segment
                // file-backed end, and retained file size.
                const uint64_t n64 = std::min<uint64_t>(
                    {pend - cur,
                     sec->size - (cur - sec->addr),
                     segFileEnd - cur,
                     static_cast<uint64_t>(out.size()) - fpos64});
                const size_t n = static_cast<size_t>(n64);
                if (n == 0) {
                    ++info.skippedBytes;
                    ++off;
                    continue;
                }
                std::memcpy(out.data() + fpos, p.bytes.data() + off, n);
                off += n;
            }
        }
    } else {
        // ---- flat path: reconstruct [minVaddr, maxEnd) from storage ----
        info.flat = true;
        if (segments.empty()) {
            return Result<BinaryExportInfo>::failure(
                "image has no segments to export");
        }
        Addr lo = segments.front().vaddr;
        Addr hi = satAdd(segments.front().vaddr, segments.front().memsz);
        for (const auto& s : segments) {
            lo = std::min(lo, s.vaddr);
            hi = std::max(hi, satAdd(s.vaddr, s.memsz));
        }
        if (hi <= lo) {
            return Result<BinaryExportInfo>::failure(
                "image segments are empty");
        }
        if (hi - lo > kMaxFlatExportBytes) {
            return Result<BinaryExportInfo>::failure(
                "image address span exceeds the " +
                std::to_string(kMaxFlatExportBytes) +
                " byte flat-export limit");
        }
        out.assign(static_cast<size_t>(hi - lo), 0);
        const size_t nseg = std::min(segments.size(), segmentData_.size());
        for (size_t i = 0; i < nseg; ++i) {
            const auto& s = segments[i];
            const auto& d = segmentData_[i];
            if (s.vaddr < lo || s.vaddr - lo >= out.size()) continue;
            const size_t dst = static_cast<size_t>(s.vaddr - lo);
            const size_t n =
                std::min<size_t>(d.size(), out.size() - dst);
            if (n != 0) std::memcpy(out.data() + dst, d.data(), n);
        }
    }

    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) {
        return Result<BinaryExportInfo>::failure(
            "cannot open '" + path + "' for writing");
    }
    f.write(reinterpret_cast<const char*>(out.data()),
            static_cast<std::streamsize>(out.size()));
    if (!f) {
        return Result<BinaryExportInfo>::failure(
            "failed writing '" + path + "'");
    }
    info.bytesWritten = out.size();
    return Result<BinaryExportInfo>::success(std::move(info));
}

// ===================== ImageProgramView =====================
//
// The adapter eagerly converts the BinaryImage's unified records into
// the Elf* structs ProgramView exchanges. SHF_*/SHT_* constants are
// mirrored from elf.cpp (kept file-local there).

namespace {

constexpr uint32_t kShfWrite = 0x1;
constexpr uint32_t kShfAlloc = 0x2;
constexpr uint32_t kShfExecInstr = 0x4;
constexpr uint32_t kShtProgbits = 1;
constexpr uint32_t kShtNobits = 8;

uint16_t read16le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

uint32_t read32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

}  // namespace

ImageProgramView::ImageProgramView(const BinaryImage& image)
    : image_(image) {
    // ---- sections: Perm bits -> SHF_*/SHT_* records ----
    sections_.reserve(image.sections.size());
    for (const auto& s : image.sections) {
        ElfSection e;
        e.name = s.name;
        e.addr = s.addr;
        e.size = s.size;
        e.offset = static_cast<uint32_t>(
            std::min<uint64_t>(s.fileOffset,
                               std::numeric_limits<uint32_t>::max()));
        e.type = s.fileBacked ? kShtProgbits : kShtNobits;
        uint32_t fl = 0;
        // Allocated == occupies address space at load. elfSectionPerms()
        // sets Perm::Read exactly for SHF_ALLOC, and every loader marks
        // mapped (readable) sections Read — keying off Read alone keeps a
        // hypothetical Nobits-only non-alloc section non-allocated.
        if (hasPerm(s.perms, Perm::Read)) fl |= kShfAlloc;
        if (hasPerm(s.perms, Perm::Write)) fl |= kShfWrite;
        if (hasPerm(s.perms, Perm::Exec)) fl |= kShfExecInstr;
        e.flags = fl;
        sections_.push_back(std::move(e));
    }

    // ---- file-backed byte ranges for isReadOnlyData ----
    fileRanges_.reserve(image.segments.size());
    for (const auto& g : image.segments) {
        if (g.filesz == 0) continue;
        const uint64_t fb = std::min<uint64_t>(g.filesz, g.memsz);
        if (fb == 0) continue;
        const uint64_t end = g.vaddr + fb;
        if (end < g.vaddr) continue;  // wrapped range: skip
        fileRanges_.emplace_back(g.vaddr, end);
    }
    std::sort(fileRanges_.begin(), fileRanges_.end());
    // Merge overlapping/adjacent extents.
    size_t w = 0;
    for (size_t i = 0; i < fileRanges_.size(); ++i) {
        if (w != 0 && fileRanges_[i].first <= fileRanges_[w - 1].second) {
            fileRanges_[w - 1].second =
                std::max(fileRanges_[w - 1].second, fileRanges_[i].second);
        } else {
            fileRanges_[w++] = fileRanges_[i];
        }
    }
    fileRanges_.resize(w);

    // ---- symbols -> functions/objects/strings ----
    std::unordered_set<Addr> seenFn;
    std::unordered_set<Addr> seenObj;
    // shndx = index of the first section containing the symbol (mirrors
    // the section-index assignment cfg.cpp's discovery performs).
    const auto shndxOf = [&](Addr v) -> uint16_t {
        for (size_t i = 0; i < sections_.size(); ++i) {
            const auto& s = sections_[i];
            if (v >= s.addr && v - s.addr < s.size)
                return static_cast<uint16_t>(i);
        }
        return 0;
    };
    for (const auto& is : image.symbols) {
        switch (is.kind) {
            case SymbolKind::Function: {
                if (is.value == 0 || !seenFn.insert(is.value).second) break;
                ElfSymbol s;
                s.name = is.name;
                s.value = is.value;
                s.size = is.size;
                s.info = 0x12;  // STB_GLOBAL | STT_FUNC
                s.shndx = shndxOf(is.value);
                functions_.push_back(std::move(s));
                break;
            }
            case SymbolKind::Object: {
                if (is.value == 0 || !seenObj.insert(is.value).second) break;
                ElfSymbol s;
                s.name = is.name;
                s.value = is.value;
                s.size = is.size;
                s.info = 0x11;  // STB_GLOBAL | STT_OBJECT
                s.shndx = shndxOf(is.value);
                objects_.push_back(std::move(s));
                break;
            }
            case SymbolKind::String:
                strings_.push_back({is.value, is.demangled});
                break;
            case SymbolKind::External:
            case SymbolKind::Label:
                break;  // externals via imports below; labels dropped
        }
    }
    std::sort(functions_.begin(), functions_.end(),
              [](const ElfSymbol& a, const ElfSymbol& b) {
                  if (a.value != b.value) return a.value < b.value;
                  return a.size > b.size;
              });
    std::sort(objects_.begin(), objects_.end(),
              [](const ElfSymbol& a, const ElfSymbol& b) {
                  return a.value < b.value;
              });
    std::sort(strings_.begin(), strings_.end(),
              [](const ElfString& a, const ElfString& b) {
                  return a.addr < b.addr;
              });
    functionPtrs_.reserve(functions_.size());
    for (const auto& s : functions_) functionPtrs_.push_back(&s);

    // ---- externals: imports first (canonical order), then any
    // kind==External entries in symbols[] not already listed (PE/Mach-O
    // push imports to both; ELF64 to both as well). Dedup by name.
    std::unordered_map<std::string, uint32_t> extIndex;
    const auto addExternal = [&](const std::string& name) {
        if (name.empty() || extIndex.count(name)) return;
        extIndex.emplace(name, static_cast<uint32_t>(externals_.size()));
        externals_.push_back({name, false});
    };
    for (const auto& is : image.imports)
        if (is.kind == SymbolKind::External) addExternal(is.name);
    for (const auto& is : image.symbols)
        if (is.kind == SymbolKind::External) addExternal(is.name);

    // `function` approximation: a symbol targeted by a JumpSlot relocation
    // is call-shaped (mirrors ElfFile's JUMP_SLOT -> function rule).
    {
        std::unordered_set<std::string> fnNames;
        for (const auto& r : image.relocations) {
            if (r.kind == RelocKind::JumpSlot && !r.symbol.empty())
                fnNames.insert(r.symbol);
        }
        for (auto& e : externals_) {
            if (fnNames.count(e.name)) e.function = true;
        }
    }

    // ---- externAt(): absolute-address relocation slots ----
    for (const auto& r : image.relocations) {
        if (r.symbol.empty()) continue;
        if (r.kind != RelocKind::Absolute32 &&
            r.kind != RelocKind::Absolute64 &&
            r.kind != RelocKind::JumpSlot)
            continue;
        const auto it = extIndex.find(r.symbol);
        if (it == extIndex.end()) continue;
        // JUMP_SLOT carries no meaningful addend (S only) — mirror
        // ElfFile::applyRelocations' zeroing.
        const int32_t add =
            r.kind == RelocKind::JumpSlot
                ? 0
                : static_cast<int32_t>(
                      r.addend < std::numeric_limits<int32_t>::min()
                          ? std::numeric_limits<int32_t>::min()
                          : r.addend > std::numeric_limits<int32_t>::max()
                                ? std::numeric_limits<int32_t>::max()
                                : r.addend);
        externSlots_[r.offset] = {it->second, add};  // last wins
    }
}

std::optional<std::span<const uint8_t>> ImageProgramView::view(
    Addr addr, size_t length) const {
    return image_.view(addr, length);
}

std::optional<uint32_t> ImageProgramView::readU32(Addr addr) const {
    auto bytes = view(addr, 4);
    if (!bytes) return std::nullopt;
    return read32le(bytes->data());
}

std::optional<uint16_t> ImageProgramView::readU16(Addr addr) const {
    auto bytes = view(addr, 2);
    if (!bytes) return std::nullopt;
    return read16le(bytes->data());
}

bool ImageProgramView::isExecutableAddress(Addr addr) const {
    // Same two-pass overlap preference as ElfFile: an exec section wins
    // over a non-exec section listed first.
    for (int pass = 0; pass < 2; ++pass) {
        for (const auto& s : sections_) {
            if (!(s.flags & kShfAlloc)) continue;
            if (pass == 0 && !(s.flags & kShfExecInstr)) continue;
            if (addr >= s.addr && addr - s.addr < s.size) return pass == 0;
        }
    }
    return false;
}

Addr ImageProgramView::sectionEnd(Addr addr) const {
    for (int pass = 0; pass < 2; ++pass) {
        for (const auto& s : sections_) {
            if (!(s.flags & kShfAlloc)) continue;
            if (pass == 0 && !(s.flags & kShfExecInstr)) continue;
            if (addr >= s.addr && addr - s.addr < s.size) {
                // Saturating end (no ELF32 4 GiB clamp — this view also
                // serves 64-bit images).
                const uint64_t end =
                    s.size > std::numeric_limits<uint64_t>::max() - s.addr
                        ? std::numeric_limits<uint64_t>::max()
                        : s.addr + s.size;
                return static_cast<Addr>(end);
            }
        }
    }
    return 0;
}

bool ImageProgramView::rangeFileBacked(uint64_t begin, uint64_t end) const {
    for (const auto& [lo, hi] : fileRanges_) {
        if (lo > begin) break;  // sorted: no later range can cover begin
        if (begin >= lo && end <= hi) return true;
    }
    return false;
}

bool ImageProgramView::isReadOnlyData(Addr addr, size_t length) const {
    const uint64_t begin = addr;
    if (length > std::numeric_limits<uint64_t>::max() - begin) return false;
    const uint64_t end = begin + length;
    bool covered = false;
    for (const auto& s : sections_) {
        if (s.type == kShtNobits || !(s.flags & kShfAlloc)) continue;
        if (s.size > std::numeric_limits<uint64_t>::max() - s.addr) continue;
        if (!(begin >= s.addr && end <= s.addr + s.size)) continue;
        // Any writable or executable section covering the range makes the
        // bytes mutable or code — same veto as ElfFile::isReadOnlyData.
        if (s.flags & (kShfWrite | kShfExecInstr)) return false;
        // The backing bytes must be real file image, not zero-fill.
        if (!rangeFileBacked(begin, end)) continue;
        covered = true;
    }
    return covered;
}

const ElfSymbol* ImageProgramView::functionAt(Addr addr) const {
    for (const auto& s : functions_) {
        if (s.value == addr) return &s;
    }
    for (const auto& s : functions_) {
        if (s.size != 0 && addr > s.value && addr - s.value < s.size)
            return &s;
    }
    return nullptr;
}

const ElfSymbol* ImageProgramView::objectAt(Addr addr) const {
    for (const auto& s : objects_) {
        if (s.value == addr) return &s;
    }
    for (const auto& s : objects_) {
        if (s.size != 0 && addr > s.value && addr - s.value < s.size)
            return &s;
    }
    return nullptr;
}

const ElfString* ImageProgramView::stringAt(Addr addr) const {
    auto it = std::lower_bound(strings_.begin(), strings_.end(), addr,
        [](const ElfString& s, Addr a) { return s.addr < a; });
    if (it != strings_.end() && it->addr == addr) return &*it;
    // Interior reference resolves to the containing string (same rule as
    // ElfFile::stringAt).
    if (it != strings_.begin()) {
        const ElfString& prev = *(it - 1);
        const uint64_t len = static_cast<uint64_t>(prev.text.size());
        if (addr >= prev.addr && addr - prev.addr < len) return &prev;
    }
    return nullptr;
}

const ElfExternal* ImageProgramView::externAt(Addr addr,
                                              int32_t* addend) const {
    const auto it = externSlots_.find(addr);
    if (it == externSlots_.end() ||
        it->second.first >= externals_.size())
        return nullptr;
    if (addend) *addend = it->second.second;
    return &externals_[it->second.first];
}

}  // namespace dc
