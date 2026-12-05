#include "cli_internal.hpp"

#include "dc/db.hpp"
#include "dc/image.hpp"
#include "dc/search.hpp"

#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <regex>

namespace dc {
namespace clidetail {

namespace {

int hexDigitValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

constexpr size_t kSearchHitCap = 1000;

// ELF SHF_EXECINSTR (elf.cpp keeps its own copy; this file only needs the
// bit for "decode this section as instructions").
constexpr uint32_t kShfExecInstr = 0x4;

// Strips one pair of surrounding double quotes: str:"hello" and re:"a.*"
// accept the shell-quoting form; the quotes are not part of the pattern.
std::string unquote(const std::string& s) {
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"')
        return s.substr(1, s.size() - 2);
    return s;
}

// imm: operand — optional sign, then 0x-hex or decimal. Range-checked to
// int32_t (the Insn::imm field width).
bool parseImmValue(const std::string& s, int32_t& out) {
    size_t i = 0;
    bool neg = false;
    if (i < s.size() && (s[i] == '+' || s[i] == '-')) {
        neg = s[i] == '-';
        ++i;
    }
    if (i >= s.size()) return false;
    const bool hex = i + 2 <= s.size() && s[i] == '0' &&
                     (s[i + 1] == 'x' || s[i + 1] == 'X');
    uint64_t v = 0;
    if (hex) {
        i += 2;
        if (i >= s.size()) return false;
        for (; i < s.size(); ++i) {
            const int d = hexDigitValue(s[i]);
            if (d < 0) return false;
            v = v * 16 + static_cast<uint64_t>(d);
            if (v > 0x80000000ull) return false;
        }
    } else {
        for (; i < s.size(); ++i) {
            if (s[i] < '0' || s[i] > '9') return false;
            v = v * 10 + static_cast<uint64_t>(s[i] - '0');
            if (v > 0x80000000ull) return false;
        }
    }
    const int64_t sv = neg ? -static_cast<int64_t>(v)
                           : static_cast<int64_t>(v);
    if (sv < INT32_MIN || sv > INT32_MAX) return false;
    out = static_cast<int32_t>(sv);
    return true;
}

bool instructionMatches(const SearchSpec& spec,
                        const IArchBackend& backend,
                        const SearchInstruction& hit) {
    switch (spec.kind) {
        case SearchKind::Imm: {
            const bool nativeImm = backend.archId() == ArchId::RV32 ||
                                   backend.archId() == ArchId::RV64;
            if (nativeImm && hit.decoded.insn.imm == spec.imm) return true;
            return searchTextHasImmediate(hit.text, spec.imm);
        }
        case SearchKind::Mn: {
            const bool riscv = backend.archId() == ArchId::RV32 ||
                               backend.archId() == ArchId::RV64;
            const std::string mnemonic =
                riscv ? dc::insnName(hit.decoded.insn.id)
                      : searchFormattedMnemonic(hit.text);
            return spec.mnPrefix
                       ? mnemonic.compare(0, spec.text.size(), spec.text) == 0
                       : mnemonic == spec.text;
        }
        case SearchKind::Re:
            return std::regex_search(hit.text, spec.re);
        default:
            return false;
    }
}

// Resolves a byte-search hit address to (name, symbol-addr) using the
// same order as --xrefs: function, named object, discovered string.
std::pair<std::string, Addr> elfHitSymbol(const dc::ProgramView& view,
                                           Addr addr) {
    if (const dc::ElfSymbol* sym = view.functionAt(addr))
        return {sym->name, sym->value};
    if (const dc::ElfSymbol* obj = view.objectAt(addr))
        return {obj->name, obj->value};
    if (const dc::ElfString* str = view.stringAt(addr))
        return {"str_" + hexPlain(str->addr), str->addr};
    return {"", 0};
}

void printHitSymbol(std::ostream& os, const std::string& sym, Addr symAddr,
                    Addr addr) {
    if (sym.empty()) return;
    os << ' ' << sym;
    if (addr != symAddr) os << '+' << hexPlain(addr - symAddr);
}

// Invokes fn(offset) for every masked-pattern match in `data`.
template <typename F>
void forEachByteMatch(std::span<const uint8_t> data, const SearchPattern& pat,
                      F&& fn) {
    const size_t len = pat.value.size();
    if (data.size() < len) return;
    const uint8_t* d = data.data();
    const size_t last = data.size() - len;
    for (size_t i = 0; i <= last; ++i) {
        bool match = true;
        for (size_t j = 0; j < len; ++j) {
            if (((d[i + j] ^ pat.value[j]) & pat.mask[j]) != 0) {
                match = false;
                break;
            }
        }
        if (match) fn(i);
    }
}

// Invokes fn(offset) for every substring match of `needle` in `data`.
template <typename F>
void forEachStrMatch(std::span<const uint8_t> data,
                     const std::string& needle, F&& fn) {
    const size_t nlen = needle.size();
    if (nlen == 0 || data.size() < nlen) return;
    const uint8_t* d = data.data();
    const size_t last = data.size() - nlen;
    for (size_t i = 0; i <= last; ++i) {
        if (std::memcmp(d + i, needle.data(), nlen) == 0) fn(i);
    }
}

void printMoreTrailer(uint64_t hits, size_t printed) {
    if (hits > printed) {
        std::cout << "... " << (hits - printed) << " more\n";
    }
}

}  // namespace

bool parseSearchPattern(const std::string& spec, SearchPattern& out,
                        std::string& error) {
    std::string digits;
    digits.reserve(spec.size());
    for (char c : spec) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;
        digits += c;
    }
    if (digits.empty()) {
        error = "empty pattern";
        return false;
    }
    if (digits.size() % 2 != 0) {
        error = "pattern has an odd number of hex digits";
        return false;
    }
    if (digits.size() / 2 > 4096) {
        error = "pattern too long (max 4096 bytes)";
        return false;
    }
    out.value.clear();
    out.mask.clear();
    for (size_t i = 0; i < digits.size(); i += 2) {
        const char hi = digits[i];
        const char lo = digits[i + 1];
        const bool hiWild = hi == '?';
        const bool loWild = lo == '?';
        const int hv = hiWild ? 0 : hexDigitValue(hi);
        const int lv = loWild ? 0 : hexDigitValue(lo);
        if ((!hiWild && hv < 0) || (!loWild && lv < 0)) {
            error = "invalid pattern character(s) '" + digits.substr(i, 2) + "'";
            return false;
        }
        out.value.push_back(static_cast<uint8_t>((hv << 4) | lv));
        out.mask.push_back(static_cast<uint8_t>(
            (hiWild ? 0x0 : 0xF) << 4 | (loWild ? 0x0 : 0xF)));
    }
    return true;
}

bool parseSearchSpec(const std::string& spec, SearchSpec& out,
                     std::string& error) {
    out = SearchSpec{};
    const size_t colon = spec.find(':');
    if (colon == std::string::npos) {
        // Bare hex = masked byte pattern (backward compatible).
        if (!parseSearchPattern(spec, out.bytes, error)) return false;
        out.kind = SearchKind::Bytes;
        return true;
    }
    const std::string prefix = spec.substr(0, colon);
    const std::string payload = spec.substr(colon + 1);
    if (payload.empty()) {
        error = "empty pattern after '" + prefix + ":'";
        return false;
    }
    if (prefix == "bytes") {
        if (!parseSearchPattern(payload, out.bytes, error)) return false;
        out.kind = SearchKind::Bytes;
        return true;
    }
    if (prefix == "str") {
        out.kind = SearchKind::Str;
        out.text = unquote(payload);
        if (out.text.empty()) {
            error = "empty str: pattern";
            return false;
        }
        return true;
    }
    if (prefix == "imm") {
        if (!parseImmValue(payload, out.imm)) {
            error = "invalid imm value '" + payload +
                    "' (expected [+-]decimal or 0x-hex)";
            return false;
        }
        out.kind = SearchKind::Imm;
        return true;
    }
    if (prefix == "mn") {
        std::string name = unquote(payload);
        out.mnPrefix = !name.empty() && name.back() == '*';
        if (out.mnPrefix) name.pop_back();
        // insnName() spellings are [a-z0-9._] only (sext.b, add.uw, ...).
        bool nameOk = !name.empty();
        for (char c : name) {
            const bool ok = (c >= 'a' && c <= 'z') ||
                            (c >= '0' && c <= '9') || c == '.' || c == '_';
            if (!ok) nameOk = false;
        }
        if (!nameOk) {
            error = "invalid mn: mnemonic '" + name + "'";
            return false;
        }
        out.text = name;
        out.kind = SearchKind::Mn;
        return true;
    }
    if (prefix == "re") {
        const std::string src = unquote(payload);
        if (src.empty()) {
            error = "empty re: pattern";
            return false;
        }
        try {
            out.re = std::regex(src);
        } catch (const std::regex_error& e) {
            error = std::string("invalid regex: ") + e.what();
            return false;
        }
        out.kind = SearchKind::Re;
        return true;
    }
    error = "unknown --search prefix '" + prefix +
            "' (expected bytes|str|imm|mn|re)";
    return false;
}

// Scans every allocated, file-backed section (optionally restricted to one
// section name) and prints `0xADDR: <bytes>  [section] <symbol>` per hit.
// Output is capped at kSearchHitCap lines plus a "... N more" trailer; the
// hit count is still exact.
void runByteSearch(const dc::ElfFile& elf, const SearchPattern& pat,
                   const std::optional<std::string>& onlySection) {
    const size_t len = pat.value.size();
    uint64_t hits = 0;
    size_t printed = 0;
    for (const auto& sec : elf.sections()) {
        if (onlySection && sec.name != *onlySection) continue;
        auto bytes = elf.sectionImage(sec);
        if (!bytes) continue;
        forEachByteMatch(*bytes, pat, [&](size_t i) {
            ++hits;
            if (printed >= kSearchHitCap) return;
            ++printed;
            const Addr addr =
                static_cast<Addr>(static_cast<uint64_t>(sec.addr) + i);
            std::cout << hexAddr(addr) << ": ";
            for (size_t j = 0; j < len; ++j) {
                char buf[4];
                std::snprintf(buf, sizeof(buf), "%02x ", (*bytes)[i + j]);
                std::cout << buf;
            }
            const auto [symName, symAddr] = elfHitSymbol(elf, addr);
            std::cout << " [" << sec.name << ']';
            printHitSymbol(std::cout, symName, symAddr, addr);
            std::cout << "\n";
        });
    }
    printMoreTrailer(hits, printed);
}

// str: substring search over the same section set as the byte search.
void runStrSearch(const dc::ElfFile& elf, const std::string& needle,
                  const std::optional<std::string>& onlySection) {
    uint64_t hits = 0;
    size_t printed = 0;
    const size_t nlen = needle.size();
    for (const auto& sec : elf.sections()) {
        if (onlySection && sec.name != *onlySection) continue;
        auto bytes = elf.sectionImage(sec);
        if (!bytes || bytes->size() < nlen) continue;
        const uint8_t* data = bytes->data();
        const size_t size = bytes->size();
        forEachStrMatch(*bytes, needle, [&](size_t i) {
            ++hits;
            if (printed >= kSearchHitCap) return;
            ++printed;
            const Addr addr = static_cast<Addr>(sec.addr + i);
            // Printable context window around the hit.
            size_t ctxLo = i;
            size_t back = 0;
            while (ctxLo > 0 && back < 16 && data[ctxLo - 1] >= 0x20 &&
                   data[ctxLo - 1] <= 0x7e) {
                --ctxLo;
                ++back;
            }
            size_t ctxHi = i + nlen;
            size_t fwd = 0;
            while (ctxHi < size && fwd < 16 && data[ctxHi] >= 0x20 &&
                   data[ctxHi] <= 0x7e) {
                ++ctxHi;
                ++fwd;
            }
            std::cout << hexAddr(addr) << ": \"";
            for (size_t j = ctxLo; j < ctxHi; ++j) {
                const uint8_t c = data[j];
                if (c == '"' || c == '\\') {
                    std::cout << '\\' << static_cast<char>(c);
                } else {
                    std::cout << static_cast<char>(c);
                }
            }
            std::cout << "\" [" << sec.name << ']';
            const auto [symName, symAddr] = elfHitSymbol(elf, addr);
            printHitSymbol(std::cout, symName, symAddr, addr);
            std::cout << "\n";
        });
    }
    printMoreTrailer(hits, printed);
}

// imm:/mn:/re: — linear decode scan over executable sections (or the single
// --search-in section, decoded regardless of its flags). Hits print
// `0xADDR: <disasmText>  [section] <symbol>`.
void runInsnSearch(const dc::ElfFile& elf, const SearchSpec& spec,
                   const std::optional<std::string>& onlySection) {
    uint64_t hits = 0;
    size_t printed = 0;
    const IArchBackend& backend = rv32Backend();
    for (const auto& sec : elf.sections()) {
        if (onlySection) {
            if (sec.name != *onlySection) continue;
        } else if (!(sec.flags & kShfExecInstr)) {
            continue;
        }
        auto bytes = elf.sectionImage(sec);
        if (!bytes || bytes->size() < 2) continue;
        scanSearchInstructions(
            backend, sec.addr, *bytes, [&](const SearchInstruction& hit) {
                if (!instructionMatches(spec, backend, hit)) return;
                ++hits;
                if (printed >= kSearchHitCap) return;
                ++printed;
                const Addr addr = hit.decoded.insn.pc;
                const auto [symName, symAddr] = elfHitSymbol(elf, addr);
                std::cout << hexAddr(addr) << ": " << hit.text << " [" << sec.name
                          << ']';
                printHitSymbol(std::cout, symName, symAddr, addr);
                std::cout << "\n";
            });
    }
    printMoreTrailer(hits, printed);
}

void runSearch(const dc::ElfFile& elf, const SearchSpec& spec,
               const std::optional<std::string>& onlySection) {
    switch (spec.kind) {
        case SearchKind::Bytes:
            runByteSearch(elf, spec.bytes, onlySection);
            break;
        case SearchKind::Str:
            runStrSearch(elf, spec.text, onlySection);
            break;
        case SearchKind::Imm:
        case SearchKind::Mn:
        case SearchKind::Re:
            runInsnSearch(elf, spec, onlySection);
            break;
    }
}

namespace {

// File-backed bytes for an allocated image section. BinaryImage::view()
// includes a segment's zero-filled memsz tail, so clamp the result to filesz
// to preserve ElfFile::sectionImage() search semantics.
std::optional<std::span<const uint8_t>> imageSectionBytes(
    const BinaryImage& img, const ImageSection& sec) {
    if (!sec.fileBacked || sec.perms == static_cast<Perm>(0) || sec.size == 0)
        return std::nullopt;
    const ImageSegment* seg = img.segmentAt(sec.addr);
    if (!seg || sec.addr < seg->vaddr) return std::nullopt;
    const Addr offset = sec.addr - seg->vaddr;
    if (offset > seg->filesz) return std::nullopt;
    const uint64_t length = std::min<uint64_t>(sec.size, seg->filesz - offset);
    if (length > static_cast<uint64_t>(SIZE_MAX)) return std::nullopt;
    return img.view(sec.addr, static_cast<size_t>(length));
}

void runImageByteSearch(const BinaryImage& img, const ImageProgramView& view,
                        const SearchPattern& pat,
                        const std::optional<std::string>& onlySection) {
    const size_t len = pat.value.size();
    uint64_t hits = 0;
    size_t printed = 0;
    for (const auto& sec : img.sections) {
        if (onlySection && sec.name != *onlySection) continue;
        auto bytes = imageSectionBytes(img, sec);
        if (!bytes) continue;
        forEachByteMatch(*bytes, pat, [&](size_t i) {
            ++hits;
            if (printed >= kSearchHitCap) return;
            ++printed;
            const Addr addr = sec.addr + i;
            std::cout << hexAddr(addr) << ": ";
            for (size_t j = 0; j < len; ++j) {
                char buf[4];
                std::snprintf(buf, sizeof(buf), "%02x ", (*bytes)[i + j]);
                std::cout << buf;
            }
            const auto [symName, symAddr] = elfHitSymbol(view, addr);
            std::cout << " [" << sec.name << ']';
            printHitSymbol(std::cout, symName, symAddr, addr);
            std::cout << "\n";
        });
    }
    printMoreTrailer(hits, printed);
}

void runImageStrSearch(const BinaryImage& img, const ImageProgramView& view,
                       const std::string& needle,
                       const std::optional<std::string>& onlySection) {
    uint64_t hits = 0;
    size_t printed = 0;
    const size_t nlen = needle.size();
    for (const auto& sec : img.sections) {
        if (onlySection && sec.name != *onlySection) continue;
        auto bytes = imageSectionBytes(img, sec);
        if (!bytes || bytes->size() < nlen) continue;
        const uint8_t* data = bytes->data();
        const size_t size = bytes->size();
        forEachStrMatch(*bytes, needle, [&](size_t i) {
            ++hits;
            if (printed >= kSearchHitCap) return;
            ++printed;
            const Addr addr = sec.addr + i;
            size_t ctxLo = i;
            size_t back = 0;
            while (ctxLo > 0 && back < 16 &&
                   data[ctxLo - 1] >= 0x20 && data[ctxLo - 1] <= 0x7e) {
                --ctxLo;
                ++back;
            }
            size_t ctxHi = i + nlen;
            size_t fwd = 0;
            while (ctxHi < size && fwd < 16 &&
                   data[ctxHi] >= 0x20 && data[ctxHi] <= 0x7e) {
                ++ctxHi;
                ++fwd;
            }
            std::cout << hexAddr(addr) << ": \"";
            for (size_t j = ctxLo; j < ctxHi; ++j) {
                const uint8_t c = data[j];
                if (c == '"' || c == '\\') {
                    std::cout << '\\' << static_cast<char>(c);
                } else {
                    std::cout << static_cast<char>(c);
                }
            }
            std::cout << "\" [" << sec.name << ']';
            const auto [symName, symAddr] = elfHitSymbol(view, addr);
            printHitSymbol(std::cout, symName, symAddr, addr);
            std::cout << "\n";
        });
    }
    printMoreTrailer(hits, printed);
}

void runImageInsnSearch(const BinaryImage& img, const ImageProgramView& view,
                        const IArchBackend& backend, const SearchSpec& spec,
                        const std::optional<std::string>& onlySection) {
    uint64_t hits = 0;
    size_t printed = 0;
    for (const auto& sec : img.sections) {
        if (onlySection) {
            if (sec.name != *onlySection) continue;
        } else if (!hasPerm(sec.perms, Perm::Exec)) {
            continue;
        }
        auto bytes = imageSectionBytes(img, sec);
        if (!bytes || bytes->size() < backend.minInsnBytes()) continue;
        scanSearchInstructions(
            backend, sec.addr, *bytes, [&](const SearchInstruction& hit) {
                if (!instructionMatches(spec, backend, hit)) return;
                ++hits;
                if (printed >= kSearchHitCap) return;
                ++printed;
                const Addr addr = hit.decoded.insn.pc;
                const auto [symName, symAddr] = elfHitSymbol(view, addr);
                std::cout << hexAddr(addr) << ": " << hit.text << " [" << sec.name
                          << ']';
                printHitSymbol(std::cout, symName, symAddr, addr);
                std::cout << "\n";
            });
    }
    printMoreTrailer(hits, printed);
}

}  // namespace

int runImageSearch(const BinaryImage& img, const ImageProgramView& view,
                   const SearchSpec& spec,
                   const std::optional<std::string>& onlySection) {
    if (onlySection) {
        const auto it = std::find_if(
            img.sections.begin(), img.sections.end(), [&](const ImageSection& sec) {
                return sec.name == *onlySection;
            });
        if (it == img.sections.end()) {
            std::cerr << "error: --search-in: no such section '" << *onlySection
                      << "'\n";
            return 2;
        }
    }

    const bool insnKind = spec.kind == SearchKind::Imm ||
                          spec.kind == SearchKind::Mn ||
                          spec.kind == SearchKind::Re;
    const IArchBackend* backend = nullptr;
    if (insnKind) {
        backend = backendFor(img.arch());
        if (!backend) {
            std::cerr << "error: --search: no instruction backend for --image "
                         "architecture (arch id "
                      << static_cast<int>(img.arch()) << ")\n";
            return 1;
        }
    }

    switch (spec.kind) {
        case SearchKind::Bytes:
            runImageByteSearch(img, view, spec.bytes, onlySection);
            break;
        case SearchKind::Str:
            runImageStrSearch(img, view, spec.text, onlySection);
            break;
        case SearchKind::Imm:
        case SearchKind::Mn:
        case SearchKind::Re:
            runImageInsnSearch(img, view, *backend, spec, onlySection);
            break;
    }
    return 0;
}

// ---- .reproj database search -------------------------------------------
// --reproj-search FILE PAT [--search-range START END]: the same pattern
// syntax over the database's stored segment bytes (readBytes applies
// recorded byte patches). bytes:/str:/bare-hex scan every Ram segment with
// file bytes; imm:/mn:/re: decode only Perm::Exec segments as RV32.
// Hits print `0xADDR: <payload>  [db] <symbol|function[+off]>` — the db
// segments table carries no section names, so the [section] slot is the
// literal tag "db" (documented gap vs the ELF modes).

namespace {

// Symbol/function name for a db hit: exact symbol row first, then the
// function whose [addr,end) extent contains the hit.
std::string dbHitName(dc::ReprojDb& db,
                      const std::vector<dc::FunctionRow>& fns, Addr addr) {
    if (auto syms = db.symbolsAt(addr); syms && !syms->empty())
        return (*syms)[0].name;
    auto it = std::upper_bound(fns.begin(), fns.end(), addr,
                               [](Addr a, const dc::FunctionRow& f) {
                                   return a < f.addr;
                               });
    if (it != fns.begin()) {
        const dc::FunctionRow& f = *std::prev(it);
        if (f.addr <= addr && f.end != 0 && addr < f.end) {
            if (addr == f.addr) return f.name;
            return f.name + "+" + hexPlain(addr - f.addr);
        }
    }
    return "";
}

}  // namespace

int runReprojSearch(const CliOptions& opt) {
    SearchSpec spec;
    std::string specError;
    if (!parseSearchSpec(opt.reprojSearchPattern, spec, specError)) {
        std::cerr << "error: --reproj-search: " << specError << "\n";
        return 2;
    }

    std::optional<std::pair<Addr, Addr>> range;
    if (opt.searchRangeSet) {
        Addr lo = 0, hi = 0;
        if (!parseAddress(opt.searchRangeStart, lo) ||
            !parseAddress(opt.searchRangeEnd, hi) || lo >= hi) {
            std::cerr << "error: --search-range expects START END addresses "
                         "with START < END\n";
            return 2;
        }
        range = {lo, hi};
    }
    const auto inRange = [&](Addr addr, size_t len) {
        if (!range) return true;
        return addr >= range->first &&
               addr + len <= range->second && addr + len >= addr;
    };

    std::error_code ec;
    if (!std::filesystem::exists(opt.reprojSearchPath, ec) || ec) {
        std::cerr << "error: --reproj-search: no such file '"
                  << opt.reprojSearchPath << "'\n";
        return 1;
    }
    auto opened = dc::ReprojDb::open(opt.reprojSearchPath);
    if (!opened) {
        std::cerr << "error: " << opened.error << "\n";
        return 1;
    }
    dc::ReprojDb db = std::move(opened.value);

    // The decoder is RV32-only; refuse to silently mis-decode other arches.
    if (auto archMeta = db.getMeta("arch"); archMeta && archMeta->has_value()) {
        char* endp = nullptr;
        const long archId = std::strtol((*archMeta)->c_str(), &endp, 10);
        if (endp && *endp == '\0' && archId !=
                static_cast<long>(dc::ArchId::RV32)) {
            std::cerr << "error: --reproj-search: database arch is not RV32\n";
            return 1;
        }
    }

    auto segs = db.segments();
    if (!segs) {
        std::cerr << "error: " << segs.error << "\n";
        return 1;
    }
    auto fns = db.functions();
    if (!fns) {
        std::cerr << "error: " << fns.error << "\n";
        return 1;
    }

    const bool insnKind = spec.kind == SearchKind::Imm ||
                          spec.kind == SearchKind::Mn ||
                          spec.kind == SearchKind::Re;
    uint64_t hits = 0;
    size_t printed = 0;

    for (const auto& seg : *segs) {
        if (seg.space != dc::AddrSpace::Ram || seg.filesz == 0) continue;
        if (insnKind && !dc::hasPerm(seg.perms, dc::Perm::Exec)) continue;
        if (seg.filesz > static_cast<uint64_t>(SIZE_MAX)) continue;
        auto bytes = db.readBytes(seg.vaddr,
                                  static_cast<size_t>(seg.filesz));
        if (!bytes || !bytes->has_value()) continue;
        const std::vector<uint8_t>& buf = **bytes;
        if (buf.size() < 2) continue;
        const Addr base = seg.vaddr;

        if (!insnKind) {
            if (spec.kind == SearchKind::Bytes) {
                const size_t len = spec.bytes.value.size();
                forEachByteMatch(buf, spec.bytes, [&](size_t i) {
                    const Addr addr = base + i;
                    if (!inRange(addr, len)) return;
                    ++hits;
                    if (printed >= kSearchHitCap) return;
                    ++printed;
                    std::cout << hexAddr(addr) << ": ";
                    for (size_t j = 0; j < len; ++j) {
                        char hx[4];
                        std::snprintf(hx, sizeof(hx), "%02x ", buf[i + j]);
                        std::cout << hx;
                    }
                    std::cout << " [db]";
                    const std::string nm = dbHitName(db, *fns, addr);
                    if (!nm.empty()) std::cout << ' ' << nm;
                    std::cout << "\n";
                });
            } else {  // Str
                const size_t nlen = spec.text.size();
                forEachStrMatch(buf, spec.text, [&](size_t i) {
                    const Addr addr = base + i;
                    if (!inRange(addr, nlen)) return;
                    ++hits;
                    if (printed >= kSearchHitCap) return;
                    ++printed;
                    const uint8_t* data = buf.data();
                    const size_t size = buf.size();
                    size_t ctxLo = i;
                    size_t back = 0;
                    while (ctxLo > 0 && back < 16 &&
                           data[ctxLo - 1] >= 0x20 &&
                           data[ctxLo - 1] <= 0x7e) {
                        --ctxLo;
                        ++back;
                    }
                    size_t ctxHi = i + nlen;
                    size_t fwd = 0;
                    while (ctxHi < size && fwd < 16 &&
                           data[ctxHi] >= 0x20 && data[ctxHi] <= 0x7e) {
                        ++ctxHi;
                        ++fwd;
                    }
                    std::cout << hexAddr(addr) << ": \"";
                    for (size_t j = ctxLo; j < ctxHi; ++j) {
                        const uint8_t c = data[j];
                        if (c == '"' || c == '\\') {
                            std::cout << '\\' << static_cast<char>(c);
                        } else {
                            std::cout << static_cast<char>(c);
                        }
                    }
                    std::cout << "\" [db]";
                    const std::string nm = dbHitName(db, *fns, addr);
                    if (!nm.empty()) std::cout << ' ' << nm;
                    std::cout << "\n";
                });
            }
            continue;
        }

        const IArchBackend& backend = rv32Backend();
        scanSearchInstructions(
            backend, base, buf, [&](const SearchInstruction& hit) {
                if (!instructionMatches(spec, backend, hit)) return;
                const Addr addr = hit.decoded.insn.pc;
                if (!inRange(addr, hit.length)) return;
                ++hits;
                if (printed >= kSearchHitCap) return;
                ++printed;
                std::cout << hexAddr(addr) << ": " << hit.text << " [db]";
                const std::string nm = dbHitName(db, *fns, addr);
                if (!nm.empty()) std::cout << ' ' << nm;
                std::cout << "\n";
            });
    }
    printMoreTrailer(hits, printed);
    if (auto r = db.close(); !r) {
        std::cerr << "error: " << r.error << "\n";
        return 1;
    }
    return 0;
}

}  // namespace clidetail
}  // namespace dc
