#include "cli_internal.hpp"

#include "dc/db.hpp"
#include "dc/image.hpp"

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

// Character that may not border a rendered immediate inside disasmText:
// alphanumerics, '_', '.', and the sign characters (so "5" does not match
// inside "-5" or "a5").
bool isImmBoundaryBlocker(char c) {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '_' || c == '.' || c == '-' ||
           c == '+';
}

bool textHasToken(const std::string& text, const std::string& tok) {
    if (tok.empty()) return false;
    for (size_t p = text.find(tok); p != std::string::npos;
         p = text.find(tok, p + 1)) {
        const size_t e = p + tok.size();
        const bool leftOk = p == 0 || !isImmBoundaryBlocker(text[p - 1]);
        const bool rightOk =
            e >= text.size() || !isImmBoundaryBlocker(text[e]);
        if (leftOk && rightOk) return true;
    }
    return false;
}

// imm: match semantics — the decoded Insn::imm field equals the operand,
// OR the operand's decimal/hex rendering appears as a standalone token in
// disasmText (covers immediates printed inside operands that Insn::imm
// does not carry verbatim, e.g. absolute jump/branch targets).
bool immMatches(const dc::Insn& insn, int32_t want,
                const std::string& text) {
    if (insn.imm == want) return true;
    if (textHasToken(text, std::to_string(want))) return true;
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%x",
                  static_cast<uint32_t>(want));
    return textHasToken(text, buf);
}

// Resolves a byte-search hit address to (name, symbol-addr) using the
// same order as --xrefs: function, named object, discovered string.
std::pair<std::string, Addr> elfHitSymbol(const dc::ElfFile& elf, Addr addr) {
    if (const dc::ElfSymbol* sym = elf.functionAt(addr))
        return {sym->name, sym->value};
    if (const dc::ElfSymbol* obj = elf.objectAt(addr))
        return {obj->name, obj->value};
    if (const dc::ElfString* str = elf.stringAt(addr))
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

// Linear RV32C-aware instruction scan over `bytes` mapped at `base`.
// RV32-ONLY by construction: inputs are dc::ElfFile (arch() == RV32
// always) and the insn:/mn:/re: modes decode with the RV32 decodeInsn/
// disasmText/insnName helpers; non-RV32 images have no CLI path here.
// Feeds decodeInsn a 4-byte little-endian word when >=4 bytes remain (the
// decoder itself recognizes RVC halfwords via the low two bits and sets
// insn.length = 2), otherwise the trailing 2 bytes zero-extended. On
// decode failure the scan resyncs two bytes later (halfword step); on
// success it advances by insn.length.
template <typename F>
void scanInsnBytes(Addr base, std::span<const uint8_t> bytes, F&& emit) {
    const size_t n = bytes.size();
    size_t pos = 0;
    while (pos + 2 <= n) {
        const size_t avail = n - pos;
        uint32_t word = 0;
        if (avail >= 4) {
            word = static_cast<uint32_t>(bytes[pos]) |
                   (static_cast<uint32_t>(bytes[pos + 1]) << 8) |
                   (static_cast<uint32_t>(bytes[pos + 2]) << 16) |
                   (static_cast<uint32_t>(bytes[pos + 3]) << 24);
        } else {
            word = static_cast<uint32_t>(bytes[pos]) |
                   (static_cast<uint32_t>(bytes[pos + 1]) << 8);
        }
        // A 32-bit insn needs all four bytes; a truncated tail is not one.
        if ((word & 3u) == 3u && avail < 4) break;
        dc::Insn insn;
        const bool ok = dc::decodeInsn(base + pos, word, insn).ok &&
                        insn.length != 0 && insn.length <= avail;
        if (!ok) {
            pos += 2;
            continue;
        }
        emit(insn);
        pos += insn.length;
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
    for (const auto& sec : elf.sections()) {
        if (onlySection) {
            if (sec.name != *onlySection) continue;
        } else if (!(sec.flags & kShfExecInstr)) {
            continue;
        }
        auto bytes = elf.sectionImage(sec);
        if (!bytes || bytes->size() < 2) continue;
        scanInsnBytes(sec.addr, *bytes, [&](const dc::Insn& insn) {
            const std::string text = dc::disasmText(insn);
            bool match = false;
            switch (spec.kind) {
                case SearchKind::Imm:
                    match = immMatches(insn, spec.imm, text);
                    break;
                case SearchKind::Mn: {
                    const char* nm = dc::insnName(insn.id);
                    const size_t nl = spec.text.size();
                    match = spec.mnPrefix
                                ? std::strncmp(nm, spec.text.c_str(), nl) == 0
                                : std::strcmp(nm, spec.text.c_str()) == 0;
                    break;
                }
                case SearchKind::Re:
                    match = std::regex_search(text, spec.re);
                    break;
                default:
                    break;
            }
            if (!match) return;
            ++hits;
            if (printed >= kSearchHitCap) return;
            ++printed;
            const Addr addr = insn.pc;
            const auto [symName, symAddr] = elfHitSymbol(elf, addr);
            std::cout << hexAddr(addr) << ": " << text << " [" << sec.name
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

        scanInsnBytes(base, buf, [&](const dc::Insn& insn) {
            const std::string text = dc::disasmText(insn);
            bool match = false;
            switch (spec.kind) {
                case SearchKind::Imm:
                    match = immMatches(insn, spec.imm, text);
                    break;
                case SearchKind::Mn: {
                    const char* nm = dc::insnName(insn.id);
                    const size_t nl = spec.text.size();
                    match = spec.mnPrefix
                                ? std::strncmp(nm, spec.text.c_str(), nl) == 0
                                : std::strcmp(nm, spec.text.c_str()) == 0;
                    break;
                }
                case SearchKind::Re:
                    match = std::regex_search(text, spec.re);
                    break;
                default:
                    break;
            }
            if (!match) return;
            const Addr addr = insn.pc;
            if (!inRange(addr, insn.length)) return;
            ++hits;
            if (printed >= kSearchHitCap) return;
            ++printed;
            std::cout << hexAddr(addr) << ": " << text << " [db]";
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
