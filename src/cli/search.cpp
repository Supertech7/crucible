#include "cli_internal.hpp"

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
        if (!bytes || bytes->size() < len) continue;
        const uint8_t* data = bytes->data();
        const size_t last = bytes->size() - len;
        for (size_t i = 0; i <= last; ++i) {
            bool match = true;
            for (size_t j = 0; j < len; ++j) {
                if (((data[i + j] ^ pat.value[j]) & pat.mask[j]) != 0) {
                    match = false;
                    break;
                }
            }
            if (!match) continue;
            ++hits;
            if (printed >= kSearchHitCap) continue;
            ++printed;
            const uint32_t addr =
                static_cast<uint32_t>(static_cast<uint64_t>(sec.addr) + i);
            std::cout << hexAddr(addr) << ": ";
            for (size_t j = 0; j < len; ++j) {
                char buf[4];
                std::snprintf(buf, sizeof(buf), "%02x ", data[i + j]);
                std::cout << buf;
            }
            // Resolve the containing symbol the same way --xrefs does:
            // function, then named object, then a discovered string.
            std::string symName;
            uint32_t symAddr = 0;
            if (const dc::ElfSymbol* sym = elf.functionAt(addr)) {
                symName = sym->name;
                symAddr = sym->value;
            } else if (const dc::ElfSymbol* obj = elf.objectAt(addr)) {
                symName = obj->name;
                symAddr = obj->value;
            } else if (const dc::ElfString* str = elf.stringAt(addr)) {
                symName = "str_" + hexPlain(str->addr);
                symAddr = str->addr;
            }
            std::cout << " [" << sec.name << ']';
            if (!symName.empty()) {
                std::cout << ' ' << symName;
                if (addr != symAddr)
                    std::cout << '+' << hexPlain(addr - symAddr);
            }
            std::cout << "\n";
        }
    }
    if (hits > printed) {
        std::cout << "... " << (hits - printed) << " more\n";
    }
}

}  // namespace clidetail
}  // namespace dc
