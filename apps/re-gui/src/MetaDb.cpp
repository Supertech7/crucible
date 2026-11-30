#include "MetaDb.hpp"

#include "dc/arch.hpp"
#include "dc/emit.hpp"
#include "dc/ir.hpp"
#include "dc/rpcproto.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <unordered_set>

namespace funmeta {
namespace {

constexpr char kMetaFormat[] = "dc-funcmeta";
constexpr uint32_t kMetaVersion = 1;
constexpr size_t kMaxMetaEntries = 1u << 20;
constexpr size_t kMaxMetaPatLen = 4096;
constexpr size_t kMaxMetaNameLen = 1024;

// Json Num or Str -> uint64 ("0x"-hex strings and decimal both parse) —
// same helper as src/cli/metadb.cpp's jsonUint.
bool jsonUint(const dc::Json& j, uint64_t& v) {
    if (j.type == dc::Json::Type::Num) {
        const std::string& raw =
            j.numRaw.empty() ? std::to_string(j.number) : j.numRaw;
        char* end = nullptr;
        v = std::strtoull(raw.c_str(), &end, 0);
        return end != raw.c_str();
    }
    if (j.type == dc::Json::Type::Str) {
        char* end = nullptr;
        v = std::strtoull(j.str.c_str(), &end, 0);
        return end != j.str.c_str() && *end == '\0';
    }
    return false;
}

bool hexDecode(const std::string& s, std::vector<uint8_t>& out) {
    if (s.size() % 2 != 0) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.clear();
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        const int hi = nib(s[i]), lo = nib(s[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

// "sub_" tail parse for the fallback-name gate: all-hex or all-decimal
// digits that must equal `addr` (mirrors parseSubTail in
// src/cli/heuristics.cpp).
bool parseSubTail(const std::string& rest, int base,
                  unsigned long long& out) {
    if (rest.empty()) return false;
    for (char c : rest) {
        const bool ok = base == 16
            ? std::isxdigit(static_cast<unsigned char>(c)) != 0
            : (c >= '0' && c <= '9');
        if (!ok) return false;
    }
    out = std::strtoull(rest.c_str(), nullptr, base);
    return true;
}

// ABI/FP register spellings a generated name must not collide with —
// the GUI port of heuristics.cpp's abiRegSpellings() (rv32 descriptor,
// same default the CLI uses).
const std::unordered_set<std::string>& abiRegSpellings() {
    static const std::unordered_set<std::string> spellings = [] {
        std::unordered_set<std::string> s;
        for (uint32_t r = 0; r < 32; ++r)
            s.insert(dc::regName(r));
        for (uint32_t i = 0; i < dc::rv::FP_COUNT; ++i)
            s.insert(dc::regName(dc::rv::fpRegAt(i)));
        return s;
    }();
    return spellings;
}

}  // namespace

dc::Result<dc::ResigBundle> loadFuncMetaDb(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f)
        return dc::Result<dc::ResigBundle>::failure("cannot open " + path);
    const std::string data((std::istreambuf_iterator<char>(f)),
                           std::istreambuf_iterator<char>());

    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos <= data.size()) {
        const size_t nl = data.find('\n', pos);
        std::string line = data.substr(
            pos, nl == std::string::npos ? std::string::npos : nl - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) lines.push_back(std::move(line));
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    if (lines.empty())
        return dc::Result<dc::ResigBundle>::failure(path + ": empty file");

    dc::Json header;
    if (!dc::JsonParser::parse(lines[0], header) ||
        header.type != dc::Json::Type::Obj)
        return dc::Result<dc::ResigBundle>::failure(
            path + ": bad header JSON");
    const dc::Json* fmt = header.find("format");
    const dc::Json* ver = header.find("version");
    uint64_t version = 0;
    if (!fmt || fmt->type != dc::Json::Type::Str ||
        fmt->str != kMetaFormat || !ver ||
        !jsonUint(*ver, version) || version != kMetaVersion)
        return dc::Result<dc::ResigBundle>::failure(
            path + ": not a dc-funcmeta v1 database");

    if (lines.size() - 1 > kMaxMetaEntries)
        return dc::Result<dc::ResigBundle>::failure(
            path + ": too many entries");

    dc::ResigBundle bundle;
    bundle.version = 2;
    bundle.entries.reserve(lines.size() - 1);
    for (size_t i = 1; i < lines.size(); ++i) {
        dc::Json row;
        if (!dc::JsonParser::parse(lines[i], row) ||
            row.type != dc::Json::Type::Obj)
            return dc::Result<dc::ResigBundle>::failure(
                path + ": bad JSON on line " + std::to_string(i + 1));
        const dc::Json* name = row.find("name");
        const dc::Json* pat = row.find("pat");
        const dc::Json* mask = row.find("mask");
        const dc::Json* crc = row.find("crc");
        const dc::Json* arch = row.find("arch");
        uint64_t crcV = 0, archV = 0;
        if (!name || name->type != dc::Json::Type::Str ||
            name->str.empty() || name->str.size() > kMaxMetaNameLen ||
            !pat || pat->type != dc::Json::Type::Str || !mask ||
            mask->type != dc::Json::Type::Str || !crc ||
            !jsonUint(*crc, crcV) || crcV > 0xFFFF || !arch ||
            !jsonUint(*arch, archV) || archV > 0xFF)
            return dc::Result<dc::ResigBundle>::failure(
                path + ": malformed entry on line " +
                std::to_string(i + 1));
        dc::ResigEntry e;
        e.name = name->str;
        e.arch = static_cast<dc::ArchId>(archV);
        e.crc = static_cast<uint16_t>(crcV);
        if (!hexDecode(pat->str, e.bytes) ||
            !hexDecode(mask->str, e.mask) || e.bytes.empty() ||
            e.bytes.size() > kMaxMetaPatLen ||
            e.mask.size() != e.bytes.size())
            return dc::Result<dc::ResigBundle>::failure(
                path + ": bad pattern on line " + std::to_string(i + 1));
        bundle.entries.push_back(std::move(e));
    }
    return dc::Result<dc::ResigBundle>::success(std::move(bundle));
}

bool isFallbackFuncName(const std::string& name, dc::Addr addr) {
    if (name == "entry") return true;
    if (name.rfind("sub_", 0) != 0) return false;
    std::string rest = name.substr(4);
    // GUI inventory spelling "sub_0x<hex>" — strip the 0x and try hex.
    if (rest.rfind("0x", 0) == 0 || rest.rfind("0X", 0) == 0) {
        rest = rest.substr(2);
        unsigned long long v = 0;
        if (parseSubTail(rest, 16, v) && v == addr) return true;
        return false;
    }
    unsigned long long v = 0;
    if (parseSubTail(rest, 16, v) && v == addr) return true;
    if (parseSubTail(rest, 10, v) && v == addr) return true;
    return false;
}

bool isGeneratedDbName(const std::string& nm) {
    const auto& regSpellings = abiRegSpellings();
    if (regSpellings.count(nm)) return true;
    if (nm == "csr" || nm.rfind("csr_", 0) == 0 ||
        nm.rfind("tmp_", 0) == 0 || nm.rfind("local_", 0) == 0 ||
        nm.rfind("dc_", 0) == 0)
        return true;
    // Emitter-synthesized globals: str_<addr> string objects,
    // sub_<addr> external prototypes (lowercase hexDigits).
    for (const char* p : {"str_", "sub_"}) {
        const size_t plen = std::strlen(p);
        if (nm.rfind(p, 0) == 0 && nm.size() > plen &&
            std::all_of(nm.begin() + static_cast<long>(plen), nm.end(),
                        [](char c) {
                            return (c >= '0' && c <= '9') ||
                                   (c >= 'a' && c <= 'f');
                        }))
            return true;
    }
    const auto us = nm.rfind('_');
    if (us != std::string::npos && us + 1 < nm.size() &&
        std::all_of(nm.begin() + static_cast<long>(us) + 1, nm.end(),
                    [](char c) { return c >= '0' && c <= '9'; })) {
        const std::string base = nm.substr(0, us);
        // Covers x-register and FP-register SSA-split bases.
        if (regSpellings.count(base)) return true;
        if (base.rfind("tmp", 0) == 0) return true;
    }
    return nm.rfind("tmp", 0) == 0 && nm.size() > 3 &&
           std::all_of(nm.begin() + 3, nm.end(),
                       [](char c) { return c >= '0' && c <= '9'; });
}

bool metaExportableName(const std::string& name, dc::Addr addr) {
    if (name.empty()) return false;
    if (isFallbackFuncName(name, addr)) return false;
    if (isGeneratedDbName(name) ||
        isGeneratedDbName(dc::sanitizeName(name)))
        return false;
    return true;
}

std::string hexEncode(const std::vector<uint8_t>& v) {
    static const char* digs = "0123456789abcdef";
    std::string s;
    s.reserve(v.size() * 2);
    for (uint8_t b : v) {
        s += digs[b >> 4];
        s += digs[b & 0x0F];
    }
    return s;
}

}  // namespace funmeta
