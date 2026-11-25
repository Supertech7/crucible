// GNU ar / COFF static archive (.a / .lib) parser — see include/dc/
// archive.hpp for format coverage and robustness notes.

#include "dc/archive.hpp"

#include <cstring>
#include <filesystem>
#include <fstream>

namespace dc {
namespace {

// Member header is fixed at 60 bytes; magic lines are 8 bytes.
constexpr size_t kHeaderSize = 60;
constexpr size_t kMagicSize = 8;
constexpr char kArMagic[] = "!<arch>\n";
constexpr char kThinMagic[] = "!<thin>\n";

// Field offsets inside the 60-byte member header.
constexpr size_t kNameOff = 0;
constexpr size_t kNameLen = 16;
constexpr size_t kSizeOff = 48;
constexpr size_t kSizeLen = 10;
constexpr size_t kFmagOff = 58;

// Reads a whole file for load(); 4 GiB bound matches the other loaders.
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

// Trims trailing NULs then trailing spaces from a fixed-width header
// field (names are space- or NUL-padded depending on the producer).
std::string trimField(const uint8_t* p, size_t n) {
    size_t end = n;
    while (end > 0 && p[end - 1] == 0) --end;
    while (end > 0 && p[end - 1] == ' ') --end;
    // A '/' may terminate the name (some producers emit "name/   ").
    // Strip at most one trailing slash — but not when it is part of a
    // slash run: "//" (the name table) and "/SYM64/" must survive.
    if (end > 1 && p[end - 1] == '/' && p[end - 2] != '/') --end;
    return std::string(reinterpret_cast<const char*>(p), end);
}

// Parses a decimal ASCII field (size[10], "#1/<len>"). Leading/trailing
// spaces tolerated; any other non-digit fails. Overflow fails.
bool parseDecimal(const uint8_t* p, size_t n, uint64_t& out) {
    size_t i = 0;
    while (i < n && p[i] == ' ') ++i;
    size_t j = n;
    while (j > i && p[j - 1] == ' ') --j;
    if (i == j) return false;
    uint64_t v = 0;
    for (; i < j; ++i) {
        const uint8_t c = p[i];
        if (c < '0' || c > '9') return false;
        const uint64_t d = static_cast<uint64_t>(c - '0');
        if (v > (UINT64_MAX - d) / 10) return false;
        v = v * 10 + d;
    }
    out = v;
    return true;
}

bool isAllDigits(const std::string& s, size_t off) {
    if (off >= s.size()) return false;
    for (size_t i = off; i < s.size(); ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
    }
    return true;
}

bool isSymbolTableName(const std::string& name) {
    return name == "/" || name == "/SYM64/" ||
           name.rfind("/SYM64", 0) == 0 ||
           name == "__.SYMDEF" || name == "__.SYMDEF SORTED" ||
           name.rfind("__.SYMDEF", 0) == 0;
}

// One raw member record collected during the header scan; names are
// resolved in a second pass once the "//" string table is known.
struct RawMember {
    std::string field;        // trimmed 16-byte name field
    uint64_t headerSize = 0;  // size[10] field (includes BSD #1 name bytes)
    uint64_t dataStart = 0;   // offset just past the 60-byte header
    uint64_t headerOffset = 0;
    uint64_t bsdNameLen = 0;  // nonzero when field is "#1/<len>"
    bool thin = false;
};

// Looks up a "/<offset>" reference in the "//" string table. Entries are
// terminated by NUL or by GNU ar's "/\n" pair (the '/' is part of the
// terminator, not the name). Returns false when the table is absent or
// the offset is out of range.
bool lookupLongName(const std::vector<uint8_t>& table, uint64_t off,
                    std::string& out) {
    if (off >= table.size()) return false;
    size_t i = static_cast<size_t>(off);
    size_t end = i;
    while (end < table.size()) {
        if (table[end] == 0) break;
        if (table[end] == '/' && end + 1 < table.size() &&
            table[end + 1] == '\n') {
            break;
        }
        ++end;
    }
    out.assign(reinterpret_cast<const char*>(table.data() + i), end - i);
    return true;
}

}  // namespace

Result<ArchiveFile> ArchiveFile::load(const std::string& path) {
    auto bytes = readWholeFile(path);
    if (!bytes) {
        return Result<ArchiveFile>::failure(bytes.error);
    }
    auto res = parse(std::move(bytes.value), path);
    return res;
}

Result<ArchiveFile> ArchiveFile::parse(std::vector<uint8_t> bytes,
                                      std::string sourcePath) {
    ArchiveFile arc;
    arc.bytes_ = std::move(bytes);
    arc.path_ = sourcePath;
    if (!arc.path_.empty()) {
        std::error_code ec;
        arc.dir_ = std::filesystem::path(arc.path_).parent_path()
                       .generic_string();
        if (arc.dir_.empty()) arc.dir_ = ".";
    }

    const auto& d = arc.bytes_;
    if (d.size() < kMagicSize) {
        return Result<ArchiveFile>::failure(
            "file is too small to be an archive");
    }
    if (std::memcmp(d.data(), kArMagic, kMagicSize) == 0) {
        arc.thin_ = false;
    } else if (std::memcmp(d.data(), kThinMagic, kMagicSize) == 0) {
        arc.thin_ = true;
    } else {
        return Result<ArchiveFile>::failure(
            "not a static archive (missing \"!<arch>\\n\" or \"!<thin>\\n\" "
            "magic)");
    }

    // ---- pass 1: scan member headers ----
    std::vector<RawMember> raw;
    std::vector<uint8_t> nameTable;  // "//" member payload (embedded only)
    uint64_t off = kMagicSize;
    while (off < d.size()) {
        const uint64_t remain = d.size() - off;
        if (remain < kHeaderSize) {
            return Result<ArchiveFile>::failure(
                "truncated member header at offset " +
                std::to_string(off));
        }
        const uint8_t* h = d.data() + off;
        if (h[kFmagOff] != '`' || h[kFmagOff + 1] != '\n') {
            return Result<ArchiveFile>::failure(
                "bad member header magic at offset " +
                std::to_string(off));
        }
        uint64_t size = 0;
        if (!parseDecimal(h + kSizeOff, kSizeLen, size)) {
            return Result<ArchiveFile>::failure(
                "bad member size field at offset " +
                std::to_string(off));
        }
        RawMember m;
        m.field = trimField(h + kNameOff, kNameLen);
        m.headerSize = size;
        m.dataStart = off + kHeaderSize;
        m.headerOffset = off;
        m.thin = arc.thin_;

        // BSD "#1/<len>": the first <len> data bytes are the real name
        // and are included in the header size field. Thin archives store
        // no data, so the extended name cannot be inline — treat the
        // field literally there.
        if (!arc.thin_ && m.field.size() > 3 &&
            m.field.compare(0, 3, "#1/") == 0 &&
            isAllDigits(m.field, 3)) {
            uint64_t nameLen = 0;
            // field is at most 15 chars; parseDecimal bounds are fine.
            const std::string num = m.field.substr(3);
            if (parseDecimal(reinterpret_cast<const uint8_t*>(num.data()),
                             num.size(), nameLen) &&
                nameLen <= size && nameLen <= remain - kHeaderSize) {
                m.bsdNameLen = nameLen;
            }
            // Malformed "#1/" falls through as a literal name — lenient,
            // matching how ar treats unknown name forms.
        }

        raw.push_back(std::move(m));

        // Advance to the next member. Non-thin members occupy
        // 60 + size + even-pad; thin members are header-only (60 bytes,
        // already even).
        if (arc.thin_) {
            off += kHeaderSize;
        } else {
            if (size > d.size() - m.dataStart) {
                return Result<ArchiveFile>::failure(
                    "member data overruns archive at offset " +
                    std::to_string(m.dataStart));
            }
            off = m.dataStart + size + (size & 1);
        }
    }

    // ---- resolve names ----
    // Find the "//" string-table member (embedded archives only) so
    // "/<offset>" references can be resolved.
    for (const auto& m : raw) {
        if (m.field == "//" && !m.thin && m.bsdNameLen == 0 &&
            m.dataStart + m.headerSize <= d.size()) {
            nameTable.assign(d.begin() + static_cast<std::ptrdiff_t>(m.dataStart),
                             d.begin() + static_cast<std::ptrdiff_t>(
                                 m.dataStart + m.headerSize));
            break;
        }
    }

    arc.members_.reserve(raw.size());
    for (const auto& m : raw) {
        ArchiveMemberInfo info;
        info.headerOffset = m.headerOffset;
        info.thin = m.thin;
        info.symbolTable = false;
        info.nameTable = false;

        if (m.bsdNameLen != 0) {
            // Embedded BSD extended name: payload starts after the name
            // bytes; headerSize includes them.
            info.name.assign(
                reinterpret_cast<const char*>(d.data() + m.dataStart),
                static_cast<size_t>(m.bsdNameLen));
            info.offset = m.dataStart + m.bsdNameLen;
            info.size = m.headerSize - m.bsdNameLen;
        } else {
            info.offset = m.dataStart;
            info.size = m.headerSize;
        }

        const std::string& f = m.field;
        if (m.bsdNameLen != 0) {
            // Embedded BSD extended name already set above; the field
            // itself ("#1/<len>") is not a real name.
        } else if (f == "//") {
            info.name = "//";
            info.nameTable = true;
        } else if (f == "/") {
            info.name = "/";
            info.symbolTable = true;
        } else if (f.rfind("/SYM64", 0) == 0 ||
                   f.rfind("__.SYMDEF", 0) == 0) {
            info.name = f;
            info.symbolTable = true;
        } else if (f.size() > 1 && f[0] == '/' &&
                   isAllDigits(f, 1)) {
            // SysV long-name reference "/<offset>" into the "//" table.
            uint64_t nameOff = 0;
            const std::string num = f.substr(1);
            if (parseDecimal(
                    reinterpret_cast<const uint8_t*>(num.data()),
                    num.size(), nameOff) &&
                lookupLongName(nameTable, nameOff, info.name)) {
                // resolved
            } else {
                info.name = f;  // unresolved: keep the raw reference
            }
        } else {
            info.name = f;
        }
        // A resolved long name can still be a special member (e.g. a
        // table-resident "__.SYMDEF"); re-check on the final name.
        if (!info.nameTable && !info.symbolTable &&
            isSymbolTableName(info.name)) {
            info.symbolTable = true;
        }
        arc.members_.push_back(std::move(info));
    }

    return Result<ArchiveFile>::success(std::move(arc));
}

Result<std::vector<uint8_t>> ArchiveFile::memberBytes(size_t index) const {
    if (index >= members_.size()) {
        return Result<std::vector<uint8_t>>::failure(
            "archive member index " + std::to_string(index) +
            " out of range");
    }
    return memberBytes(members_[index]);
}

Result<std::vector<uint8_t>> ArchiveFile::memberBytes(
    const std::string& name) const {
    for (const auto& m : members_) {
        if (m.name == name) return memberBytes(m);
    }
    return Result<std::vector<uint8_t>>::failure(
        "no archive member named '" + name + "'");
}

Result<std::vector<uint8_t>> ArchiveFile::memberBytes(
    const ArchiveMemberInfo& m) const {
    if (m.thin) {
        auto p = memberPath(m);
        if (!p) {
            return Result<std::vector<uint8_t>>::failure(p.error);
        }
        return readWholeFile(*p);
    }
    // Bounds-check the payload range inside the archive bytes.
    if (m.offset > bytes_.size() ||
        m.size > bytes_.size() - m.offset) {
        return Result<std::vector<uint8_t>>::failure(
            "archive member '" + m.name + "' payload out of range");
    }
    return Result<std::vector<uint8_t>>::success(
        std::vector<uint8_t>(bytes_.begin() +
                                 static_cast<std::ptrdiff_t>(m.offset),
                             bytes_.begin() +
                                 static_cast<std::ptrdiff_t>(m.offset +
                                                             m.size)));
}

Result<std::string> ArchiveFile::memberPath(
    const ArchiveMemberInfo& m) const {
    if (!m.thin) {
        return Result<std::string>::failure(
            "member '" + m.name + "' is embedded, not a path reference");
    }
    if (m.name.empty()) {
        return Result<std::string>::failure(
            "thin archive member has an empty path");
    }
    std::filesystem::path p(m.name);
    if (p.is_absolute()) {
        return Result<std::string>::success(p.generic_string());
    }
    if (!dir_.empty()) {
        p = std::filesystem::path(dir_) / p;
    }
    // Lexically normalize so ".." segments resolve deterministically
    // (no filesystem access required).
    p = p.lexically_normal();
    return Result<std::string>::success(p.generic_string());
}

}  // namespace dc
