#include "dc/project.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <set>
#include <span>
#include <unordered_map>
#include <utility>

namespace dc {
namespace {

// Binary layout (all integers little-endian):
//   "DCPJ" u32 version(=4)
//   repeated sections: u32 tag, u32 count, records...
// Section tags:
//   1 symbolNames   rec: u32 addr, str name
//   2 typeOverrides rec: u32 addr, sigOverride
//   3 structOverrides rec: u32 addr, u32 nregs,
//                        regrec: u32 reg, structOverride
//   4 regNames      rec: u32 addr, u32 nregs, (u32 reg, str name)[n]
//   5 frameSlots    rec: u32 addr, u32 nslots, slotrec[n]
//   6 sourceLocs    rec: u32 addr, str file, i32 line
//   7 lineMarks     rec: u32 addr, u32 nmarks, markrec[n]
//   8 elfFingerprint rec: u64 fingerprint            (version >= 2)
//   9 externalRenames rec: str oldName, str newName  (version >= 2;
//                        order is significant — chained renames replay
//                        in sequence)
// sigOverride:    u8 returnsValue, u8 hasRetType, str retType,
//                 u8 hasParams, u32 nparams, str params[n],
//                 [v3] u8 variadic
// structOverride: str name, u32 nmembers, memberrec[n]
// memberrec:      str name, i64 offset, i32 width, str type,
//                 [v4] i64 bitOffset, i32 bitSize
// slotrec:        i64 fbreg, str name, str type, i32 width, u8 isParam,
//                 str structName, u32 nmembers, memberrec[n], i32 structSize
// markrec:        u32 addr, str file, i32 line
// `str` = u32 length + raw bytes (length may be 0).
constexpr char kMagic[4] = {'D', 'C', 'P', 'J'};
// Version 2 adds the elfFingerprint (8) and externalRenames (9) sections.
// Version 3 adds the variadic flag to each sigOverride record.
// Version 4 adds bitOffset/bitSize to each struct member record (DWARF
// bitfields). Version-1..3 files remain valid: every section is optional
// and the reader tolerates their absence; member records written by older
// versions simply lack the trailing bitfield fields.
constexpr uint32_t kVersion = 4;
constexpr uint32_t kSecSymbols = 1;
constexpr uint32_t kSecTypes = 2;
constexpr uint32_t kSecStructs = 3;
constexpr uint32_t kSecRegNames = 4;
constexpr uint32_t kSecFrameSlots = 5;
constexpr uint32_t kSecSourceLocs = 6;
constexpr uint32_t kSecLineMarks = 7;
constexpr uint32_t kSecElfFingerprint = 8;
constexpr uint32_t kSecExternalRenames = 9;

struct Writer {
    std::vector<uint8_t> buf;

    void u8(uint8_t v) { buf.push_back(v); }
    // Takes uint64_t so Addr keys convert without narrowing; only the low
    // 32 bits are written — the on-disk format is unchanged.
    void u32(uint64_t v) {
        for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
    void u64(uint64_t v) {
        for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
    void i64(int64_t v) { u64(static_cast<uint64_t>(v)); }
    void i32(int32_t v) { u32(static_cast<uint32_t>(v)); }
    void str(const std::string& s) {
        u32(static_cast<uint32_t>(s.size()));
        buf.insert(buf.end(), s.begin(), s.end());
    }
};

void putMembers(Writer& w, const std::vector<StructMemberOverride>& members) {
    w.u32(static_cast<uint32_t>(members.size()));
    for (const auto& m : members) {
        w.str(m.name);
        w.i64(m.offset);
        w.i32(m.width);
        w.str(m.type);
        w.i64(m.bitOffset);
        w.i32(m.bitSize);
    }
}

void putStructOverride(Writer& w, const StructOverride& so) {
    w.str(so.name);
    putMembers(w, so.members);
}

void putSigOverride(Writer& w, const SigOverride& ov) {
    w.u8(ov.returnsValue ? 1 : 0);
    w.u8(ov.hasRetType ? 1 : 0);
    w.str(ov.retType);
    w.u8(ov.hasParams ? 1 : 0);
    w.u32(static_cast<uint32_t>(ov.params.size()));
    for (const auto& p : ov.params) w.str(p);
    w.u8(ov.variadic ? 1 : 0);
}

void putFrameSlot(Writer& w, const FrameSlot& fs) {
    w.i64(fs.fbreg);
    w.str(fs.name);
    w.str(fs.type);
    w.i32(fs.width);
    w.u8(fs.isParam ? 1 : 0);
    w.str(fs.structName);
    putMembers(w, fs.structMembers);
    w.i32(fs.structSize);
}

// Deterministic key order: every address-keyed map is emitted sorted.
// (unordered_map::value_type has a const key, which std::sort cannot
// assign — rebuild as assignable pairs first.)
template <typename Map>
std::vector<std::pair<uint32_t, typename Map::mapped_type>> sortedEntries(
    const Map& map) {
    std::vector<std::pair<uint32_t, typename Map::mapped_type>> entries;
    entries.reserve(map.size());
    for (const auto& [key, value] : map)
        entries.emplace_back(static_cast<uint32_t>(key), value);
    std::sort(entries.begin(), entries.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    return entries;
}

template <typename V>
void putRegKeyed(Writer& w, const std::unordered_map<uint32_t, V>& inner,
                 void (*record)(Writer&, uint32_t, const V&)) {
    std::vector<std::pair<uint32_t, V>> regs(inner.begin(), inner.end());
    std::sort(regs.begin(), regs.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    w.u32(static_cast<uint32_t>(regs.size()));
    for (const auto& [reg, value] : regs) record(w, reg, value);
}

void saveProjectBody(Writer& w, const ProjectData& project) {
    // Symbol names: functions + objects, sorted by (addr, name).
    {
        std::vector<std::pair<uint32_t, std::string>> names;
        names.reserve(project.symbolNames.size());
        for (const auto& [addr, name] : project.symbolNames)
            names.emplace_back(static_cast<uint32_t>(addr), name);
        std::sort(names.begin(), names.end());
        w.u32(kSecSymbols);
        w.u32(static_cast<uint32_t>(names.size()));
        for (const auto& [addr, name] : names) {
            w.u32(addr);
            w.str(name);
        }
    }
    {
        const auto entries = sortedEntries(project.typeOverrides);
        w.u32(kSecTypes);
        w.u32(static_cast<uint32_t>(entries.size()));
        for (const auto& [addr, ov] : entries) {
            w.u32(addr);
            putSigOverride(w, ov);
        }
    }
    {
        const auto entries = sortedEntries(project.structOverrides);
        w.u32(kSecStructs);
        w.u32(static_cast<uint32_t>(entries.size()));
        for (const auto& [addr, byReg] : entries) {
            w.u32(addr);
            putRegKeyed<StructOverride>(
                w, byReg,
                [](Writer& out, uint32_t reg, const StructOverride& so) {
                    out.u32(reg);
                    putStructOverride(out, so);
                });
        }
    }
    {
        const auto entries = sortedEntries(project.regNames);
        w.u32(kSecRegNames);
        w.u32(static_cast<uint32_t>(entries.size()));
        for (const auto& [addr, names] : entries) {
            w.u32(addr);
            putRegKeyed<std::string>(
                w, names,
                [](Writer& out, uint32_t reg, const std::string& name) {
                    out.u32(reg);
                    out.str(name);
                });
        }
    }
    {
        const auto entries = sortedEntries(project.frameSlots);
        w.u32(kSecFrameSlots);
        w.u32(static_cast<uint32_t>(entries.size()));
        for (const auto& [addr, slots] : entries) {
            w.u32(addr);
            w.u32(static_cast<uint32_t>(slots.size()));
            for (const auto& fs : slots) putFrameSlot(w, fs);
        }
    }
    {
        const auto entries = sortedEntries(project.sourceLocs);
        w.u32(kSecSourceLocs);
        w.u32(static_cast<uint32_t>(entries.size()));
        for (const auto& [addr, loc] : entries) {
            w.u32(addr);
            w.str(loc.file);
            w.i32(loc.line);
        }
    }
    {
        const auto entries = sortedEntries(project.lineMarks);
        w.u32(kSecLineMarks);
        w.u32(static_cast<uint32_t>(entries.size()));
        for (const auto& [addr, marks] : entries) {
            w.u32(addr);
            w.u32(static_cast<uint32_t>(marks.size()));
            for (const auto& m : marks) {
                w.u32(m.addr);
                w.str(m.file);
                w.i32(m.line);
            }
        }
    }
    if (project.elfFingerprint) {
        w.u32(kSecElfFingerprint);
        w.u32(1);
        w.u64(*project.elfFingerprint);
    }
    if (!project.externalRenames.empty()) {
        w.u32(kSecExternalRenames);
        w.u32(static_cast<uint32_t>(project.externalRenames.size()));
        for (const auto& [oldName, newName] : project.externalRenames) {
            w.str(oldName);
            w.str(newName);
        }
    }
}

// Bounds-checked little-endian reader. Every accessor validates against
// the remaining span; `error` is set once and stays set.
struct Reader {
    std::span<const uint8_t> data;
    size_t pos = 0;
    std::string error;

    bool fail(const char* what) {
        if (error.empty()) {
            char buf[192];
            std::snprintf(buf, sizeof(buf), "%s at offset %zu", what, pos);
            error = buf;
        }
        return false;
    }
    bool u8(uint8_t& v) {
        if (pos + 1 > data.size()) return fail("truncated u8");
        v = data[pos++];
        return true;
    }
    bool u32(uint32_t& v) {
        if (pos + 4 > data.size()) return fail("truncated u32");
        v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(data[pos + i]) << (8 * i);
        pos += 4;
        return true;
    }
    bool u32(Addr& v) {
        uint32_t u = 0;
        if (!u32(u)) return false;
        v = u;
        return true;
    }
    bool u64(uint64_t& v) {
        if (pos + 8 > data.size()) return fail("truncated u64");
        v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(data[pos + i]) << (8 * i);
        pos += 8;
        return true;
    }
    bool i32(int32_t& v) {
        uint32_t u = 0;
        if (!u32(u)) return false;
        v = static_cast<int32_t>(u);
        return true;
    }
    bool i64(int64_t& v) {
        uint64_t u = 0;
        if (!u64(u)) return false;
        v = static_cast<int64_t>(u);
        return true;
    }
    bool str(std::string& s) {
        uint32_t len = 0;
        if (!u32(len)) return false;
        if (static_cast<uint64_t>(len) > data.size() - pos)
            return fail("truncated string");
        s.assign(reinterpret_cast<const char*>(data.data() + pos), len);
        pos += len;
        return true;
    }
    // A declared record count must fit: every record carries at least
    // `minBytes` bytes, so count*minBytes exceeding what remains means the
    // file is corrupt — checked before any allocation to bound memory use.
    bool count(uint32_t& n, uint64_t minBytes, const char* what) {
        if (!u32(n)) return false;
        if (static_cast<uint64_t>(n) * minBytes > data.size() - pos)
            return fail(what);
        return true;
    }
};

bool getMembers(Reader& r, std::vector<StructMemberOverride>& members,
                bool v4) {
    uint32_t n = 0;
    if (!r.count(n, v4 ? 32 : 20, "truncated member list")) return false;
    members.reserve(n);
    for (uint32_t i = 0; i < n; ++i) {
        StructMemberOverride m;
        if (!r.str(m.name) || !r.i64(m.offset) || !r.i32(m.width) ||
            !r.str(m.type))
            return false;
        if (v4 && (!r.i64(m.bitOffset) || !r.i32(m.bitSize))) return false;
        members.push_back(std::move(m));
    }
    return true;
}

bool getStructOverride(Reader& r, StructOverride& so, bool v4) {
    return r.str(so.name) && getMembers(r, so.members, v4);
}

bool getSigOverride(Reader& r, SigOverride& ov, bool v3) {
    uint8_t b = 0;
    if (!r.u8(b)) return false;
    ov.returnsValue = b != 0;
    if (!r.u8(b)) return false;
    ov.hasRetType = b != 0;
    if (!r.str(ov.retType)) return false;
    if (!r.u8(b)) return false;
    ov.hasParams = b != 0;
    uint32_t n = 0;
    if (!r.count(n, 4, "truncated parameter list")) return false;
    ov.params.clear();
    ov.params.reserve(n);
    for (uint32_t i = 0; i < n; ++i) {
        std::string p;
        if (!r.str(p)) return false;
        ov.params.push_back(std::move(p));
    }
    if (v3) {
        if (!r.u8(b)) return false;
        ov.variadic = b != 0;
    }
    return true;
}

bool readSection(Reader& r, ProjectData& project, uint32_t tag,
                 std::set<uint32_t>& seen, uint32_t version) {
    if (!seen.insert(tag).second) return r.fail("duplicate section");
    // Tags 8/9 were introduced in version 2; a v1 file carrying them is
    // malformed rather than merely "tolerated".
    if ((tag == kSecElfFingerprint || tag == kSecExternalRenames) &&
        version < 2)
        return r.fail("section requires project version >= 2");
    uint32_t n = 0;
    switch (tag) {
        case kSecSymbols:
            if (!r.count(n, 8, "truncated symbol table")) return false;
            project.symbolNames.reserve(n);
            for (uint32_t i = 0; i < n; ++i) {
                uint32_t addr = 0;
                std::string name;
                if (!r.u32(addr) || !r.str(name)) return false;
                project.symbolNames.emplace_back(addr, std::move(name));
            }
            return true;
        case kSecTypes:
            if (!r.count(n, 12, "truncated type overrides")) return false;
            for (uint32_t i = 0; i < n; ++i) {
                uint32_t addr = 0;
                SigOverride ov;
                if (!r.u32(addr) || !getSigOverride(r, ov, version >= 3))
                    return false;
                project.typeOverrides[addr] = std::move(ov);
            }
            return true;
        case kSecStructs:
            if (!r.count(n, 8, "truncated struct overrides")) return false;
            for (uint32_t i = 0; i < n; ++i) {
                uint32_t addr = 0, nregs = 0;
                if (!r.u32(addr) || !r.count(nregs, 12, "truncated register map"))
                    return false;
                auto& byReg = project.structOverrides[addr];
                for (uint32_t j = 0; j < nregs; ++j) {
                    uint32_t reg = 0;
                    StructOverride so;
                    if (!r.u32(reg) || !getStructOverride(r, so, version >= 4))
                        return false;
                    byReg[reg] = std::move(so);
                }
            }
            return true;
        case kSecRegNames:
            if (!r.count(n, 8, "truncated register names")) return false;
            for (uint32_t i = 0; i < n; ++i) {
                uint32_t addr = 0, nregs = 0;
                if (!r.u32(addr) || !r.count(nregs, 8, "truncated register map"))
                    return false;
                auto& names = project.regNames[addr];
                for (uint32_t j = 0; j < nregs; ++j) {
                    uint32_t reg = 0;
                    std::string name;
                    if (!r.u32(reg) || !r.str(name)) return false;
                    names[reg] = std::move(name);
                }
            }
            return true;
        case kSecFrameSlots:
            if (!r.count(n, 8, "truncated frame slots")) return false;
            for (uint32_t i = 0; i < n; ++i) {
                uint32_t addr = 0, nslots = 0;
                if (!r.u32(addr) || !r.count(nslots, 33, "truncated slot list"))
                    return false;
                // saveProject emits unique keys; a duplicate address in a
                // hand-crafted file must not append onto the earlier record.
                if (project.frameSlots.count(addr))
                    return r.fail("duplicate frame-slots address");
                auto& slots = project.frameSlots[addr];
                slots.reserve(nslots);
                for (uint32_t j = 0; j < nslots; ++j) {
                    FrameSlot fs;
                    uint8_t isParam = 0;
                    int32_t structSize = 0;
                    if (!r.i64(fs.fbreg) || !r.str(fs.name) || !r.str(fs.type) ||
                        !r.i32(fs.width) || !r.u8(isParam) ||
                        !r.str(fs.structName) ||
                        !getMembers(r, fs.structMembers, version >= 4) ||
                        !r.i32(structSize))
                        return false;
                    fs.isParam = isParam != 0;
                    fs.structSize = structSize;
                    slots.push_back(std::move(fs));
                }
            }
            return true;
        case kSecSourceLocs:
            if (!r.count(n, 12, "truncated source locations")) return false;
            for (uint32_t i = 0; i < n; ++i) {
                uint32_t addr = 0;
                SourceLoc loc;
                if (!r.u32(addr) || !r.str(loc.file) || !r.i32(loc.line))
                    return false;
                project.sourceLocs[addr] = std::move(loc);
            }
            return true;
        case kSecLineMarks:
            if (!r.count(n, 8, "truncated line marks")) return false;
            for (uint32_t i = 0; i < n; ++i) {
                uint32_t addr = 0, nmarks = 0;
                if (!r.u32(addr) || !r.count(nmarks, 12, "truncated mark list"))
                    return false;
                if (project.lineMarks.count(addr))
                    return r.fail("duplicate line-marks address");
                auto& marks = project.lineMarks[addr];
                marks.reserve(nmarks);
                for (uint32_t j = 0; j < nmarks; ++j) {
                    LineMark m;
                    if (!r.u32(m.addr) || !r.str(m.file) || !r.i32(m.line))
                        return false;
                    marks.push_back(std::move(m));
                }
            }
            return true;
        case kSecElfFingerprint:
            if (!r.count(n, 8, "truncated elf fingerprint")) return false;
            for (uint32_t i = 0; i < n; ++i) {
                uint64_t fp = 0;
                if (!r.u64(fp)) return false;
                project.elfFingerprint = fp;
            }
            return true;
        case kSecExternalRenames:
            if (!r.count(n, 8, "truncated external renames")) return false;
            project.externalRenames.reserve(n);
            for (uint32_t i = 0; i < n; ++i) {
                std::string oldName, newName;
                if (!r.str(oldName) || !r.str(newName)) return false;
                project.externalRenames.emplace_back(std::move(oldName),
                                                     std::move(newName));
            }
            return true;
        default:
            return r.fail("unknown section tag");
    }
}

}  // namespace

Result<void> saveProject(const std::string& path, const ProjectData& project) {
    Writer w;
    for (char c : kMagic) w.u8(static_cast<uint8_t>(c));
    w.u32(kVersion);
    saveProjectBody(w, project);

    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        return Result<void>::failure("cannot write '" + path + "'");
    }
    out.write(reinterpret_cast<const char*>(w.buf.data()),
              static_cast<std::streamsize>(w.buf.size()));
    if (!out) {
        return Result<void>::failure("failed to write '" + path + "'");
    }
    return Result<void>::success();
}

Result<ProjectData> loadProject(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Result<ProjectData>::failure("cannot open '" + path + "'");
    }
    in.seekg(0, std::ios::end);
    const auto end = in.tellg();
    if (end <= 0) {
        return Result<ProjectData>::failure("empty or unreadable project file '" + path + "'");
    }
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> bytes(static_cast<size_t>(end));
    if (!in.read(reinterpret_cast<char*>(bytes.data()), end)) {
        return Result<ProjectData>::failure("failed to read '" + path + "'");
    }

    auto bad = [&](const std::string& msg) -> Result<ProjectData> {
        return Result<ProjectData>::failure("invalid project file '" + path + "': " + msg);
    };
    if (bytes.size() < 8) return bad("truncated header");
    if (std::memcmp(bytes.data(), kMagic, 4) != 0) return bad("bad magic");

    Reader r{std::span<const uint8_t>(bytes), 4, {}};
    uint32_t version = 0;
    if (!r.u32(version)) return bad(r.error);
    if (version < 1 || version > kVersion) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "unsupported version %u", version);
        return bad(buf);
    }

    ProjectData project;
    std::set<uint32_t> seen;
    while (r.pos < bytes.size()) {
        uint32_t tag = 0;
        if (!r.u32(tag)) return bad(r.error);
        if (!readSection(r, project, tag, seen, version))
            return bad(r.error);
    }
    return Result<ProjectData>::success(std::move(project));
}

}  // namespace dc
