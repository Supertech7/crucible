// .resig masked byte-pattern signatures (see include/dc/resig.hpp for
// the format/masking/codec contract). The decode loop mirrors
// sig.cpp's extractSigTokensImpl — same fetchInsn-style shrinking
// window, same maxInsnBytes/minInsnBytes sizing, same stop-at-Return —
// but records raw bytes + per-instruction terminator metadata instead
// of normalized tokens, then applies the documented masking policy.

#include "dc/resig.hpp"

#include "dc/arch.hpp"
#include "dc/arch_backend.hpp"
#include "dc/ir.hpp"  // TermKind / StmtKind for the mask policy
#include "dc/sig.hpp" // kSigFeatCalls advisory bit

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace dc {
namespace {

// ---------------------------------------------------------------------------
// CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, non-reflected, no xorout).
// No shared helper exists in the tree (the only CRCs are arm64_interp's
// reflected CRC-32 family), so it lives here.
// ---------------------------------------------------------------------------

uint16_t crc16Step(uint16_t crc, uint8_t b) {
    crc = static_cast<uint16_t>(crc ^ (static_cast<uint16_t>(b) << 8));
    for (int i = 0; i < 8; ++i)
        crc = (crc & 0x8000) ? static_cast<uint16_t>((crc << 1) ^ 0x1021)
                             : static_cast<uint16_t>(crc << 1);
    return crc;
}

// CRC over bytes[i] where mask[i] != 0. mask may be null (all kept).
uint16_t crc16Pattern(const std::vector<uint8_t>& bytes,
                      const std::vector<uint8_t>* mask) {
    uint16_t crc = 0xFFFF;
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (mask && (*mask)[i] == 0) continue;
        crc = crc16Step(crc, bytes[i]);
    }
    return crc;
}

size_t keptCount(const std::vector<uint8_t>& mask) {
    size_t n = 0;
    for (uint8_t m : mask)
        if (m != 0) ++n;
    return n;
}

// ---------------------------------------------------------------------------
// Decode: raw bytes + per-instruction span metadata
// ---------------------------------------------------------------------------

struct InsnSpan {
    size_t off = 0;        // pattern-byte offset of this insn
    uint32_t len = 0;      // bytes consumed
    TermKind term = TermKind::Fall;
    bool call = false;     // lifted stmts contain StmtKind::Call
};

struct HeadDecode {
    std::vector<uint8_t> bytes;   // contiguous insn bytes from addr
    std::vector<InsnSpan> spans;
};

// Decode [addr, end) into raw bytes, stopping after maxInsns
// instructions, at the first Return terminator (when stopAtReturn),
// or at `end`. Fetch loop is the extractSigTokensImpl shape.
Result<HeadDecode> decodeHead(const ProgramView& view,
                              const IArchBackend& backend, Addr addr, Addr end,
                              size_t maxInsns, bool stopAtReturn) {
    HeadDecode out;
    if (addr == 0 || end <= addr || maxInsns == 0)
        return Result<HeadDecode>::success(std::move(out));

    const size_t fetchHint = backend.maxInsnBytes();
    const size_t minFetch = backend.minInsnBytes();
    const uint8_t addrBits = archById(view.arch())
                                 ? archById(view.arch())->addrBits
                                 : 64;

    for (Addr pc = addr; pc < end && out.spans.size() < maxInsns;) {
        if (pc + minFetch > end) break;
        std::optional<std::span<const uint8_t>> bytes;
        size_t want = std::min<size_t>(fetchHint,
                                       static_cast<size_t>(end - pc));
        for (; want >= minFetch; --want) {
            bytes = view.view(pc, want);
            if (bytes) break;
        }
        if (!bytes || bytes->empty()) break;
        auto dec = backend.decode(*bytes, pc);
        if (!dec.ok) break;

        // DecodedInsn::bytes is the authoritative consumed count; fall
        // back to insn.length for backends that leave it empty.
        size_t n = dec->bytes.empty() ? dec->insn.length
                                    : dec->bytes.size();
        if (n == 0 || n > bytes->size()) break;

        InsnSpan span;
        span.off = out.bytes.size();
        span.len = static_cast<uint32_t>(n);
        for (size_t k = 0; k < n; ++k) out.bytes.push_back((*bytes)[k]);

        const LiftedInsn lifted = backend.liftDecoded(*dec);
        span.term = lifted.term.kind;
        for (const Stmt& s : lifted.stmts)
            if (s.kind == StmtKind::Call) { span.call = true; break; }
        out.spans.push_back(span);

        pc = maskAddr(pc + n, addrBits);
        if (stopAtReturn && span.term == TermKind::Return) break;
    }
    return Result<HeadDecode>::success(std::move(out));
}

// ---------------------------------------------------------------------------
// Masking policy (resig.hpp header comment is the contract)
// ---------------------------------------------------------------------------

constexpr size_t kFirstKeep = 16;   // first 16 pattern bytes stay significant
constexpr size_t kTermMaskBytes = 4;  // trailing bytes of control insns
constexpr size_t kMaxTails = 32;

// Terminator kinds carrying a PC-relative/code address that varies
// between builds. Calls are NOT terminators on RV (jal ra / jalr ra
// lift to StmtKind::Call + Fall), so span.call covers them; x86 `call`
// likewise. TailCall is a direct jump leaving the function.
bool isControlTerm(TermKind k) {
    return k == TermKind::Jump || k == TermKind::CondJump ||
           k == TermKind::IndirectJump || k == TermKind::TailCall;
}

// Allocated, file-backed sections: SHF_ALLOC (0x2) set and not
// SHT_NOBITS (8) — the same bits ProgramView documents on ElfSection.
struct FileRange {
    Addr addr = 0;
    Addr size = 0;
};

std::vector<FileRange> fileBackedRanges(const ProgramView& view) {
    std::vector<FileRange> out;
    for (const ElfSection& s : view.sections()) {
        if ((s.flags & 0x2) == 0 || s.type == 8) continue;
        if (s.size == 0) continue;
        out.push_back({s.addr, s.size});
    }
    return out;
}

bool valueInRanges(Addr v, const std::vector<FileRange>& ranges) {
    for (const FileRange& r : ranges) {
        // Unsigned wrap-safe containment: v in [addr, addr+size).
        if (v >= r.addr && v - r.addr < r.size) return true;
    }
    return false;
}

uint64_t loadLE(const uint8_t* p, size_t n) {
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

void appendHex(std::vector<std::string>& tails, uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%llx",
                  static_cast<unsigned long long>(v));
    tails.emplace_back(buf);
}

// Compute the significance mask (0xFF = kept, 0 = wildcard) and the
// wildcarded pointer values for one decoded head. `bytes` is never
// modified — masked positions still hold the original encoding, which
// is what the matcher compares against at entry-significant offsets.
//
// First-16 policy: a mask operation is skipped entirely when it would
// touch pattern offsets [0, kFirstKeep) — partial masks of a pointer
// window or displacement would leak the varying bytes anyway, so the
// stable prologue bytes simply stay significant.
void maskPattern(Addr fnAddr, const std::vector<uint8_t>& bytes,
                 const std::vector<InsnSpan>& spans,
                 const std::vector<FileRange>& ranges,
                 std::vector<uint8_t>& mask, std::vector<std::string>& tails,
                 std::unordered_set<Addr>* tailVals = nullptr) {
    mask.assign(bytes.size(), 0xFF);

    // 1) Trailing up-to-4 bytes of every Branch*/Call*/Jump* insn.
    for (const InsnSpan& s : spans) {
        if (!isControlTerm(s.term) && !s.call) continue;
        const size_t k = std::min<size_t>(kTermMaskBytes, s.len);
        const size_t a = s.off + s.len - k;
        if (a < kFirstKeep) continue;  // would touch the kept prologue
        for (size_t j = a; j < s.off + s.len; ++j) mask[j] = 0;
    }

    // 2) Aligned u32/u64 LE windows whose value lands inside an
    //    allocated file-backed section (absolute pointers needing
    //    relocation). Window start must be >= kFirstKeep so the first
    //    16 bytes stay fully significant; 8-byte windows win over the
    //    overlapping 4-byte view at the same offset.
    for (size_t o = kFirstKeep; o < bytes.size(); ++o) {
        const Addr a = fnAddr + o;
        if ((a & 7) == 0 && o + 8 <= bytes.size()) {
            const uint64_t v = loadLE(bytes.data() + o, 8);
            if (valueInRanges(v, ranges)) {
                for (size_t j = o; j < o + 8; ++j) mask[j] = 0;
                appendHex(tails, v);
                if (tailVals) tailVals->insert(v);
                continue;
            }
        }
        if ((a & 3) == 0 && o + 4 <= bytes.size()) {
            const uint64_t v = loadLE(bytes.data() + o, 4);
            if (valueInRanges(v, ranges)) {
                for (size_t j = o; j < o + 4; ++j) mask[j] = 0;
                appendHex(tails, v);
                if (tailVals) tailVals->insert(v);
            }
        }
    }

    std::sort(tails.begin(), tails.end());
    tails.erase(std::unique(tails.begin(), tails.end()), tails.end());
    if (tails.size() > kMaxTails) tails.resize(kMaxTails);
}

// ---------------------------------------------------------------------------
// Candidate enumeration (same set sigdb::viewTargets / matchSignatures use)
// ---------------------------------------------------------------------------

struct ViewTarget {
    Addr addr = 0;
    std::string name;
    Addr size = 0;
};

std::vector<ViewTarget> viewTargets(const ProgramView& view,
                                    size_t maxFunctions) {
    std::vector<ViewTarget> out;
    std::unordered_set<Addr> seen;
    auto add = [&](Addr addr, const std::string& name, Addr size) {
        if (addr == 0 || !seen.insert(addr).second) return;
        if (maxFunctions != 0 && out.size() >= maxFunctions) return;
        out.push_back({addr, name, size});
    };
    for (const ElfSymbol* s : view.functions())
        add(s->value, s->name, s->size);
    for (const ElfSymbol& s : view.discoveredSymbols())
        add(s.value, s.name, s.size);
    return out;
}

Addr saturatingAdd(Addr a, size_t n) {
    if (n > std::numeric_limits<Addr>::max() - a)
        return std::numeric_limits<Addr>::max();
    return a + n;
}

// Byte extent for one function: explicit hint when given and sane,
// else symbol size / containing-section end (the exportSignatureRange
// policy), finally capped at addr + opt.maxBytes.
Addr extentEnd(const ProgramView& view, Addr addr, Addr endHint,
               const ResigBuildOptions& opt) {
    const Addr cap = saturatingAdd(addr, opt.maxBytes);
    Addr end = endHint;
    if (end <= addr) {
        end = view.sectionEnd(addr);
        if (const ElfSymbol* sym = view.functionAt(addr)) {
            if (sym->size != 0 && addr + sym->size > addr) {
                const Addr symEnd = addr + sym->size;
                if (end == 0 || symEnd < end) end = symEnd;
            }
        }
        // Unlike token export (which yields an empty sig here), a byte
        // pattern still attempts a bounded fetch — decode halts on the
        // first unmapped byte anyway, so this is equivalent on real
        // views and only matters for lenient stub views.
        if (end <= addr) end = cap;
    }
    if (end > cap) end = cap;
    return end;
}

std::string defaultName(const ProgramView& view, Addr addr) {
    if (const ElfSymbol* sym = view.functionAt(addr)) {
        if (!sym->name.empty()) return sym->name;
    }
    char buf[24];
    std::snprintf(buf, sizeof(buf), "sub_%llx",
                  static_cast<unsigned long long>(addr));
    return buf;
}

Result<ResigEntry> buildResigEntryImpl(const ProgramView& view, Addr addr,
                                       Addr endHint, std::string name,
                                       const ResigBuildOptions& opt) {
    const IArchBackend* backend = backendFor(view.arch());
    if (!backend)
        return Result<ResigEntry>::failure(
            "no arch backend for .resig build");
    if (addr == 0)
        return Result<ResigEntry>::failure("null function address");

    const Addr end = extentEnd(view, addr, endHint, opt);
    auto hd = decodeHead(view, *backend, addr, end, opt.maxInsns,
                         opt.stopAtReturn);
    if (!hd.ok) return Result<ResigEntry>::failure(hd.error);
    if (hd->bytes.empty())
        return Result<ResigEntry>::failure(
            "no decodable instructions at function head");

    ResigEntry e;
    e.arch = view.arch();
    e.bytes = std::move(hd->bytes);
    const std::vector<FileRange> ranges = fileBackedRanges(view);
    maskPattern(addr, e.bytes, hd->spans, ranges, e.mask, e.tails);
    e.crc = crc16Pattern(e.bytes, &e.mask);
    for (const InsnSpan& s : hd->spans)
        if (s.call || isControlTerm(s.term)) {
            e.features |= kSigFeatCalls;
            break;
        }
    e.name = name.empty() ? defaultName(view, addr) : std::move(name);
    return Result<ResigEntry>::success(std::move(e));
}

// ---------------------------------------------------------------------------
// Codec — binary "DCRS" + u32 LE version(1); layout per resig.hpp.
// ---------------------------------------------------------------------------

constexpr char kResigMagic[4] = {'D', 'C', 'R', 'S'};
constexpr uint32_t kResigVersion = 2;
constexpr uint32_t kResigMinVersion = 1;
constexpr size_t kMaxEntries = 1u << 20;
constexpr size_t kMaxPatLen = 4096;
constexpr size_t kMaxNameLen = 1024;
constexpr size_t kMaxTailCount = 4096;  // "4KiB tails" cap on load
constexpr size_t kMaxTailLen = 512;

void putU16(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}
void putU32(std::vector<uint8_t>& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

struct Reader {
    const uint8_t* p = nullptr;
    size_t left = 0;
    bool need(size_t n) {
        if (left < n) return false;
        p += n;
        left -= n;
        return true;
    }
    bool u8(uint8_t& v) {
        if (!need(1)) return false;
        v = p[-1];
        return true;
    }
    bool u16(uint16_t& v) {
        if (!need(2)) return false;
        v = static_cast<uint16_t>(p[-2]) |
            (static_cast<uint16_t>(p[-1]) << 8);
        return true;
    }
    bool u32(uint32_t& v) {
        if (!need(4)) return false;
        v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(p[-4 + i]) << (8 * i);
        return true;
    }
    bool bytes(std::vector<uint8_t>& out, size_t n) {
        if (!need(n)) return false;
        out.assign(p - n, p);
        return true;
    }
    bool str(std::string& out, size_t n) {
        if (!need(n)) return false;
        out.assign(reinterpret_cast<const char*>(p - n), n);
        return true;
    }
};

bool entrySerializable(const ResigEntry& e, std::string& why) {
    if (e.bytes.size() > kMaxPatLen || e.mask.size() != e.bytes.size()) {
        why = "pattern/mask over caps or mismatched";
        return false;
    }
    if (e.name.size() > kMaxNameLen) { why = "name over cap"; return false; }
    if (e.tails.size() > kMaxTailCount) { why = "too many tails"; return false; }
    for (const std::string& t : e.tails)
        if (t.size() > kMaxTailLen) { why = "tail over cap"; return false; }
    if (!e.tailRefs.empty() && e.tailRefs.size() != e.tails.size()) {
        why = "tailRefs/tails size mismatch";
        return false;
    }
    return true;
}

}  // namespace

// Resolve each entry's wildcarded pointer values (tails, stored as
// "0x<hex>" strings) to the bundle-entry index of the function they
// point at. `entryAddrs[i]` is the source address entry i was built
// from; only tails landing exactly on a bundled function entry
// resolve — interior/data pointers stay kTailRefNone. Runs once per
// bundle after all entries exist (indices are positional).
void resolveTailRefs(std::vector<ResigEntry>& entries,
                     const std::vector<Addr>& entryAddrs) {
    std::unordered_map<Addr, uint32_t> addrToIdx;
    addrToIdx.reserve(entryAddrs.size() * 2);
    for (size_t i = 0; i < entryAddrs.size() && i < entries.size(); ++i)
        addrToIdx.emplace(entryAddrs[i], static_cast<uint32_t>(i));
    for (size_t i = 0; i < entries.size(); ++i) {
        ResigEntry& e = entries[i];
        if (e.tails.empty()) continue;
        e.tailRefs.assign(e.tails.size(), kTailRefNone);
        for (size_t j = 0; j < e.tails.size(); ++j) {
            const uint64_t v =
                std::strtoull(e.tails[j].c_str(), nullptr, 0);
            auto it = addrToIdx.find(v);
            if (it != addrToIdx.end()) e.tailRefs[j] = it->second;
        }
        // Canonical form: an all-unresolved ref list is stored empty
        // (matches v1 bundles and single-entry builds; the codec
        // writes kTailRefNone per tail either way and the loader
        // normalizes back).
        if (std::all_of(e.tailRefs.begin(), e.tailRefs.end(),
                        [](uint32_t r) { return r == kTailRefNone; }))
            e.tailRefs.clear();
    }
}

// ---------------------------------------------------------------------------
// Public: build
// ---------------------------------------------------------------------------

Result<ResigEntry> buildResigEntry(const ProgramView& view, Addr addr,
                                   std::string name,
                                   const ResigBuildOptions& opt) {
    return buildResigEntryImpl(view, addr, 0, std::move(name), opt);
}

Result<ResigBundle> buildResig(const ProgramView& view,
                               const ResigBuildOptions& opt) {
    ResigBundle bundle;
    bundle.version = kResigVersion;
    std::vector<Addr> addrs;
    for (const ViewTarget& t : viewTargets(view, opt.maxFunctions)) {
        const Addr endHint =
            t.size != 0 && t.addr + t.size > t.addr ? t.addr + t.size : 0;
        auto e = buildResigEntryImpl(view, t.addr, endHint, t.name, opt);
        if (!e.ok) continue;  // undecodable heads are skipped, not fatal
        if (keptCount(e.value.mask) < opt.minKeptBytes) continue;
        addrs.push_back(t.addr);
        bundle.entries.push_back(std::move(e.value));
    }
    resolveTailRefs(bundle.entries, addrs);
    return Result<ResigBundle>::success(std::move(bundle));
}

Result<ResigBundle> buildResig(const ProgramView& view,
                               const std::vector<SigBuildTarget>& targets,
                               const ResigBuildOptions& opt) {
    ResigBundle bundle;
    bundle.version = kResigVersion;
    std::unordered_set<Addr> seen;
    std::vector<Addr> addrs;
    for (const SigBuildTarget& t : targets) {
        if (t.addr == 0 || !seen.insert(t.addr).second) continue;
        const Addr endHint =
            t.size != 0 && t.addr + t.size > t.addr ? t.addr + t.size : 0;
        auto e = buildResigEntryImpl(view, t.addr, endHint, t.name, opt);
        if (!e.ok) continue;
        if (keptCount(e.value.mask) < opt.minKeptBytes) continue;
        addrs.push_back(t.addr);
        bundle.entries.push_back(std::move(e.value));
    }
    resolveTailRefs(bundle.entries, addrs);
    return Result<ResigBundle>::success(std::move(bundle));
}

// ---------------------------------------------------------------------------
// Public: codec
// ---------------------------------------------------------------------------

Result<void> saveResigFile(const std::string& path,
                           const ResigBundle& bundle) {
    if (bundle.entries.size() > kMaxEntries)
        return Result<void>::failure("resig bundle: too many entries");
    std::vector<uint8_t> b;
    b.insert(b.end(), kResigMagic, kResigMagic + 4);
    putU32(b, kResigVersion);
    putU32(b, static_cast<uint32_t>(bundle.entries.size()));
    for (const ResigEntry& e : bundle.entries) {
        std::string why;
        if (!entrySerializable(e, why))
            return Result<void>::failure("resig entry '" + e.name +
                                         "': " + why);
        b.push_back(static_cast<uint8_t>(e.arch));
        putU32(b, e.features);
        putU16(b, static_cast<uint16_t>(e.name.size()));
        b.insert(b.end(), e.name.begin(), e.name.end());
        putU32(b, static_cast<uint32_t>(e.tails.size()));
        for (const std::string& t : e.tails) {
            putU16(b, static_cast<uint16_t>(t.size()));
            b.insert(b.end(), t.begin(), t.end());
        }
        // v2: one u32 tailRef per tail, parallel order. Entries with
        // unresolved refs serialize kTailRefNone.
        for (size_t j = 0; j < e.tails.size(); ++j)
            putU32(b, e.tailRefs.size() == e.tails.size()
                          ? e.tailRefs[j]
                          : kTailRefNone);
        putU16(b, static_cast<uint16_t>(e.bytes.size()));
        b.insert(b.end(), e.bytes.begin(), e.bytes.end());
        b.insert(b.end(), e.mask.begin(), e.mask.end());
        putU16(b, e.crc);
    }
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return Result<void>::failure("cannot write " + path);
    f.write(reinterpret_cast<const char*>(b.data()),
            static_cast<std::streamsize>(b.size()));
    if (!f) return Result<void>::failure("write failed: " + path);
    return Result<void>::success();
}

Result<ResigBundle> loadResigFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return Result<ResigBundle>::failure("cannot open " + path);
    std::string data((std::istreambuf_iterator<char>(f)),
                     std::istreambuf_iterator<char>());
    if (data.size() < 8 ||
        std::memcmp(data.data(), kResigMagic, 4) != 0)
        return Result<ResigBundle>::failure(path + ": bad magic");
    uint32_t fileVersion = 0;
    for (int i = 0; i < 4; ++i)
        fileVersion |= static_cast<uint32_t>(
                           static_cast<uint8_t>(data[4 + i]))
                       << (8 * i);
    if (fileVersion < kResigMinVersion || fileVersion > kResigVersion)
        return Result<ResigBundle>::failure(path + ": unsupported version");

    Reader r{reinterpret_cast<const uint8_t*>(data.data()) + 8,
             data.size() - 8};
    uint32_t count = 0;
    if (!r.u32(count) || count > kMaxEntries)
        return Result<ResigBundle>::failure(path + ": bad entry count");

    ResigBundle bundle;
    bundle.version = fileVersion;
    bundle.entries.reserve(std::min<size_t>(count, 4096));
    for (uint32_t i = 0; i < count; ++i) {
        ResigEntry e;
        uint8_t archByte = 0;
        uint16_t nameLen = 0, patLen = 0;
        uint32_t features = 0, ntail = 0;
        // Wire order: arch u8, features u32, nameLen u16 + name,
        // tailCount u32 + per-tail (u16 len + bytes), patLen u16 +
        // pat bytes + mask bytes (patLen each), crc u16.
        if (!r.u8(archByte) || !r.u32(features) || !r.u16(nameLen) ||
            nameLen > kMaxNameLen || !r.str(e.name, nameLen) ||
            !r.u32(ntail))
            return Result<ResigBundle>::failure(
                path + ": truncated record " + std::to_string(i));
        e.arch = static_cast<ArchId>(archByte);
        e.features = features;
        if (ntail > kMaxTailCount)
            return Result<ResigBundle>::failure(
                path + ": too many tails in entry " + std::to_string(i));
        e.tails.reserve(std::min<size_t>(ntail, 256));
        for (uint32_t t = 0; t < ntail; ++t) {
            uint16_t tlen = 0;
            if (!r.u16(tlen) || tlen > kMaxTailLen)
                return Result<ResigBundle>::failure(
                    path + ": bad tail in entry " + std::to_string(i));
            std::string tail;
            if (!r.str(tail, tlen))
                return Result<ResigBundle>::failure(
                    path + ": truncated tail " + std::to_string(i));
            e.tails.push_back(std::move(tail));
        }
        // v2 records one u32 tailRef per tail; v1 files end the record
        // after the tail strings (tailRefs stays empty).
        if (fileVersion >= 2) {
            e.tailRefs.reserve(ntail);
            for (uint32_t t = 0; t < ntail; ++t) {
                uint32_t ref = 0;
                if (!r.u32(ref))
                    return Result<ResigBundle>::failure(
                        path + ": truncated tailRef in entry " +
                        std::to_string(i));
                e.tailRefs.push_back(ref);
            }
            // All-kTailRefNone is the canonical "unresolved" form.
            if (std::all_of(e.tailRefs.begin(), e.tailRefs.end(),
                            [](uint32_t r) { return r == kTailRefNone; }))
                e.tailRefs.clear();
        }
        if (!r.u16(patLen) || patLen > kMaxPatLen ||
            !r.bytes(e.bytes, patLen) ||
            !r.bytes(e.mask, patLen) || !r.u16(e.crc))
            return Result<ResigBundle>::failure(
                path + ": truncated pattern in entry " + std::to_string(i));
        bundle.entries.push_back(std::move(e));
    }
    if (r.left != 0)
        return Result<ResigBundle>::failure(path + ": trailing bytes");
    return Result<ResigBundle>::success(std::move(bundle));
}

// ---------------------------------------------------------------------------
// Public: matching
// ---------------------------------------------------------------------------

namespace {

// First `n` significant byte values of a masked pattern, packed LE.
// Returns false when fewer than n significant bytes exist.
bool sigPrefixKey(const std::vector<uint8_t>& bytes,
                  const std::vector<uint8_t>& mask, uint32_t& key) {
    key = 0;
    unsigned got = 0;
    for (size_t i = 0; i < bytes.size() && got < 4; ++i) {
        if (mask[i] == 0) continue;
        key |= static_cast<uint32_t>(bytes[i]) << (8 * got);
        ++got;
    }
    return got == 4;
}

// Raw head key: first 4 pattern bytes regardless of mask. Entries and
// candidates are BOTH indexed/probed under this in addition to the
// significant-byte key, so a wildcard-position disagreement between
// two builds of the same function cannot hide a match.
uint32_t rawHeadKey(const std::vector<uint8_t>& bytes) {
    return static_cast<uint32_t>(loadLE(bytes.data(), 4));
}

struct EntryInfo {
    size_t bundleIndex = 0;   // index into ResigBundle::entries
    const ResigEntry* e = nullptr;
    size_t kept = 0;
};

}  // namespace

Result<std::vector<ResigMatch>> matchResig(
    const ProgramView& view, const ResigBundle& bundle,
    const ResigMatchOptions& opt) {
    const IArchBackend* backend = backendFor(view.arch());
    if (!backend)
        return Result<std::vector<ResigMatch>>::failure(
            "no arch backend for .resig matching");

    // ---- entries: arch + kept-byte floor + index ----
    std::vector<EntryInfo> infos;
    infos.reserve(bundle.entries.size());
    std::unordered_map<uint32_t, std::vector<uint32_t>> index;
    std::vector<uint32_t> loose;  // entries that cannot form a key
    index.reserve(bundle.entries.size() * 2);

    for (size_t i = 0; i < bundle.entries.size(); ++i) {
        const ResigEntry& e = bundle.entries[i];
        if (e.arch != view.arch()) continue;
        if (e.bytes.empty() || e.mask.size() != e.bytes.size()) continue;
        const size_t kept = keptCount(e.mask);
        if (kept < opt.minKeptBytes) continue;

        EntryInfo info;
        info.bundleIndex = i;
        info.e = &e;
        info.kept = kept;
        const uint32_t pos = static_cast<uint32_t>(infos.size());
        infos.push_back(info);

        bool keyed = false;
        if (e.bytes.size() >= 4) {
            uint32_t k = 0;
            if (sigPrefixKey(e.bytes, e.mask, k)) {
                index[k].push_back(pos);
                keyed = true;
            }
            index[rawHeadKey(e.bytes)].push_back(pos);
            keyed = true;
        }
        if (!keyed) loose.push_back(pos);
    }
    if (infos.empty())
        return Result<std::vector<ResigMatch>>::success({});

    const size_t maxNeed = [&] {
        size_t m = 0;
        for (const EntryInfo& i : infos) m = std::max(m, i.e->bytes.size());
        return m;
    }();
    const std::vector<FileRange> ranges = fileBackedRanges(view);

    // Tail-reference pass only runs when the bundle actually carries
    // resolved refs — skip the candidate tail-value bookkeeping
    // otherwise.
    bool anyTailRefs = false;
    for (const EntryInfo& i : infos)
        if (!i.e->tailRefs.empty()) { anyTailRefs = true; break; }

    // ---- candidate functions (same enumeration as build/match) ----
    std::vector<ViewTarget> funcs = viewTargets(view, opt.maxFunctions);

    std::vector<ResigMatch> matches;
    // candidate addr -> wildcarded pointer values, kept only for
    // functions that produced a match (tail-ref confirmation pass).
    std::unordered_map<Addr, std::unordered_set<Addr>> candTails;
    std::vector<uint32_t> seen(infos.size(), 0);
    uint32_t stamp = 0;
    unsigned verifications = 0;

    // Decode policy for candidates mirrors the builder: same fetch loop,
    // stop at first Return, extent = min(function/section bound,
    // addr + maxNeed) so every entry's full pattern length is covered.
    for (const ViewTarget& cf : funcs) {
        const Addr cap = saturatingAdd(cf.addr, maxNeed);
        Addr end = cf.size != 0 && cf.addr + cf.size > cf.addr
                       ? cf.addr + cf.size
                       : 0;
        if (end == 0 || end <= cf.addr || end > cap) {
            const Addr se = view.sectionEnd(cf.addr);
            end = se > cf.addr && se <= cap ? se : cap;
        }
        auto hd = decodeHead(view, *backend, cf.addr, end, maxNeed, true);
        if (!hd.ok || hd->bytes.empty()) continue;

        std::vector<uint8_t> cmask;
        std::vector<std::string> ctails;
        std::unordered_set<Addr> ctvals;
        maskPattern(cf.addr, hd->bytes, hd->spans, ranges, cmask, ctails,
                    opt.useTailRefs && anyTailRefs ? &ctvals : nullptr);

        // Probe keys: the candidate's own first-4-significant-values
        // key plus its raw head u32 — union with the always-checked
        // loose list. Dedup via stamp so dual-keyed entries verify once.
        ++stamp;
        std::vector<uint32_t> cand;
        auto probe = [&](uint32_t key) {
            auto it = index.find(key);
            if (it == index.end()) return;
            for (uint32_t ei : it->second)
                if (seen[ei] != stamp) {
                    seen[ei] = stamp;
                    cand.push_back(ei);
                }
        };
        uint32_t ck = 0;
        if (hd->bytes.size() >= 4) {
            if (sigPrefixKey(hd->bytes, cmask, ck)) probe(ck);
            probe(rawHeadKey(hd->bytes));
        }
        for (uint32_t ei : loose)
            if (seen[ei] != stamp) {
                seen[ei] = stamp;
                cand.push_back(ei);
            }
        if (cand.empty()) continue;
        const size_t matchBase = matches.size();

        for (uint32_t ei : cand) {
            if (verifications >= opt.maxVerifications) break;
            const EntryInfo& info = infos[ei];
            const ResigEntry& e = *info.e;
            // Prefix rule: the candidate must supply at least the
            // entry's full pattern length — a shorter decode cannot
            // cover every significant position, so it is skipped
            // rather than scored on a partial overlap.
            if (hd->bytes.size() < e.bytes.size()) continue;
            ++verifications;

            // CRC prefilter over the ENTRY's significant positions,
            // then the masked byte-agreement score.
            uint16_t crc = 0xFFFF;
            size_t matched = 0;
            for (size_t i = 0; i < e.bytes.size(); ++i) {
                if (e.mask[i] == 0) continue;
                crc = crc16Step(crc, hd->bytes[i]);
            }
            if (crc != e.crc) continue;
            for (size_t i = 0; i < e.bytes.size(); ++i) {
                if (e.mask[i] == 0) continue;
                if (hd->bytes[i] == e.bytes[i]) ++matched;
            }
            const double score =
                static_cast<double>(matched) /
                static_cast<double>(info.kept);
            if (score < opt.minScore) continue;
            ResigMatch m;
            m.entry = info.bundleIndex;
            m.addr = cf.addr;
            m.funcName = cf.name;
            m.score = score;
            m.matchedBytes = matched;
            m.keptBytes = info.kept;
            matches.push_back(std::move(m));
        }
        if (matches.size() > matchBase && !ctvals.empty())
            candTails.emplace(cf.addr, std::move(ctvals));
        if (verifications >= opt.maxVerifications) break;
    }

    std::stable_sort(matches.begin(), matches.end(),
                     [](const ResigMatch& a, const ResigMatch& b) {
                         if (a.score != b.score) return a.score > b.score;
                         return a.entry < b.entry;
                     });

    // Tail-reference confirmation: entry.tailRefs[j] names the bundle
    // entry the j-th wildcarded pointer should point at. A reference
    // is confirmed when the candidate's own wildcarded pointer values
    // contain an address where that referenced entry also matched.
    // Runs on the full sorted set (pre-cap) so refs to entries whose
    // own match ranks below maxResults still confirm.
    if (opt.useTailRefs && anyTailRefs) {
        std::unordered_map<uint32_t, std::unordered_set<Addr>> refTargets;
        for (const ResigMatch& m : matches)
            refTargets[static_cast<uint32_t>(m.entry)].insert(m.addr);
        for (ResigMatch& m : matches) {
            const ResigEntry& e = bundle.entries[m.entry];
            if (e.tailRefs.empty()) continue;
            auto ci = candTails.find(m.addr);
            if (ci == candTails.end()) continue;
            const size_t n =
                std::min(e.tailRefs.size(), e.tails.size());
            for (size_t j = 0; j < n; ++j) {
                const uint32_t r = e.tailRefs[j];
                if (r == kTailRefNone) continue;
                ++m.tailTotal;
                auto ri = refTargets.find(r);
                if (ri == refTargets.end()) continue;
                for (const Addr v : ci->second)
                    if (ri->second.count(v) != 0) {
                        ++m.tailHits;
                        break;
                    }
            }
        }
    }

    if (matches.size() > opt.maxResults) matches.resize(opt.maxResults);
    return Result<std::vector<ResigMatch>>::success(std::move(matches));
}

}  // namespace dc
