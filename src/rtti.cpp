// RTTI type-name recovery — see include/dc/rtti.hpp for the coverage
// contract. String scanning is format-agnostic; correlation consumes the
// BinaryImage segment/symbol model.

#include "dc/rtti.hpp"

#include "dc/arch.hpp"
#include "dc/demangle.hpp"

#include <iomanip>
#include <optional>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace dc {
namespace {

// Generous bound: real RTTI names are far shorter; the cap only stops a
// pathological token from reaching the demangler.
constexpr size_t kMaxNameLen = 512;
// Per-vtable cap on decoded slots. Real vtables are far smaller; the cap
// only stops a miscorrelated "vtable" (or a vtable fused with following
// data that happens to look executable) from emitting an unbounded list.
constexpr size_t kMaxVtableSlots = 1024;
// _Z1fI + enc + Ev wraps the bare type encoding as a template argument so
// the Itanium parser must consume it as exactly ONE <type> (a bare
// "_Z1f"+enc probe would accept encodings that are really two types).
constexpr size_t kItaniumProbeOverhead = 8;  // "_Z1fI" + "Ev"

bool itaniumChar(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '$';
}

bool tokenChar(unsigned char c) {
    return itaniumChar(c) || c == '.' || c == '?' || c == '@';
}

// Demangle a bare Itanium TYPE encoding (the bytes stored in a typeinfo
// name object, e.g. "N1a1b1BE", "1A", "Pi") by wrapping it as a template
// argument: "_Z1fI<enc>Ev" -> "f<<type>>()". Returns the inner type
// spelling, or empty on any parse failure / non-type result.
std::string demangleItaniumType(std::string_view enc) {
    if (enc.empty() || enc.size() + kItaniumProbeOverhead > 4000)
        return {};
    std::string probe = "_Z1fI";
    probe.append(enc);
    probe += "Ev";
    std::string d = demangle(probe);
    if (d == probe) return {};
    // Expected shape: "f<T>()".
    if (d.size() < 6 || d.compare(0, 2, "f<") != 0 ||
        d.compare(d.size() - 3, 3, ">()") != 0)
        return {};
    std::string inner = d.substr(2, d.size() - 5);
    // Expression template-args ("Li42E") demangle to bare literals; a type
    // spelling always contains at least one letter/underscore.
    if (inner.find_first_of("abcdefghijklmnopqrstuvwxyz"
                            "ABCDEFGHIJKLMNOPQRSTUVWXYZ_") ==
        std::string::npos)
        return {};
    // The template-arg production accepts a LIST of args, so an encoding
    // that is really two concatenated types ("xx" -> "long long,
    // long long") demangles "successfully". A genuine single type never
    // has a comma at angle/paren/bracket depth 0 — reject those.
    int angle = 0, paren = 0, bracket = 0;
    for (char c : inner) {
        switch (c) {
        case '<': ++angle; break;
        case '>': --angle; break;
        case '(': ++paren; break;
        case ')': --paren; break;
        case '[': ++bracket; break;
        case ']': --bracket; break;
        case ',':
            if (angle == 0 && paren == 0 && bracket == 0) return {};
            break;
        default: break;
        }
    }
    return inner;
}

// Validate + undecorate one NUL-terminated token. Returns true and fills
// `name` on success.
bool classifyToken(std::string_view tok, Addr addr,
                   const RttiScanOptions& opts, RttiName& name) {
    if (tok.size() < 2 || tok.size() > kMaxNameLen) return false;
    for (unsigned char c : tok)
        if (!tokenChar(c)) return false;

    if (opts.scanMsvc && tok.size() >= 4 && tok[0] == '.' && tok[1] == '?' &&
        tok[2] == 'A') {
        // MSVC TypeDescriptor: ".?AV/.?AU/.?AT" + qualified name + "@@".
        std::string d = demangle(tok);
        if (d == tok) return false;
        name.addr = addr;
        name.encoded = std::string(tok);
        name.demangled = std::move(d);
        name.encoding = RttiEncoding::Msvc;
        name.origin = RttiOrigin::StringScan;
        return true;
    }

    if (opts.scanItanium) {
        // Itanium typeinfo-name strings are the bare type encoding — no
        // _ZTS prefix, no leading marker. Single-letter builtin encodings
        // are rejected by the length floor above in spirit but a 2-char
        // builtin pair could still parse; the template-arg probe keeps
        // acceptance to genuine single-type encodings.
        std::string t = demangleItaniumType(tok);
        if (t.empty()) return false;
        name.addr = addr;
        name.encoded = std::string(tok);
        name.demangled = std::move(t);
        name.encoding = RttiEncoding::Itanium;
        name.origin = RttiOrigin::StringScan;
        return true;
    }
    return false;
}

uint64_t readLE(const uint8_t* p, unsigned n) {
    uint64_t v = 0;
    for (unsigned i = 0; i < n; ++i) v |= uint64_t(p[i]) << (8 * i);
    return v;
}

// One materialized segment reduced to what the scanner needs.
struct SegView {
    Addr base = 0;
    std::span<const uint8_t> bytes;
};

struct ScanCtx {
    const BinaryImage* img = nullptr;
    std::vector<SegView> segs;
    unsigned ptrBytes = 8;
};

bool wordEquals(const SegView& s, size_t off, uint64_t want,
                unsigned ptrBytes) {
    if (off + ptrBytes > s.bytes.size()) return false;
    return readLE(s.bytes.data() + off, ptrBytes) == want;
}

// First ptrBytes-aligned offset inside the segment (absolute address
// alignment — tables are naturally aligned).
size_t firstAligned(const SegView& s, unsigned align) {
    size_t rem = static_cast<size_t>(s.base % align);
    return rem == 0 ? 0 : align - rem;
}

// Like forEachWordEq but the target is a member of a set.
template <typename F>
void forEachWordIn(const ScanCtx& ctx,
                   const std::unordered_map<uint64_t, size_t>& targets,
                   F&& cb) {
    for (const SegView& s : ctx.segs) {
        size_t off = firstAligned(s, ctx.ptrBytes);
        for (; off + ctx.ptrBytes <= s.bytes.size(); off += ctx.ptrBytes) {
            uint64_t w = readLE(s.bytes.data() + off, ctx.ptrBytes);
            auto it = targets.find(w);
            if (it != targets.end()) cb(s.base + off, it->second);
        }
    }
}

// Read a pointer-sized little-endian word at an absolute address.
bool readPtrAt(const ScanCtx& ctx, Addr addr, uint64_t& out) {
    if (ctx.img == nullptr) return false;
    auto v = ctx.img->view(addr, ctx.ptrBytes);
    if (!v.has_value() || v->size() < ctx.ptrBytes) return false;
    out = readLE(v->data(), ctx.ptrBytes);
    return true;
}

bool isExecAddr(const ScanCtx& ctx, Addr addr) {
    if (ctx.img == nullptr) return false;
    return ctx.img->isExecutable(addr, ctx.ptrBytes);
}

enum class TiKind : uint8_t { Unknown, Plain, Single, Multi };
void recoverItaniumBases(
    ScanCtx& ctx, RttiInventory& inv,
    const std::unordered_map<uint64_t, size_t>& tiByAddr,
    const RttiScanOptions& opts);

// Itanium pointer-graph correlation: locate typeinfo objects (words that
// point at a name string, sanity-checked by a mapped vtable pointer at
// object-0) then vtables (words that point at a typeinfo object, checked
// by offset-to-top magnitude + an executable first entry).
void correlateItanium(ScanCtx& ctx, RttiInventory& inv,
                      const RttiScanOptions& opts) {
    // name address -> index (all names, both origins); doubles as the
    // pointer-scan target set so pass 1 is a single sweep of the image.
    std::unordered_map<uint64_t, size_t> nameByAddr;
    for (size_t i = 0; i < inv.names.size(); ++i)
        nameByAddr.emplace(inv.names[i].addr, i);

    // Pass 1: typeinfo objects. The name-pointer slot of a
    // __class_type_info object sits ptrSize after its own vtable pointer,
    // so object base = hitAddr - ptrSize. Require the word at the object
    // base to be a mapped pointer (the type_info vtable).
    // Seed dedupe sets with symbol-derived records so the pointer scan
    // doesn't double-report structures already anchored by _ZTI/_ZTV.
    std::unordered_set<uint64_t> tiSeen;
    for (const RttiTypeInfoRef& t : inv.typeInfos) tiSeen.insert(t.objectAddr);
    forEachWordIn(ctx, nameByAddr, [&](Addr hit, size_t ni) {
        if (inv.typeInfos.size() >= opts.maxRefs) return;
        if (hit < ctx.ptrBytes) return;
        Addr obj = hit - ctx.ptrBytes;
        if (!tiSeen.insert(obj).second) return;
        uint64_t vt = 0;
        if (!readPtrAt(ctx, obj, vt)) return;
        if (vt == 0 || !ctx.img->view(vt, 1).has_value()) return;
        RttiTypeInfoRef ref;
        ref.objectAddr = obj;
        ref.nameSlotAddr = hit;
        ref.nameIndex = ni;
        ref.origin = RttiOrigin::PointerScan;
        inv.typeInfos.push_back(ref);
    });

    // object address -> typeInfos index
    std::unordered_map<uint64_t, size_t> tiByAddr;
    for (size_t i = 0; i < inv.typeInfos.size(); ++i)
        tiByAddr.emplace(inv.typeInfos[i].objectAddr, i);

    // Pass 2: vtables. A word equal to a typeinfo object address at slot
    // V is vtable[-1]; the address point is V + ptrSize. Checks:
    //   * offset-to-top word at V - ptrSize is 0 or a small signed value
    //   * the word at the address point is an executable address
    std::unordered_set<uint64_t> vtSeen;
    for (const RttiVtableRef& v : inv.vtables) vtSeen.insert(v.addressPoint);
    forEachWordIn(ctx, tiByAddr, [&](Addr slot, size_t tiIdx) {
        if (inv.vtables.size() >= opts.maxRefs) return;
        if (slot < 2 * ctx.ptrBytes) return;
        Addr ap = slot + ctx.ptrBytes;
        if (!vtSeen.insert(ap).second) return;
        // offset-to-top (signed, ptrBytes wide)
        uint64_t raw = 0;
        {
            auto v = ctx.img->view(slot - ctx.ptrBytes, ctx.ptrBytes);
            if (!v.has_value()) return;
            raw = readLE(v->data(), ctx.ptrBytes);
        }
        int64_t ott = static_cast<int64_t>(raw);
        if (ott != 0 && (ott > 65536 || ott < -65536)) return;
        uint64_t first = 0;
        if (!readPtrAt(ctx, ap, first)) return;
        if (first == 0 || !isExecAddr(ctx, first)) return;
        const RttiTypeInfoRef& ti = inv.typeInfos[tiIdx];
        RttiVtableRef vr;
        vr.addressPoint = ap;
        vr.typeInfoSlotAddr = slot;
        vr.typeInfoAddr = ti.objectAddr;
        vr.typeInfoIndex = ti.nameIndex;
        vr.origin = RttiOrigin::PointerScan;
        vr.heuristic = true;
        inv.vtables.push_back(vr);
    });

    recoverItaniumBases(ctx, inv, tiByAddr, opts);
}

// Itanium base-class edges. A typeinfo object's own vtable identifies its
// concrete kind: vptr -> address point, and the vtable[-1] slot (vptr -
// ptrBytes) points at the typeinfo object of the typeinfo class itself
// (e.g. __si_class_type_info). Resolving that pointer through the
// discovered-typeinfo map yields the class's typeinfo-name string, which
// tells us the object layout — a RESOLVED pointer chain, not a name guess.
//
//   * __class_type_info:      [vptr][name]                       -> no bases
//   * __si_class_type_info:   [vptr][name][base_type*]          -> 1 edge
//   * __vmi_class_type_info:  [vptr][name][flags][count]
//                             [{base_type*, offset_flags}...]   -> count edges
//
// Only objects whose kind resolves through the chain above produce edges;
// unknown layouts are skipped rather than guessed. Each base pointer is an
// OBSERVED image word: proven when it equals a discovered typeinfo object
// address, heuristic when mapped but unresolved, skipped when null/unmapped.
TiKind classifyTypeInfoKind(const ScanCtx& ctx,
                            const std::unordered_map<uint64_t, size_t>&
                                tiByAddr,
                            const RttiInventory& inv, Addr obj) {
    uint64_t vt = 0;
    if (!readPtrAt(ctx, obj, vt) || vt < ctx.ptrBytes) return TiKind::Unknown;
    uint64_t owner = 0;
    if (!readPtrAt(ctx, vt - ctx.ptrBytes, owner)) return TiKind::Unknown;
    auto it = tiByAddr.find(owner);
    if (it == tiByAddr.end()) return TiKind::Unknown;
    const RttiTypeInfoRef& tref = inv.typeInfos[it->second];
    if (tref.nameIndex >= inv.names.size()) return TiKind::Unknown;
    const std::string& enc = inv.names[tref.nameIndex].encoded;
    // Check the more specific spellings first (neither is a substring of
    // the others, but ordering keeps the intent explicit).
    if (enc.find("__vmi_class_type_info") != std::string::npos)
        return TiKind::Multi;
    if (enc.find("__si_class_type_info") != std::string::npos)
        return TiKind::Single;
    if (enc.find("__class_type_info") != std::string::npos)
        return TiKind::Plain;
    return TiKind::Unknown;
}

void recoverItaniumBases(ScanCtx& ctx, RttiInventory& inv,
                         const std::unordered_map<uint64_t, size_t>&
                             tiByAddr,
                         const RttiScanOptions& opts) {
    if (ctx.img == nullptr) return;
    const unsigned p = ctx.ptrBytes;

    auto addEdge = [&](size_t dti, Addr target, uint64_t offFlags,
                       RttiBaseKind kind) {
        if (target == 0) return;
        if (!ctx.img->view(target, 1).has_value()) return;
        // Linear dedupe: (derived typeinfo, observed base target).
        for (const RttiBaseEdge& e : inv.baseEdges)
            if (e.derivedTypeInfo == dti && e.baseTarget == target &&
                e.kind == kind)
                return;
        RttiBaseEdge e;
        e.derivedTypeInfo = dti;
        e.baseTarget = target;
        e.offsetFlags = offFlags;
        e.kind = kind;
        auto bit = tiByAddr.find(target);
        if (bit != tiByAddr.end()) {
            e.baseTypeInfo = bit->second;
            e.proven = true;
        }
        inv.baseEdges.push_back(e);
    };

    for (size_t dti = 0; dti < inv.typeInfos.size(); ++dti) {
        if (inv.baseEdges.size() >= opts.maxRefs) break;
        const Addr obj = inv.typeInfos[dti].objectAddr;
        switch (classifyTypeInfoKind(ctx, tiByAddr, inv, obj)) {
        case TiKind::Single: {
            uint64_t base = 0;
            if (readPtrAt(ctx, obj + 2 * p, base))
                addEdge(dti, static_cast<Addr>(base), 0,
                        RttiBaseKind::ItaniumSingle);
            break;
        }
        case TiKind::Multi: {
            uint64_t count = 0;
            if (!readPtrAt(ctx, obj + 3 * p, count)) break;
            if (count == 0 || count > 256) break;  // sanity cap
            for (uint64_t i = 0; i < count; ++i) {
                const Addr slot = obj + 4 * p + i * 2 * p;
                uint64_t base = 0, off = 0;
                if (!readPtrAt(ctx, slot, base)) break;
                readPtrAt(ctx, slot + p, off);  // offset_flags (best effort)
                addEdge(dti, static_cast<Addr>(base), off,
                        RttiBaseKind::ItaniumMulti);
                if (inv.baseEdges.size() >= opts.maxRefs) break;
            }
            break;
        }
        default:
            break;
        }
    }
}

// MSVC x64 RTTI correlation: TypeDescriptor name strings sit 16 bytes
// into the descriptor object ([vftable ptr][spare][name...]). The
// descriptor is referenced by 32-bit RVA from the
// RTTICompleteObjectLocator (signature==1, offset/cdOffset small), and
// the vftable references the COL by 32-bit RVA in the slot before the
// address point. Best-effort; x86/x64 layout differences limit this to
// addrBits==64.
void correlateMsvc(ScanCtx& ctx, RttiInventory& inv,
                   const RttiScanOptions& opts) {
    if (ctx.ptrBytes != 8 || ctx.img == nullptr) return;
    Addr base = ctx.img->imageBase();

    // TypeDescriptor object address per MSVC name.
    struct DescRef { Addr desc; size_t nameIdx; };
    std::vector<DescRef> descs;
    for (size_t i = 0; i < inv.names.size(); ++i) {
        if (inv.names[i].encoding != RttiEncoding::Msvc) continue;
        if (inv.names[i].addr < 2 * ctx.ptrBytes) continue;
        DescRef d{inv.names[i].addr - 2 * ctx.ptrBytes, i};
        descs.push_back(d);
        RttiTypeInfoRef ref;
        ref.objectAddr = d.desc;
        ref.nameSlotAddr = inv.names[i].addr;  // name is embedded, not
                                               // pointer-referenced
        ref.nameIndex = i;
        ref.origin = RttiOrigin::Derived;
        inv.typeInfos.push_back(ref);
    }
    if (descs.empty()) return;

    // nameIndex -> typeInfos index for the Derived (TypeDescriptor) refs.
    std::unordered_map<size_t, size_t> tiByNameIdx;
    for (size_t i = 0; i < inv.typeInfos.size(); ++i)
        if (inv.typeInfos[i].origin == RttiOrigin::Derived)
            tiByNameIdx.emplace(inv.typeInfos[i].nameIndex, i);

    // For each descriptor, find Complete Object Locators: a dword equal
    // to (desc - imageBase) at COL+12, with signature==1 and small
    // offset/cdOffset dwords before it. Single dword sweep over the
    // image keyed by descriptor RVA.
    std::unordered_map<uint32_t, std::vector<size_t>> descByRva;
    for (size_t i = 0; i < descs.size(); ++i) {
        const DescRef& d = descs[i];
        if (d.desc < base) continue;
        uint64_t rva = d.desc - base;
        if (rva > 0xFFFFFFFFull) continue;
        descByRva[static_cast<uint32_t>(rva)].push_back(i);
    }
    if (descByRva.empty()) return;

    struct ColRef { Addr col; size_t descNameIdx; };
    std::vector<ColRef> cols;
    for (const SegView& s : ctx.segs) {
        size_t start = firstAligned(s, 4);
        for (size_t off = start; off + 4 <= s.bytes.size(); off += 4) {
            uint32_t w = static_cast<uint32_t>(readLE(s.bytes.data() + off, 4));
            auto it = descByRva.find(w);
            if (it == descByRva.end()) continue;
            Addr hit = s.base + off;
            if (hit < 12) continue;
            // COL candidate base = hit - 12; verify signature/fields
            auto cv = ctx.img->view(hit - 12, 20);
            if (!cv.has_value() || cv->size() < 20) continue;
            const uint8_t* c = cv->data();
            uint32_t sig = static_cast<uint32_t>(readLE(c, 4));
            uint32_t offv = static_cast<uint32_t>(readLE(c + 4, 4));
            uint32_t cdv = static_cast<uint32_t>(readLE(c + 8, 4));
            if (sig != 1) continue;
            if (offv > 0x10000 || cdv > 0x10000) continue;
            uint32_t chd = static_cast<uint32_t>(readLE(c + 16, 4));
            if (chd == 0) continue;
            for (size_t di : it->second)
                cols.push_back({hit - 12, descs[di].nameIdx});
        }
    }
    if (cols.empty()) return;

    // Base-class edges: each COL's pClassDescriptor dword (COL+16, already
    // validated nonzero above) is an RVA to an RTTIClassHierarchyDescriptor
    // {signature, attributes, numBaseClasses, pBaseClassArray(RVA)}. The
    // base array holds 24-byte RTTIBaseClassDescriptor entries whose first
    // dword is the base TypeDescriptor's RVA. An edge is proven when that
    // RVA resolves to a discovered MSVC typeinfo object (the Derived
    // TypeDescriptor refs); mapped-but-unresolved targets are heuristic.
    {
        // typeinfo object address -> typeInfos index (MSVC TypeDescriptor
        // refs carry objectAddr == descriptor address).
        std::unordered_map<uint64_t, size_t> tiByObj;
        for (size_t i = 0; i < inv.typeInfos.size(); ++i)
            tiByObj.emplace(inv.typeInfos[i].objectAddr, i);

        for (const ColRef& col : cols) {
            if (inv.baseEdges.size() >= opts.maxRefs) return;
            // pClassDescriptor RVA at COL+16 -> RTTIClassHierarchyDescriptor
            // {signature, attributes, numBaseClasses, pBaseClassArray RVA}.
            uint64_t chd = 0;
            {
                auto cv = ctx.img->view(col.col + 16, 4);
                if (!cv.has_value() || cv->size() < 4) continue;
                chd = readLE(cv->data(), 4);
                if (chd == 0 || chd > 0xFFFFFFFFull) continue;
            }
            Addr hda = base + static_cast<uint32_t>(chd);
            auto hd = ctx.img->view(hda, 16);
            if (!hd.has_value() || hd->size() < 16) continue;
            const uint8_t* h = hd->data();
            uint32_t numBases = static_cast<uint32_t>(readLE(h + 8, 4));
            uint32_t arrRva = static_cast<uint32_t>(readLE(h + 12, 4));
            if (numBases == 0 || numBases > 1024 || arrRva == 0) continue;
            Addr arr = base + arrRva;

            // Derived side: the COL's own TypeDescriptor typeinfo index.
            size_t dti = ~size_t{0};
            auto dit = tiByNameIdx.find(col.descNameIdx);
            if (dit != tiByNameIdx.end()) dti = dit->second;
            if (dti == ~size_t{0}) continue;

            for (uint32_t i = 0; i < numBases; ++i) {
                auto ev = ctx.img->view(arr + i * 24, 4);
                if (!ev.has_value() || ev->size() < 4) break;
                uint64_t trva = readLE(ev->data(), 4);
                if (trva == 0 || trva > 0xFFFFFFFFull) continue;
                Addr descAddr = base + static_cast<uint32_t>(trva);
                if (!ctx.img->view(descAddr, 16).has_value()) continue;
                // dedupe on (derived, baseTarget)
                bool dup = false;
                for (const RttiBaseEdge& e : inv.baseEdges)
                    if (e.derivedTypeInfo == dti &&
                        e.baseTarget == descAddr && e.kind == RttiBaseKind::Msvc) {
                        dup = true;
                        break;
                    }
                if (dup) continue;
                RttiBaseEdge e;
                e.derivedTypeInfo = dti;
                e.baseTarget = descAddr;
                e.kind = RttiBaseKind::Msvc;
                auto bit = tiByObj.find(descAddr);
                if (bit != tiByObj.end()) {
                    e.baseTypeInfo = bit->second;
                    e.proven = true;
                }
                inv.baseEdges.push_back(e);
                if (inv.baseEdges.size() >= opts.maxRefs) return;
            }
        }
    }

    // Vftable: dword equal to (col - imageBase) in the slot preceding the
    // address point. On x64 the RVA dword sits either immediately before
    // the first function pointer (hit % 8 == 4 -> ap = hit + 4) or in the
    // low half of the preceding 8-byte slot (hit % 8 == 0 -> ap = hit + 8,
    // high dword padding). Accept whichever yields an executable pointer.
    // Single dword sweep keyed by COL RVA.
    std::unordered_map<uint32_t, std::vector<size_t>> colByRva;
    for (size_t i = 0; i < cols.size(); ++i) {
        if (cols[i].col < base) continue;
        uint64_t rva = cols[i].col - base;
        if (rva > 0xFFFFFFFFull) continue;
        colByRva[static_cast<uint32_t>(rva)].push_back(i);
    }
    std::unordered_set<uint64_t> vtSeen;
    for (const SegView& s : ctx.segs) {
        size_t start = firstAligned(s, 4);
        for (size_t off = start; off + 4 <= s.bytes.size(); off += 4) {
            uint32_t w = static_cast<uint32_t>(readLE(s.bytes.data() + off, 4));
            auto it = colByRva.find(w);
            if (it == colByRva.end()) continue;
            Addr hit = s.base + off;
            Addr ap = 0;
            if (hit % 8 == 4) {
                ap = hit + 4;   // RVA dword immediately precedes vftable
            } else if (hit % 8 == 0) {
                ap = hit + 8;   // RVA in low dword of preceding slot
            } else {
                continue;
            }
            if (!vtSeen.insert(ap).second) continue;
            uint64_t first = 0;
            if (!readPtrAt(ctx, ap, first)) continue;
            if (first == 0 || !isExecAddr(ctx, first)) continue;
            for (size_t ci : it->second) {
                // descriptor typeInfo index for this COL's name
                size_t tiIdx = ~size_t{0};
                auto tiIt = tiByNameIdx.find(cols[ci].descNameIdx);
                if (tiIt != tiByNameIdx.end()) tiIdx = tiIt->second;
                RttiVtableRef vr;
                vr.addressPoint = ap;
                vr.typeInfoSlotAddr = hit;
                vr.typeInfoAddr = tiIdx != ~size_t{0}
                                      ? inv.typeInfos[tiIdx].objectAddr : 0;
                vr.typeInfoIndex = tiIdx != ~size_t{0}
                                       ? inv.typeInfos[tiIdx].nameIndex
                                       : ~size_t{0};
                vr.origin = RttiOrigin::PointerScan;
                vr.heuristic = true;
                inv.vtables.push_back(vr);
            }
            if (inv.vtables.size() >= opts.maxRefs) return;
        }
    }
}

// Vtable -> function decoding. Starting at each located vtable's address
// point, consecutive pointer-sized words that hold executable addresses
// are the virtual-function slots (Itanium and MSVC layouts agree here:
// slot 0 at the address point is the first virtual). The walk stops at
// the first zero / unmapped / non-executable word — in practice the next
// vtable's offset-to-top or a data word — or at kMaxVtableSlots.
//
// Each slot->target edge is OBSERVED BYTES (asserted). Whether `target`
// is a function ENTRY is proven only when a Function-kind image symbol
// starts exactly there; otherwise the slot is flagged heuristic. The
// slot ORDER is the class's virtual-method order, so a decoded slot is
// proof that `target` implements that virtual — subject to the vtable's
// own provenance flag.
void decodeVtableMethods(ScanCtx& ctx, RttiInventory& inv) {
    if (ctx.img == nullptr) return;
    // Function-start map: addr -> symbol name (first record wins).
    std::unordered_map<uint64_t, const std::string*> fnByAddr;
    for (const ImageSymbol& s : ctx.img->symbols) {
        if (s.kind != SymbolKind::Function || s.value == 0) continue;
        fnByAddr.emplace(s.value, &s.name);
    }
    for (RttiVtableRef& v : inv.vtables) {
        v.methods.clear();
        Addr slot = v.addressPoint;
        for (size_t i = 0; i < kMaxVtableSlots; ++i, slot += ctx.ptrBytes) {
            uint64_t target = 0;
            if (!readPtrAt(ctx, slot, target)) break;
            if (target == 0 || !isExecAddr(ctx, target)) break;
            RttiMethodSlot m;
            m.slotAddr = slot;
            m.index = i;
            m.target = target;
            auto it = fnByAddr.find(target);
            if (it != fnByAddr.end()) {
                m.function = *it->second;
                m.heuristic = false;
            } else {
                m.heuristic = true;
            }
            v.methods.push_back(std::move(m));
        }
    }
}

} // namespace

std::vector<RttiName> scanRttiNames(std::span<const uint8_t> bytes,
                                    Addr base,
                                    const RttiScanOptions& opts) {
    std::vector<RttiName> out;
    size_t i = 0;
    while (i < bytes.size() && out.size() < opts.maxNames) {
        // token = maximal run up to next NUL; must be NUL-terminated.
        size_t j = i;
        while (j < bytes.size() && bytes[j] != 0) ++j;
        if (j < bytes.size() && j > i) {
            std::string_view tok(reinterpret_cast<const char*>(bytes.data() + i),
                                 j - i);
            RttiName nm;
            if (classifyToken(tok, base + i, opts, nm))
                out.push_back(std::move(nm));
        }
        i = j + 1;
    }
    return out;
}

const RttiName* RttiInventory::findNameByAddr(Addr addr) const {
    for (const RttiName& n : names)
        if (n.addr == addr) return &n;
    return nullptr;
}

const RttiName* RttiInventory::findNameByText(std::string_view text) const {
    for (const RttiName& n : names)
        if (n.demangled == text) return &n;
    return nullptr;
}

RttiInventory scanRtti(const BinaryImage& img,
                       const RttiScanOptions& opts) {
    RttiInventory inv;

    const ArchInfo* arch = archById(img.arch());
    unsigned ptrBits = arch ? arch->addrBits : 64;
    if (ptrBits != 32 && ptrBits != 64) ptrBits = 64;
    ScanCtx ctx;
    ctx.img = &img;
    ctx.ptrBytes = ptrBits / 8;

    // Materialize segment views once; names are scanned per segment so
    // addresses are absolute.
    for (const ImageSegment& seg : img.segments) {
        if (seg.memsz == 0) continue;
        auto v = img.view(seg.vaddr, seg.memsz);
        if (!v.has_value()) continue;
        SegView sv;
        sv.base = seg.vaddr;
        sv.bytes = *v;
        ctx.segs.push_back(sv);
        if (opts.scanItanium || opts.scanMsvc) {
            for (RttiName& n :
                 scanRttiNames(sv.bytes, sv.base, opts)) {
                if (inv.names.size() >= opts.maxNames) break;
                inv.names.push_back(std::move(n));
            }
        }
    }

    // Symbol-derived names + typeinfo/vtable records. Only _ZTS symbols
    // mint name entries (the symbol's value IS the typeinfo-name string);
    // _ZTI/_ZTV reference the same encoding and resolve their nameIndex
    // through the encoded-text map. Two passes so _ZTS ordering vs _ZTI
    // doesn't matter.
    struct PendingSym { Addr addr; size_t nameIdx; };
    std::vector<PendingSym> zti, ztv;
    {
        std::unordered_map<Addr, size_t> nameByAddr;
        std::unordered_map<std::string, size_t> nameByEnc;
        for (size_t i = 0; i < inv.names.size(); ++i) {
            nameByAddr.emplace(inv.names[i].addr, i);
            nameByEnc.emplace(inv.names[i].encoded, i);
        }
        // Pass A: _ZTS — ensure a name record exists at sym.value.
        for (const ImageSymbol& sym : img.symbols) {
            if (sym.name.rfind("_ZTS", 0) != 0) continue;
            // View into sym.name itself — NOT sym.name.substr(4), whose
            // temporary std::string dies at the semicolon and leaves the
            // view dangling (SSO bytes may read back correct in release
            // builds, which made this look deterministic for a long time).
            std::string_view body = std::string_view(sym.name).substr(4);
            if (body.empty() || body.size() + 8 > 4000) continue;
            if (nameByAddr.count(sym.value)) continue;
            std::string t = demangleItaniumType(body);
            if (t.empty()) continue;
            if (inv.names.size() >= opts.maxNames) break;
            RttiName nm;
            nm.addr = sym.value;
            nm.encoded = std::string(body);
            nm.demangled = std::move(t);
            nm.encoding = RttiEncoding::Itanium;
            nm.origin = RttiOrigin::Symbol;
            size_t ni = inv.names.size();
            inv.names.push_back(std::move(nm));
            nameByAddr.emplace(sym.value, ni);
            nameByEnc.emplace(inv.names.back().encoded, ni);
        }
        // Pass B: _ZTI / _ZTV — resolve the name by encoded text.
        for (const ImageSymbol& sym : img.symbols) {
            std::string_view sn = sym.name;
            bool isTi = sn.rfind("_ZTI", 0) == 0;
            bool isTv = !isTi && sn.rfind("_ZTV", 0) == 0;
            if (!isTi && !isTv) continue;
            std::string_view body = sn.substr(4);
            if (body.empty() || body.size() + 8 > 4000) continue;
            size_t ni = ~size_t{0};
            auto eit = nameByEnc.find(std::string(body));
            if (eit != nameByEnc.end()) ni = eit->second;
            if (isTi)
                zti.push_back({sym.value, ni});
            else
                ztv.push_back({sym.value, ni});
        }
        // typeinfo objects from _ZTI symbols
        for (const PendingSym& p : zti) {
            RttiTypeInfoRef ref;
            ref.objectAddr = p.addr;
            ref.nameSlotAddr = p.addr + ctx.ptrBytes;
            ref.nameIndex = p.nameIdx;
            ref.origin = RttiOrigin::Symbol;
            inv.typeInfos.push_back(ref);
        }
        // typeinfo addr -> typeInfos index for _ZTV resolution
        std::unordered_map<uint64_t, size_t> tiByAddr;
        for (size_t i = 0; i < inv.typeInfos.size(); ++i)
            tiByAddr.emplace(inv.typeInfos[i].objectAddr, i);
        // vtables from _ZTV symbols: symbol points at the vtable object
        // start (offset-to-top slot); address point is +2*ptrSize.
        for (const PendingSym& p : ztv) {
            Addr ap = p.addr + 2 * ctx.ptrBytes;
            Addr slot = p.addr + ctx.ptrBytes;
            uint64_t tiAddr = 0;
            RttiVtableRef vr;
            vr.addressPoint = ap;
            vr.typeInfoSlotAddr = slot;
            vr.origin = RttiOrigin::Symbol;
            vr.heuristic = false;
            vr.typeInfoIndex = p.nameIdx;
            if (readPtrAt(ctx, slot, tiAddr)) {
                vr.typeInfoAddr = tiAddr;
                auto it = tiByAddr.find(tiAddr);
                if (it != tiByAddr.end()) {
                    vr.typeInfoIndex = inv.typeInfos[it->second].nameIndex;
                }
            }
            inv.vtables.push_back(vr);
        }
    }

    if (opts.correlate) {
        bool anyItanium = false, anyMsvc = false;
        for (const RttiName& n : inv.names) {
            if (n.encoding == RttiEncoding::Itanium) anyItanium = true;
            else anyMsvc = true;
        }
        if (anyItanium) correlateItanium(ctx, inv, opts);
        if (anyMsvc) correlateMsvc(ctx, inv, opts);
    }

    // Slot decoding runs even with correlate=false: symbol-anchored
    // (_ZTV) vtables need no pointer-graph walk, and decodeVtableMethods
    // only reads vtable bytes + the symbol table.
    if (opts.decodeMethods) decodeVtableMethods(ctx, inv);

    return inv;
}

std::string formatRttiMethodReport(const RttiInventory& inv) {
    size_t total = 0, nvt = 0;
    for (const RttiVtableRef& v : inv.vtables) {
        if (!v.methods.empty()) {
            ++nvt;
            total += v.methods.size();
        }
    }
    if (nvt == 0 && inv.baseEdges.empty()) return {};

    auto tiName = [&](size_t tiIdx) -> std::string {
        if (tiIdx == ~size_t{0} || tiIdx >= inv.typeInfos.size())
            return "?";
        const RttiTypeInfoRef& t = inv.typeInfos[tiIdx];
        if (t.nameIndex < inv.names.size())
            return inv.names[t.nameIndex].demangled;
        std::ostringstream os;
        os << "typeinfo@0x" << std::hex << t.objectAddr << std::dec;
        return os.str();
    };

    std::ostringstream os;
    if (nvt != 0) {
        os << "vtable methods: " << total << " slot(s) across " << nvt
           << " vtable(s)\n";
    }
    for (const RttiVtableRef& v : inv.vtables) {
        if (v.methods.empty()) continue;
        const RttiName* n =
            v.typeInfoIndex != ~size_t{0} && v.typeInfoIndex < inv.names.size()
                ? &inv.names[v.typeInfoIndex]
                : nullptr;
        os << "0x" << std::hex << std::setw(8) << std::setfill('0')
           << v.addressPoint << std::dec << std::setfill(' ') << "  "
           << (n ? n->demangled : "?")
           << (v.heuristic ? "  [heuristic]" : "") << "\n";
        for (const RttiMethodSlot& m : v.methods) {
            os << "  [" << m.index << "] 0x" << std::hex << std::setw(8)
               << std::setfill('0') << m.slotAddr << " -> 0x" << std::setw(8)
               << m.target << std::dec << std::setfill(' ');
            if (!m.function.empty()) {
                os << "  " << m.function << "\n";
            } else {
                os << "  (no function symbol)"
                   << (m.heuristic ? "  [heuristic]" : "") << "\n";
            }
        }
    }
    if (!inv.baseEdges.empty()) {
        os << "class hierarchy: " << inv.baseEdges.size() << " edge(s)\n";
        for (const RttiBaseEdge& e : inv.baseEdges) {
            os << "  " << tiName(e.derivedTypeInfo) << " -> "
               << tiName(e.baseTypeInfo);
            if (e.baseTypeInfo == ~size_t{0}) {
                os << "  (base target 0x" << std::hex << e.baseTarget
                   << std::dec << ")";
            }
            os << (e.proven ? "" : "  [heuristic]") << "\n";
        }
    }
    return os.str();
}

// ---------------------------------------------------------------------------
// Per-function `this`-type attribution — see rtti.hpp for the contract.
// ---------------------------------------------------------------------------
namespace {

// One Assign definition site, kept so value resolution can require the
// definition to sit earlier in the SAME basic block as its use.
struct ThisDefSite {
    int block = -1;
    int stmt = -1;
    ExprPtr value;
};
using ThisDefMap = std::unordered_map<uint32_t, std::vector<ThisDefSite>>;

// True when `e` is exactly `thisReg` or `thisReg + 0` (either operand
// order). Anything else — a nonzero offset, a different base register,
// a computed address — is not the vptr slot and is not attributed.
bool isThisVptrAddr(const ExprPtr& e, uint32_t thisReg) {
    if (!e) return false;
    if (e->kind == Expr::Kind::Reg) return e->reg == thisReg;
    if (e->kind != Expr::Kind::Bin || e->binOp != BinOp::Add) return false;
    const auto isReg = [&](const ExprPtr& x) {
        return x && x->kind == Expr::Kind::Reg && x->reg == thisReg;
    };
    const auto isZero = [&](const ExprPtr& x) {
        return x && x->kind == Expr::Kind::Imm && x->imm == 0;
    };
    return (isReg(e->lhs) && isZero(e->rhs)) ||
           (isReg(e->rhs) && isZero(e->lhs));
}

// Attempts to prove `e` evaluates to a constant at the program point
// (boundBlock, boundStmtExclusive). Resolution rules — all must hold:
//   * Imm -> its value (masked to the address width).
//   * Reg -> the NEAREST preceding Assign of that register inside the
//     same basic block (defs in other blocks cannot be ordered against
//     the use without a dominator analysis, so they never resolve).
//     Recursion is depth-capped.
//   * Bin(Add/Sub) of two resolvable operands.
// Everything else (loads, selects, calls, other binops, unresolved or
// multiply-defined registers) yields nullopt.
std::optional<uint64_t> resolveThisConst(
    const ExprPtr& e, const ThisDefMap& defs, int boundBlock,
    int boundStmt, unsigned depth, uint8_t addrBits) {
    if (!e || depth > 16) return std::nullopt;
    switch (e->kind) {
        case Expr::Kind::Imm:
            return static_cast<uint64_t>(
                maskAddr(static_cast<Addr>(e->imm), addrBits));
        case Expr::Kind::Reg: {
            const auto it = defs.find(e->reg);
            if (it == defs.end()) return std::nullopt;
            // Nearest preceding definition in the bound block.
            const ThisDefSite* best = nullptr;
            for (const ThisDefSite& d : it->second) {
                if (d.block != boundBlock || d.stmt >= boundStmt) continue;
                if (!best || d.stmt > best->stmt) best = &d;
            }
            if (!best) return std::nullopt;
            return resolveThisConst(best->value, defs, best->block,
                                    best->stmt, depth + 1, addrBits);
        }
        case Expr::Kind::Bin: {
            if (e->binOp != BinOp::Add && e->binOp != BinOp::Sub)
                return std::nullopt;
            auto l = resolveThisConst(e->lhs, defs, boundBlock, boundStmt,
                                      depth + 1, addrBits);
            if (!l) return std::nullopt;
            auto r = resolveThisConst(e->rhs, defs, boundBlock, boundStmt,
                                      depth + 1, addrBits);
            if (!r) return std::nullopt;
            const uint64_t v = e->binOp == BinOp::Add ? *l + *r : *l - *r;
            return static_cast<uint64_t>(
                maskAddr(static_cast<Addr>(v), addrBits));
        }
        default:
            return std::nullopt;
    }
}

} // namespace

std::optional<RttiThisAttribution> attributeThisType(
    const Function& fn, const RttiInventory& inv, const ArchInfo& arch) {
    if (inv.vtables.empty() || fn.blocks.empty()) return std::nullopt;
    if (arch.conv.intArgRegs.empty()) return std::nullopt;
    const uint32_t thisReg = arch.conv.intArgRegAt(0);
    if (thisReg == 0) return std::nullopt;
    const uint32_t ptrBytes = arch.addrBits / 8;
    if (ptrBytes != 4 && ptrBytes != 8) return std::nullopt;

    // Index located vtables by address point (first wins — scanRtti
    // already dedups address points, this is belt-and-braces).
    std::unordered_map<Addr, const RttiVtableRef*> vtByAp;
    for (const RttiVtableRef& v : inv.vtables)
        vtByAp.emplace(v.addressPoint, &v);
    if (vtByAp.empty()) return std::nullopt;

    // Collect Assign definition sites; bail outright on Call/Syscall —
    // both can clobber the this register (call result lands in the
    // return register, syscalls clobber the argument registers), so no
    // store in the function can be proven to see the entry `this`.
    ThisDefMap defs;
    for (size_t bi = 0; bi < fn.blocks.size(); ++bi) {
        const BasicBlock& b = fn.blocks[bi];
        for (size_t si = 0; si < b.stmts.size(); ++si) {
            const Stmt& s = b.stmts[si];
            if (s.kind == StmtKind::Assign) {
                defs[s.dst].push_back(
                    {static_cast<int>(bi), static_cast<int>(si), s.value});
            } else if (s.kind == StmtKind::Call ||
                       s.kind == StmtKind::Syscall) {
                return std::nullopt;
            }
        }
    }
    // The this register itself must never be redefined.
    if (defs.find(thisReg) != defs.end()) return std::nullopt;

    for (size_t bi = 0; bi < fn.blocks.size(); ++bi) {
        const BasicBlock& b = fn.blocks[bi];
        for (size_t si = 0; si < b.stmts.size(); ++si) {
            const Stmt& s = b.stmts[si];
            if (s.kind != StmtKind::Store || s.atomic || s.mask ||
                s.fpSize != 0 || s.width != ptrBytes)
                continue;
            if (!isThisVptrAddr(s.addr, thisReg)) continue;
            auto val = resolveThisConst(s.value, defs, static_cast<int>(bi),
                                        static_cast<int>(si), 0,
                                        arch.addrBits);
            if (!val) continue;
            const Addr ap = static_cast<Addr>(*val);
            auto it = vtByAp.find(ap);
            if (it == vtByAp.end()) continue;
            const RttiVtableRef& v = *it->second;
            RttiThisAttribution out;
            out.function = fn.address;
            out.vtable = v.addressPoint;
            out.heuristic = v.heuristic;
            if (v.typeInfoIndex != ~size_t{0} &&
                v.typeInfoIndex < inv.names.size()) {
                const RttiName& n = inv.names[v.typeInfoIndex];
                out.className = n.demangled.empty() ? n.encoded
                                                    : n.demangled;
            }
            return out;
        }
    }
    return std::nullopt;
}

std::string formatRttiThisTypeReport(
    std::span<const RttiThisAttribution> attrs) {
    if (attrs.empty()) return {};
    std::ostringstream os;
    os << "this-type attribution: " << attrs.size()
       << " function(s) receive a proven `this`\n";
    for (const RttiThisAttribution& a : attrs) {
        os << "  0x" << std::hex << std::setw(8) << std::setfill('0')
           << a.function << std::dec << std::setfill(' ');
        if (!a.functionName.empty()) os << "  " << a.functionName;
        os << "  ->  " << (a.className.empty() ? "?" : a.className)
           << "  [vtable 0x" << std::hex << std::setw(8)
           << std::setfill('0') << a.vtable << std::dec
           << std::setfill(' ') << "]"
           << (a.heuristic ? "  [heuristic vtable]" : "") << "\n";
    }
    return os.str();
}

} // namespace dc
