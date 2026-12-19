#include "dc/dwarf.hpp"
#include "dc/emit.hpp"  // sanitizeName (typedef alias spellings)

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <system_error>
#include <unordered_map>
#include <unordered_set>

namespace dc {
namespace {

// ---- DWARF constants (stable across DWARF4/5) -------------------------------

// Tags we interpret; everything else parses generically and resolves to
// "unknown" during type mapping.
constexpr uint64_t kTagArrayType = 0x01;
constexpr uint64_t kTagEnumerationType = 0x04;
constexpr uint64_t kTagFormalParameter = 0x05;
constexpr uint64_t kTagPointerType = 0x0f;
constexpr uint64_t kTagReferenceType = 0x10;
constexpr uint64_t kTagCompileUnit = 0x11;
constexpr uint64_t kTagTypeUnit = 0x41;  // DWARF5 type-unit root DIE
constexpr uint64_t kTagStructureType = 0x13;
constexpr uint64_t kTagSubroutineType = 0x15;
constexpr uint64_t kTagTypedef = 0x16;
constexpr uint64_t kTagUnionType = 0x17;
constexpr uint64_t kTagUnspecifiedParameters = 0x18;
constexpr uint64_t kTagSubrangeType = 0x21;
constexpr uint64_t kTagBaseType = 0x24;
constexpr uint64_t kTagConstType = 0x26;
constexpr uint64_t kTagSubprogram = 0x2e;
constexpr uint64_t kTagClassType = 0x02;
constexpr uint64_t kTagMember = 0x0d;
constexpr uint64_t kTagLexicalBlock = 0x0b;
constexpr uint64_t kTagInlinedSubroutine = 0x1d;
constexpr uint64_t kTagInheritance = 0x1c;
constexpr uint64_t kTagVariable = 0x34;
constexpr uint64_t kTagVolatileType = 0x35;
constexpr uint64_t kTagRestrictType = 0x37;
constexpr uint64_t kTagUnspecifiedType = 0x3f;
constexpr uint64_t kTagEnumerator = 0x28;

// Attributes we interpret.
constexpr uint64_t kAttrName = 0x03;
constexpr uint64_t kAttrLowPc = 0x11;
constexpr uint64_t kAttrHighPc = 0x12;
constexpr uint64_t kAttrByteSize = 0x0b;
constexpr uint64_t kAttrType = 0x49;
constexpr uint64_t kAttrEncoding = 0x3e;
constexpr uint64_t kAttrArtificial = 0x34;
constexpr uint64_t kAttrAbstractOrigin = 0x31;
constexpr uint64_t kAttrSpecification = 0x47;
constexpr uint64_t kAttrCallFile = 0x58;
constexpr uint64_t kAttrCallLine = 0x59;
constexpr uint64_t kAttrDataMemberLocation = 0x38;
constexpr uint64_t kAttrBitOffset = 0x0c;        // DWARF2-4: bits from MSB
constexpr uint64_t kAttrBitSize = 0x0d;          // bitfield width in bits
constexpr uint64_t kAttrDataBitOffset = 0x6b;    // DWARF5: absolute bit offset
constexpr uint64_t kAttrLowerBound = 0x22;      // DW_TAG_subrange_type
constexpr uint64_t kAttrUpperBound = 0x2f;      // DW_TAG_subrange_type
constexpr uint64_t kAttrCount = 0x37;           // DW_TAG_subrange_type
constexpr uint64_t kAttrLocation = 0x02;
constexpr uint64_t kAttrStmtList = 0x10;
constexpr uint64_t kAttrDeclFile = 0x3a;
constexpr uint64_t kAttrDeclLine = 0x3b;
constexpr uint64_t kAttrLoclistsBase = 0x8c;
constexpr uint64_t kAttrStrOffsetsBase = 0x72;  // DWARF5 .debug_str_offsets
constexpr uint64_t kAttrAddrBase = 0x73;        // DWARF5 .debug_addr
constexpr uint64_t kAttrRanges = 0x55;          // DW_AT_ranges
constexpr uint64_t kAttrRnglistsBase = 0x74;    // DWARF5 .debug_rnglists
constexpr uint64_t kAttrFrameBase = 0x40;       // CU/subprogram frame base
constexpr uint64_t kAttrDwoName = 0x76;         // DWARF5 split-DWARF .dwo file
constexpr uint64_t kAttrGNUdwoName = 0x2130;    // GNU variant (DWARF4 .dwo)
constexpr uint64_t kAttrDwoId = 0x75;           // DWARF5 skeleton .dwo signature
constexpr uint64_t kAttrGNUdwoId = 0x2131;      // GNU variant (DWARF4 .dwo)
constexpr uint64_t kAttrConstValue = 0x1c;      // DW_TAG_enumerator
constexpr uint64_t kAttrCompDir = 0x1b;         // DW_AT_comp_dir

// DW_AT_encoding values (DW_ATE_*); verified against readelf output:
// signed=5, unsigned=7, unsigned char=8.
constexpr uint64_t kEncAddress = 0x01;
constexpr uint64_t kEncBoolean = 0x02;
constexpr uint64_t kEncChar = 0x03;
constexpr uint64_t kEncFloat = 0x04;
constexpr uint64_t kEncSigned = 0x05;
constexpr uint64_t kEncSignedChar = 0x06;
constexpr uint64_t kEncUnsigned = 0x07;
constexpr uint64_t kEncUnsignedChar = 0x08;

// Forms.
constexpr uint64_t kFormAddr = 0x01;
constexpr uint64_t kFormBlock2 = 0x03;
constexpr uint64_t kFormBlock4 = 0x04;
constexpr uint64_t kFormData2 = 0x05;
constexpr uint64_t kFormData4 = 0x06;
constexpr uint64_t kFormData8 = 0x07;
constexpr uint64_t kFormString = 0x08;
constexpr uint64_t kFormBlock = 0x09;
constexpr uint64_t kFormBlock1 = 0x0a;
constexpr uint64_t kFormData1 = 0x0b;
constexpr uint64_t kFormFlag = 0x0c;
constexpr uint64_t kFormSdata = 0x0d;
constexpr uint64_t kFormStrp = 0x0e;
constexpr uint64_t kFormUdata = 0x0f;
constexpr uint64_t kFormRefAddr = 0x10;
constexpr uint64_t kFormRef1 = 0x11;
constexpr uint64_t kFormRef2 = 0x12;
constexpr uint64_t kFormRef4 = 0x13;
constexpr uint64_t kFormRef8 = 0x14;
constexpr uint64_t kFormRefUdata = 0x15;
constexpr uint64_t kFormIndirect = 0x16;
constexpr uint64_t kFormSecOffset = 0x17;
constexpr uint64_t kFormExprloc = 0x18;
constexpr uint64_t kFormFlagPresent = 0x19;
constexpr uint64_t kFormData16 = 0x1e;
constexpr uint64_t kFormLineStrp = 0x1f;
constexpr uint64_t kFormStrx = 0x1a;   // ULEB index into .debug_str_offsets
constexpr uint64_t kFormAddrx = 0x1b;  // ULEB index into .debug_addr
constexpr uint64_t kFormStrx1 = 0x25;  // fixed-width strx indices
constexpr uint64_t kFormStrx2 = 0x26;
constexpr uint64_t kFormStrx3 = 0x27;
constexpr uint64_t kFormStrx4 = 0x28;
constexpr uint64_t kFormRefSig8 = 0x20;
constexpr uint64_t kFormImplicitConst = 0x21;
constexpr uint64_t kFormLoclistx = 0x22;
constexpr uint64_t kFormRnglistx = 0x23;
constexpr uint64_t kFormRefSup4 = 0x1c;
constexpr uint64_t kFormStrpSup = 0x1d;

constexpr uint64_t kFormRefSup8 = 0x24;
constexpr uint64_t kFormAddrx1 = 0x29;  // fixed-width addrx indices
constexpr uint64_t kFormAddrx2 = 0x2a;
constexpr uint64_t kFormAddrx3 = 0x2b;
constexpr uint64_t kFormAddrx4 = 0x2c;

// DW_SECT_* column kinds used by .debug_cu_index/.debug_tu_index rows
// (DWARF5 §7.3; the same numbering appears in GNU DebugFission v2 indexes).
constexpr uint32_t kSectInfo = 1;    // .debug_info.dwo contribution
constexpr uint32_t kSectAbbrev = 3;  // .debug_abbrev.dwo contribution

// Upper bound on DIEs parsed per compile unit — hostile .debug_info
// sections must not exhaust memory (each DIE costs ~100+ bytes across
// Die/byOffset/children).
constexpr size_t kMaxDiesPerUnit = size_t{1} << 20;

// Bias added to the .dwo stream's .debug_info-space keys (cuNames,
// funcDieAddrs, aranges cuOffsets, .debug_names cuOffsets) when a parse
// handles both a primary and a .dwo unit stream, so the two offset
// namespaces can never collide. 1<<40 is far beyond any real section.
constexpr uint64_t kDwoInfoBias = uint64_t{1} << 40;

// ---- byte reader ------------------------------------------------------------

struct Reader {
    std::span<const uint8_t> d;
    size_t pos = 0;
    // Hard end bound (e.g. the current compile unit's unitEnd): reads may
    // never cross it even though `d` spans the whole section.
    size_t limit = static_cast<size_t>(-1);
    bool ok = true;

    size_t bound() const { return std::min(d.size(), limit); }
    // n <= bound - pos, never pos + n: ULEB128 lengths can approach 2^64
    // and pos + n would wrap the comparison.
    bool left(size_t n) const { return ok && pos <= bound() && n <= bound() - pos; }
    uint8_t u8() {
        if (!left(1)) { ok = false; return 0; }
        return d[pos++];
    }
    uint16_t u16() {
        if (!left(2)) { ok = false; return 0; }
        const uint16_t v = static_cast<uint16_t>(d[pos]) |
                           static_cast<uint16_t>(d[pos + 1] << 8);
        pos += 2;
        return v;
    }
    uint32_t u32() {
        if (!left(4)) { ok = false; return 0; }
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(d[pos + i]) << (8 * i);
        pos += 4;
        return v;
    }
    uint64_t u64() {
        if (!left(8)) { ok = false; return 0; }
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(d[pos + i]) << (8 * i);
        pos += 8;
        return v;
    }
    uint64_t uleb() {
        uint64_t v = 0;
        int shift = 0;
        for (;;) {
            const uint8_t b = u8();
            if (!ok) return 0;
            v |= static_cast<uint64_t>(b & 0x7f) << shift;
            if (!(b & 0x80)) return v;
            shift += 7;
            if (shift > 63) { ok = false; return 0; }
        }
    }
    int64_t sleb() {
        // Accumulate in uint64_t: signed left-shift overflow is UB, and the
        // sign extension below relies on wraparound bit patterns anyway.
        uint64_t v = 0;
        int shift = 0;
        for (;;) {
            const uint8_t b = u8();
            if (!ok) return 0;
            v |= static_cast<uint64_t>(b & 0x7f) << shift;
            shift += 7;
            if (!(b & 0x80)) {
                if (shift < 64 && (b & 0x40)) v |= ~uint64_t{0} << shift;
                return static_cast<int64_t>(v);
            }
            if (shift > 63) { ok = false; return 0; }
        }
    }
    void skip(size_t n) {
        if (!left(n)) { ok = false; return; }
        pos += n;
    }
    std::span<const uint8_t> take(size_t n) {
        if (!left(n)) { ok = false; return {}; }
        const auto s = d.subspan(pos, n);
        pos += n;
        return s;
    }
    std::string cstr() {
        const size_t start = pos;
        while (ok && pos < bound() && d[pos] != 0) ++pos;
        if (pos >= bound()) { ok = false; return {}; }
        std::string s(reinterpret_cast<const char*>(d.data() + start), pos - start);
        ++pos;  // NUL
        return s;
    }
};

// ---- abbrev table -----------------------------------------------------------

struct AbbrevAttr {
    uint64_t attr = 0;
    uint64_t form = 0;
    int64_t implicit = 0;  // DW_FORM_implicit_const value (stored in abbrev)
};

struct Abbrev {
    uint64_t tag = 0;
    bool children = false;
    std::vector<AbbrevAttr> attrs;
};

using AbbrevTable = std::unordered_map<uint64_t, Abbrev>;

bool parseAbbrevTable(std::span<const uint8_t> sec, uint32_t offset,
                      AbbrevTable& out) {
    if (offset >= sec.size()) return false;
    Reader r{sec.subspan(offset)};
    for (;;) {
        const uint64_t code = r.uleb();
        if (!r.ok) return false;
        if (code == 0) return true;
        Abbrev a;
        a.tag = r.uleb();
        a.children = r.u8() != 0;
        for (;;) {
            const uint64_t attr = r.uleb();
            const uint64_t form = r.uleb();
            if (!r.ok) return false;
            if (attr == 0 && form == 0) break;
            AbbrevAttr aa;
            aa.attr = attr;
            aa.form = form;
            if (form == kFormImplicitConst) aa.implicit = r.sleb();
            if (!r.ok) return false;
            a.attrs.push_back(aa);
        }
        out[code] = std::move(a);
    }
}

// ---- DIE records ------------------------------------------------------------

enum class AttrKind : uint8_t { None, U64, Str, Ref, RefSig };

struct AttrVal {
    AttrKind kind = AttrKind::None;
    uint64_t u = 0;           // U64 value / string-section offset / Ref offset
    uint64_t form = 0;        // DW_FORM_* that produced this value
    bool uIsAddrForm = false; // addr-form flag (high_pc class)
    std::string str;          // inline DW_FORM_string payload
    uint32_t strSec = 0;      // 0=.debug_str 1=.debug_line_str 2=inline
    std::vector<uint8_t> bytes;  // block/exprloc payload (DW_AT_location)
};

struct Die {
    uint32_t offset = 0;      // CU-relative offset of this DIE's abbrev code
    uint32_t parent = 0;      // CU-relative offset of parent DIE
    bool hasParent = false;
    uint64_t tag = 0;
    bool hasChildren = false;
    std::unordered_map<uint64_t, AttrVal> attrs;
};

struct TypeUnitPool;

struct CuContext {
    std::vector<Die> dies;
    std::unordered_map<uint32_t, uint32_t> byOffset;  // die offset -> index
    std::unordered_map<uint32_t, std::vector<uint32_t>> children;
    std::span<const uint8_t> debugStr;
    std::span<const uint8_t> lineStr;
    int addrSize = 4;
    int offsetSize = 4;
    // .debug_line file table for this CU, indexed by DW_AT_decl_file.
    std::vector<std::string> lineFiles;
    // .debug_line program rows (address -> file/line) for this CU; each
    // DwarfFunc keeps the slice overlapping its [lowPc, highPc) range.
    std::vector<DwarfLineRow> lineRows;
    // .debug_loclists section (DWARF5 LLE entries) + this CU's contribution
    // base (DW_AT_loclists_base) for DW_FORM_loclistx locations; .debug_loc
    // holds the DWARF2-4 absolute-address format instead.
    std::span<const uint8_t> loclists;
    std::span<const uint8_t> loc;
    // .debug_rnglists section (DWARF5 RLE entries) + this CU's contribution
    // base (DW_AT_rnglists_base) for DW_FORM_rnglistx DW_AT_ranges.
    std::span<const uint8_t> rnglists;
    std::span<const uint8_t> debugAddr;
    // .debug_str_offsets section + this CU's entry base
    // (DW_AT_str_offsets_base; points at the first entry, past the
    // contribution header). strx attribute values index entries of
    // offsetSize bytes that hold .debug_str offsets.
    std::span<const uint8_t> strOffsets;
    uint64_t strOffsetsBase = 0;
    // This CU's .debug_addr entry base (DW_AT_addr_base; also points at
    // the first entry). addrx indices are resolved against it.
    uint64_t addrBase = 0;
    uint64_t loclistsBase = 0;
    uint64_t rnglistsBase = 0;
    int version = 0;  // CU DWARF version — selects .debug_loclists vs .debug_loc
    // Absolute .debug_info offset of this CU's header (unitStart). DIE
    // offsets (Die::offset) are relative to it, so
    // infoOffset + dieOffset is the section-absolute DIE offset that
    // .debug_names DW_IDX_die_offset values resolve to.
    uint64_t infoOffset = 0;
    // Index of the unit stream this CU was parsed from: 0 for the
    // primary section set (or the first stream when no primary
    // .debug_info exists), then each .dwo stream in parse order — the
    // same numbering the infoOffset bias applies. Namespaces the
    // locLists/rngLists offsets recorded into DwarfInfo, which are only
    // unique within one stream's .debug_{loc,rng}lists section.
    uint64_t streamId = 0;
    // DwarfInfo::types.typedefs, populated by collectCuTypedefs before
    // signature/local resolution runs: resolveType-produced alias
    // spellings resolve their byte width through it (widthOfTypeName).
    const std::unordered_map<std::string, DwarfTypedef>* typedefs =
        nullptr;
    // Type-unit bookkeeping (DW_UT_type/DW_UT_split_type in DWARF5
    // .debug_info streams, or any unit in a DWARF4 .debug_types stream —
    // `typeSection` marks the latter). `typeSignature`/`typeDieOffset`
    // are the unit header's trailing fields; typeDieOffset uses the
    // same unit-start-relative convention as Die::offset.
    bool isTypeUnit = false;
    uint64_t typeSignature = 0;
    uint64_t typeDieOffset = 0;
    // Cross-unit type-reference resolver: every unit context points at
    // the parse-wide pool of type-unit DIE tables so DW_FORM_ref_sig8
    // attributes (kind RefSig) can hop into the signature's type unit.
    // nullptr only for contexts built outside parseDwarfSections.
    const TypeUnitPool* typePool = nullptr;
};

// DIE tables of every successfully walked type unit, kept alive for the
// whole parseDwarfSections call so DW_FORM_ref_sig8 references resolve
// regardless of unit order — a compile unit may precede the type unit
// it references, and .dwo streams parse after the primary stream. Built
// by a dedicated pre-pass (harvestTypeUnits) before any compile-unit
// harvest runs; `bySignature` maps the 8-byte type signature to the
// unit's index in `units`. Signature collisions keep the first unit —
// signatures are content hashes, so a duplicate is a producer bug and
// picking deterministically is more honest than merging layouts.
struct TypeUnitPool {
    std::vector<std::unique_ptr<CuContext>> units;
    std::unordered_map<uint64_t, size_t> bySignature;
};

std::string strAt(std::span<const uint8_t> sec, uint32_t off) {
    if (off >= sec.size()) return {};
    const char* p = reinterpret_cast<const char*>(sec.data() + off);
    const size_t maxLen = sec.size() - off;
    const size_t n = strnlen(p, maxLen);
    return std::string(p, n);
}

// Reads the .debug_str offset stored at strx `index` in a CU's
// .debug_str_offsets contribution (entries are offsetSize bytes starting
// at `base`, the CU's DW_AT_str_offsets_base). Returns the raw entry
// value; the caller bounds-checks it against .debug_str.
uint64_t strxEntryAt(std::span<const uint8_t> offs, uint64_t base,
                     uint64_t index, int offsetSize) {
    const uint64_t os = static_cast<uint64_t>(offsetSize);
    if (os == 0 || os > 8 || base > offs.size()) return ~uint64_t{0};
    const uint64_t avail = offs.size() - base;
    // Valid indices are 0 .. avail/os - 1 (whole entries only).
    if (index >= avail / os) return ~uint64_t{0};
    const size_t eoff = static_cast<size_t>(base + index * os);
    uint64_t strOff = 0;
    for (uint64_t i = 0; i < os; ++i)
        strOff |= static_cast<uint64_t>(offs[eoff + i]) << (8 * i);
    return strOff;
}

std::string resolveStr(const CuContext& cu, const AttrVal& v) {
    if (v.kind != AttrKind::Str) return {};
    if (v.strSec == 2) return v.str;
    if (v.strSec == 3) {
        // DW_FORM_strx*: v.u is the index into this CU's
        // .debug_str_offsets entries. Each entry is offsetSize bytes
        // holding an offset into .debug_str.
        const uint64_t strOff = strxEntryAt(cu.strOffsets, cu.strOffsetsBase,
                                            v.u, cu.offsetSize);
        // .debug_str offsets are 32-bit in practice; guard the narrowing.
        if (strOff == ~uint64_t{0} || strOff > 0xffffffffull) return {};
        return strAt(cu.debugStr, static_cast<uint32_t>(strOff));
    }
    return strAt(v.strSec == 1 ? cu.lineStr : cu.debugStr,
                 static_cast<uint32_t>(v.u));
}

// Reads one attribute value. Returns false on unsupported/malformed forms —
// the caller abandons the compile unit (stream sync is lost).
bool readAttrVal(Reader& r, uint64_t form, const CuContext& cu, AttrVal& out) {
    out = AttrVal{};
    out.form = form;
    const int as = cu.addrSize;
    const int os = cu.offsetSize;
    switch (form) {
        case kFormAddr:
            if (as == 8) out.u = r.u64();
            else if (as == 4) out.u = r.u32();
            else if (as == 2) out.u = r.u16();
            else { r.ok = false; return false; }
            out.kind = AttrKind::U64;
            out.uIsAddrForm = true;
            return r.ok;
        case kFormData1: out.u = r.u8(); out.kind = AttrKind::U64; return r.ok;
        case kFormData2: out.u = r.u16(); out.kind = AttrKind::U64; return r.ok;
        case kFormData4: out.u = r.u32(); out.kind = AttrKind::U64; return r.ok;
        case kFormData8: out.u = r.u64(); out.kind = AttrKind::U64; return r.ok;
        case kFormUdata: out.u = r.uleb(); out.kind = AttrKind::U64; return r.ok;
        case kFormSdata: out.u = static_cast<uint64_t>(r.sleb()); out.kind = AttrKind::U64; return r.ok;
        case kFormFlag: out.u = r.u8(); out.kind = AttrKind::U64; return r.ok;
        case kFormFlagPresent: out.u = 1; out.kind = AttrKind::U64; return true;
        case kFormString: out.str = r.cstr(); out.strSec = 2; out.kind = AttrKind::Str; return r.ok;
        case kFormStrp:
            out.u = os == 8 ? static_cast<uint32_t>(r.u64()) : r.u32();
            out.strSec = 0; out.kind = AttrKind::Str; return r.ok;
        case kFormLineStrp:
            out.u = os == 8 ? static_cast<uint32_t>(r.u64()) : r.u32();
            out.strSec = 1; out.kind = AttrKind::Str; return r.ok;
        case kFormRef1: out.u = r.u8(); out.kind = AttrKind::Ref; return r.ok;
        case kFormRef2: out.u = r.u16(); out.kind = AttrKind::Ref; return r.ok;
        case kFormRef4: out.u = r.u32(); out.kind = AttrKind::Ref; return r.ok;
        case kFormRef8: out.u = r.u64(); out.kind = AttrKind::Ref; return r.ok;
        case kFormRefUdata: out.u = r.uleb(); out.kind = AttrKind::Ref; return r.ok;
        case kFormRefAddr:
            // Section-absolute reference; stored raw (unused by our queries).
            out.u = os == 8 ? r.u64() : r.u32();
            out.kind = AttrKind::U64;
            return r.ok;
        case kFormSecOffset:
            out.u = os == 8 ? r.u64() : r.u32();
            out.kind = AttrKind::U64;
            return r.ok;
        case kFormLoclistx:
        case kFormRnglistx:
            out.u = r.uleb(); out.kind = AttrKind::U64; return r.ok;
        case kFormImplicitConst:
            return false;  // handled by the caller from the abbrev entry
        case kFormIndirect: {
            // Indirect forms chain: each ULEB selects the next form. Cap the
            // chain so a crafted section cannot recurse without bound.
            for (int depth = 0; depth < 8; ++depth) {
                const uint64_t realForm = r.uleb();
                if (!r.ok) return false;
                if (realForm != kFormIndirect) return readAttrVal(r, realForm, cu, out);
            }
            return false;
        }
        case kFormBlock1: { const uint8_t n = r.u8(); const auto b = r.take(n); out.bytes.assign(b.begin(), b.end()); return r.ok; }
        case kFormBlock2: { const uint16_t n = r.u16(); const auto b = r.take(n); out.bytes.assign(b.begin(), b.end()); return r.ok; }
        case kFormBlock4: { const uint32_t n = r.u32(); const auto b = r.take(n); out.bytes.assign(b.begin(), b.end()); return r.ok; }
        case kFormBlock: { const uint64_t n = r.uleb(); const auto b = r.take(n); out.bytes.assign(b.begin(), b.end()); return r.ok; }
        case kFormExprloc: { const uint64_t n = r.uleb(); const auto b = r.take(n); out.bytes.assign(b.begin(), b.end()); return r.ok; }
        case kFormData16: r.skip(16); out.u = 0; out.kind = AttrKind::U64; return r.ok;
        case kFormRefSig8: {
            // DW_FORM_ref_sig8: an 8-byte type-unit signature selecting a
            // DW_UT_type/DW_UT_split_type unit (DWARF5; also emitted by
            // GNU producers for DWARF4 .debug_types). The referenced type
            // DIE is the one at that unit's type_offset. Kept as RefSig —
            // distinct from Ref so CU-relative DIE lookups never mistake
            // the signature for an offset; cross-unit resolution is not
            // performed (the signature survives for consumers via
            // DwarfInfo::typeUnits).
            out.u = r.u64();
            out.kind = AttrKind::RefSig;
            return r.ok;
        }
        case kFormRefSup4: out.u = r.u32(); out.kind = AttrKind::U64; return r.ok;
        case kFormStrpSup: out.u = r.u32(); out.kind = AttrKind::U64; return r.ok;
        case kFormRefSup8: r.skip(8); out.u = 0; out.kind = AttrKind::U64; return r.ok;
        case kFormStrx:
        case kFormStrx1:
        case kFormStrx2:
        case kFormStrx3:
        case kFormStrx4: {
            // Indexed string: u stores the raw strx index (strSec 3);
            // resolveStr maps it through .debug_str_offsets once the
            // CU's DW_AT_str_offsets_base is known — the base attribute
            // may appear after the DIE that uses the form.
            switch (form) {
                case kFormStrx:  out.u = r.uleb(); break;
                case kFormStrx1: out.u = r.u8(); break;
                case kFormStrx2: out.u = r.u16(); break;
                case kFormStrx3:
                    out.u = static_cast<uint64_t>(r.u8()) |
                            (static_cast<uint64_t>(r.u8()) << 8) |
                            (static_cast<uint64_t>(r.u8()) << 16);
                    break;
                case kFormStrx4: out.u = r.u32(); break;
                default: break;
            }
            out.strSec = 3;
            out.kind = AttrKind::Str;
            return r.ok;
        }
        case kFormAddrx:
        case kFormAddrx1:
        case kFormAddrx2:
        case kFormAddrx3:
        case kFormAddrx4: {
            // Indexed address: u stores the raw .debug_addr index; it is
            // resolved to a concrete address after the DIE walk, once
            // the CU's DW_AT_addr_base is known.
            switch (form) {
                case kFormAddrx:  out.u = r.uleb(); break;
                case kFormAddrx1: out.u = r.u8(); break;
                case kFormAddrx2: out.u = r.u16(); break;
                case kFormAddrx3:
                    out.u = static_cast<uint64_t>(r.u8()) |
                            (static_cast<uint64_t>(r.u8()) << 8) |
                            (static_cast<uint64_t>(r.u8()) << 16);
                    break;
                case kFormAddrx4: out.u = r.u32(); break;
                default: break;
            }
            out.kind = AttrKind::U64;
            out.uIsAddrForm = true;
            // Mark the raw index for the post-walk resolution pass: the
            // form field survives (addrx forms are not reused elsewhere).
            return r.ok;
        }
        default:
            return false;  // anything else: abandon the CU
    }
}

// Recursive DIE walk over one compile unit. `cuBase` is the .debug_info
// offset of the unit_length field; DIE offsets (and ref4 targets) are
// CU-relative to that point, header included.
bool walkDies(Reader& r, size_t cuBase, size_t unitEnd,
              const AbbrevTable& abbrevs, CuContext& cu, uint32_t parentOff,
              int depth) {
    if (depth > 200) return false;
    for (;;) {
        if (r.pos >= unitEnd) return true;  // unit boundary ends any list
        const size_t dieOff = r.pos - cuBase;
        const uint64_t code = r.uleb();
        if (!r.ok || r.pos > unitEnd) return false;
        if (code == 0) return true;  // end of this children list
        // Cap DIEs per unit: a ~1-byte DIE still allocates a Die plus
        // byOffset/children entries, so hostile sections could exhaust
        // memory without a bound.
        if (cu.dies.size() >= kMaxDiesPerUnit) return false;
        const auto it = abbrevs.find(code);
        if (it == abbrevs.end()) return false;
        const Abbrev& ab = it->second;
        Die d;
        d.offset = static_cast<uint32_t>(dieOff);
        d.parent = parentOff;
        d.hasParent = parentOff != 0xffffffffu;
        d.tag = ab.tag;
        d.hasChildren = ab.children;
        for (const auto& aa : ab.attrs) {
            AttrVal v;
            if (aa.form == kFormImplicitConst) {
                v.kind = AttrKind::U64;
                v.u = static_cast<uint64_t>(aa.implicit);
            } else if (!readAttrVal(r, aa.form, cu, v)) {
                return false;
            }
            d.attrs[aa.attr] = std::move(v);
        }
        if (!r.ok) return false;
        const uint32_t idx = static_cast<uint32_t>(cu.dies.size());
        cu.dies.push_back(std::move(d));
        cu.byOffset[cu.dies.back().offset] = idx;
        if (parentOff != 0xffffffffu) cu.children[parentOff].push_back(idx);
        if (ab.children &&
            !walkDies(r, cuBase, unitEnd, abbrevs, cu,
                      cu.dies.back().offset, depth + 1))
            return false;
    }
}

uint32_t dieIndex(const CuContext& cu, uint32_t off) {
    const auto it = cu.byOffset.find(off);
    return it == cu.byOffset.end() ? 0xffffffffu : it->second;
}

const Die* dieAt(const CuContext& cu, uint32_t off) {
    const uint32_t i = dieIndex(cu, off);
    return i == 0xffffffffu ? nullptr : &cu.dies[i];
}

// First child DIE index of the DIE at `parentOff` matching `tag`
// (tag == ~0 matches any), in declaration order.
uint32_t firstChild(const CuContext& cu, uint32_t parentOff, uint64_t tag) {
    const auto it = cu.children.find(parentOff);
    if (it == cu.children.end()) return 0xffffffffu;
    for (uint32_t ci : it->second) {
        if (tag == ~0ull || cu.dies[ci].tag == tag) return ci;
    }
    return 0xffffffffu;
}

// ---- cross-unit type references (DW_FORM_ref_sig8) -------------------------
//
// DIE offsets are only meaningful together with the CuContext whose DIE
// table they index. A type reference therefore resolves to a (cu, off)
// pair: DW_FORM_ref* stays inside the referencing unit; DW_FORM_ref_sig8
// (AttrKind::RefSig) carries an 8-byte type-unit signature and lands on
// the type_offset DIE of the matching unit in CuContext::typePool.

struct TypeTarget {
    const CuContext* cu = nullptr;
    uint32_t off = 0xffffffffu;
};

// A resolved DIE plus its owning unit context (peelQualifiers and
// structPointee can cross units through ref_sig8 hops).
struct CuDie {
    const CuContext* cu = nullptr;
    const Die* d = nullptr;
};

// Cycle-detection set for type walks: DIE identity, not offset — the
// same offset legitimately names different DIEs in different units, so
// an offset-keyed set would report false cycles on cross-unit hops.
using TypeVisitSet = std::unordered_set<const Die*>;

// Resolves a type attribute VALUE (already extracted from its DIE) to
// its target. Ref resolves CU-locally; RefSig looks the signature up in
// cu.typePool and lands on that unit's type_offset DIE. Returns false
// for absent/unsupported kinds and for references that cannot be
// resolved — unknown signature, missing pool, or a type_offset that
// does not name a DIE in the unit (truncated/malformed unit). Callers
// degrade exactly like an unresolvable DW_AT_type; nothing is guessed.
bool attrTypeTarget(const CuContext& cu, const AttrVal& v,
                    TypeTarget& out) {
    if (v.kind == AttrKind::Ref) {
        out = {&cu, static_cast<uint32_t>(v.u)};
        return true;
    }
    if (v.kind == AttrKind::RefSig && cu.typePool != nullptr) {
        const auto si = cu.typePool->bySignature.find(v.u);
        if (si == cu.typePool->bySignature.end()) return false;
        const CuContext* tcu = cu.typePool->units[si->second].get();
        // type_offset shares Die::offset's unit-start-relative
        // convention (both measure from the unit_length field), so it
        // indexes dieAt directly; bound it to u32 like every other DIE
        // offset and require it to name a real DIE.
        if (tcu->typeDieOffset > 0xffffffffull) return false;
        const uint32_t off = static_cast<uint32_t>(tcu->typeDieOffset);
        if (dieAt(*tcu, off) == nullptr) return false;
        out = {tcu, off};
        return true;
    }
    return false;
}

// attrTypeTarget on a DIE's DW_AT_type attribute.
bool typeAttrTarget(const CuContext& cu, const Die& d, TypeTarget& out) {
    const auto it = d.attrs.find(kAttrType);
    return it != d.attrs.end() && attrTypeTarget(cu, it->second, out);
}

// typeAttrTarget plus the historical first-child fallback for
// typedef/qualifier DIEs whose referent the spec (and GCC) allows as a
// child DIE. The fallback applies only when DW_AT_type is absent or
// carries a non-reference form; a present-but-unresolvable ref_sig8
// stays unresolved rather than guessing at a child DIE.
TypeTarget typeTargetOrChild(const CuContext& cu, const Die& d) {
    const auto it = d.attrs.find(kAttrType);
    if (it != d.attrs.end()) {
        TypeTarget t;
        if (attrTypeTarget(cu, it->second, t)) return t;
        if (it->second.kind == AttrKind::Ref ||
            it->second.kind == AttrKind::RefSig)
            return {};
    }
    const uint32_t ci = firstChild(cu, d.offset, ~0ull);
    if (ci == 0xffffffffu) return {};
    return {&cu, cu.dies[ci].offset};
}

// True when a sanitized typedef name may be used as an emitted alias
// spelling. sanitizeName already guarantees a non-keyword identifier;
// this rejects names that would collide with the canonical type
// vocabulary or common stdint spellings (a typedef named `uint32_t`
// must not hijack the builtin spelling).
bool typedefAliasName(const std::string& alias) {
    if (alias.empty()) return false;
    static const std::unordered_set<std::string> reserved = {
        "void", "bool", "float", "double", "int", "char", "short",
        "long", "signed", "unsigned",
        "int8_t", "int16_t", "int32_t", "int64_t",
        "uint8_t", "uint16_t", "uint32_t", "uint64_t",
        "intptr_t", "uintptr_t", "size_t", "ptrdiff_t",
    };
    return !reserved.count(alias);
}

// Maps a type DIE to the emitter's canonical vocabulary. Returns "" when
// the type cannot be expressed (struct/union/enum by value, function
// pointers, 64-bit or FP types, unsupported forms). With
// `aliasTypedefs` a named DW_TAG_typedef over a non-pointer target
// spells as its sanitized alias (`typedef uint32_t my_handle;` ->
// "my_handle"); pointer/array element resolution passes false so
// `my_handle *` keeps the canonical `int32_t *` spelling isPtrType and
// pointer arithmetic rely on.
std::string resolveType(const CuContext& cu, uint32_t off, int depth,
                        TypeVisitSet& visiting, bool aliasTypedefs = true) {
    if (off == 0xffffffffu || depth > 24) return {};
    const Die* d = dieAt(cu, off);
    if (!d) return {};
    if (!visiting.insert(d).second) return {};
    struct Guard {
        TypeVisitSet& s; const Die* k;
        ~Guard() { s.erase(k); }
    } guard{visiting, d};

    switch (d->tag) {
        case kTagTypedef: {
            // GCC carries the referent in DW_AT_type; the spec allows a
            // child DIE instead — accept either. DW_FORM_ref_sig8
            // referents resolve through the type-unit pool.
            const TypeTarget tr = typeTargetOrChild(cu, *d);
            if (!tr.cu) return {};
            const std::string tgt =
                resolveType(*tr.cu, tr.off, depth + 1, visiting,
                            aliasTypedefs);
            // Alias spelling only for non-pointer targets: a typedef to
            // `T *` must keep the canonical spelling so isPtrType /
            // ptrElemSize / pointer-arithmetic rendering still see the
            // pointer. Chains (`typedef A B`) alias transitively — the
            // target spelling is itself an alias name here.
            if (aliasTypedefs && !tgt.empty() &&
                tgt.find('*') == std::string::npos) {
                const auto nm = d->attrs.find(kAttrName);
                if (nm != d->attrs.end()) {
                    const std::string raw = resolveStr(cu, nm->second);
                    if (!raw.empty()) {
                        const std::string alias = sanitizeName(raw);
                        if (typedefAliasName(alias)) return alias;
                    }
                }
            }
            return tgt;
        }
        case kTagConstType:
        case kTagVolatileType:
        case kTagRestrictType: {
            // GCC carries the referent in DW_AT_type; the spec allows a
            // child DIE instead — accept either.
            const TypeTarget tr = typeTargetOrChild(cu, *d);
            if (!tr.cu) return {};
            return resolveType(*tr.cu, tr.off, depth + 1, visiting,
                               aliasTypedefs);
        }
        case kTagBaseType: {
            uint64_t size = 0;
            const auto sit = d->attrs.find(kAttrByteSize);
            if (sit != d->attrs.end() && sit->second.kind == AttrKind::U64)
                size = sit->second.u;
            uint64_t enc = 0;
            const auto eit = d->attrs.find(kAttrEncoding);
            if (eit != d->attrs.end() && eit->second.kind == AttrKind::U64)
                enc = eit->second.u;
            bool isUnsigned;
            switch (enc) {
                case kEncSigned:
                case kEncSignedChar:
                case kEncChar: isUnsigned = false; break;
                case kEncUnsigned:
                case kEncUnsignedChar:
                case kEncBoolean: isUnsigned = true; break;
                default: return {};  // float/address/UTF/etc.
            }
            if (size == 0 || size > 8) return {};
            // 8-byte base types are genuine 64-bit data on any arch —
            // emit the stdint names (the canonical vocabulary now has
            // them); sizes 3/5/6/7 have no spelling and degrade.
            if (size != 1 && size != 2 && size != 4 && size != 8) return {};
            return isUnsigned
                ? (size == 1 ? "uint8_t" : size == 2 ? "uint16_t"
                     : size == 4 ? "uint32_t" : "uint64_t")
                : (size == 1 ? "int8_t" : size == 2 ? "int16_t"
                     : size == 4 ? "int32_t" : "int64_t");
        }
        case kTagPointerType: {
            TypeTarget tr;
            const auto tt = d->attrs.find(kAttrType);
            if (tt == d->attrs.end() ||
                !attrTypeTarget(cu, tt->second, tr))
                return "uint8_t *";  // void*/unresolvable pointee
            // Canonical element spelling (typedefs peeled): `my_handle *`
            // params print `int32_t *` — pointer-ness must stay visible
            // to isPtrType and the element-size arithmetic.
            const std::string elem =
                resolveType(*tr.cu, tr.off, depth + 1, visiting, false);
            if (elem.empty() || elem.find('*') != std::string::npos) return {};
            // The canonical vocabulary has no int8_t*/int16_t*/uint32_t*
            // element types; normalize to the closest printable form.
            if (elem == "int8_t" || elem == "uint8_t") return "uint8_t *";
            if (elem == "int16_t" || elem == "uint16_t") return "uint16_t *";
            if (elem == "int32_t" || elem == "uint32_t") return "int32_t *";
            if (elem == "int64_t" || elem == "uint64_t") return "int64_t *";
            // Pointer to a named enum: `enum E *` (the emitter declares
            // the enum from DwarfTypes::enums).
            if (elem.rfind("enum ", 0) == 0) return elem + " *";
            return {};
        }
        case kTagStructureType:
        case kTagUnionType:
        case kTagClassType:
            // The canonical vocabulary has no struct names; an aggregate
            // viewed through a pointer behaves as int32_t elements for
            // offset-indexed access. By-value aggregates degrade the same
            // way — conservative but printable.
            return "int32_t";
        case kTagArrayType: {
            // Array parameters decay to pointers in the ABI. The element
            // type is the array DIE's own DW_AT_type; its children are only
            // subrange bound DIEs.
            TypeTarget tr;
            const auto tt = d->attrs.find(kAttrType);
            if (tt == d->attrs.end() ||
                !attrTypeTarget(cu, tt->second, tr))
                return {};
            const std::string elem =
                resolveType(*tr.cu, tr.off, depth + 1, visiting, false);
            if (elem.empty() || elem.find('*') != std::string::npos) return {};
            if (elem == "int8_t" || elem == "uint8_t") return "uint8_t *";
            if (elem == "int16_t" || elem == "uint16_t") return "uint16_t *";
            if (elem == "int32_t" || elem == "uint32_t") return "int32_t *";
            if (elem == "int64_t" || elem == "uint64_t") return "int64_t *";
            if (elem.rfind("enum ", 0) == 0) return elem + " *";
            return {};
        }
        case kTagEnumerationType: {
            // A named enum with at least one DW_TAG_enumerator child
            // prints as `enum Name`; DwarfTypes::enums carries the
            // declaration the emitter prints for it. Memberless or
            // anonymous enums degrade to the underlying integer type
            // (DW_AT_type when present, else a byte_size-derived int).
            // (aggregateName/attrU64 are defined below resolveType; read
            // the attributes directly here.)
            std::string nm;
            const auto nameIt = d->attrs.find(kAttrName);
            if (nameIt != d->attrs.end()) nm = resolveStr(cu, nameIt->second);
            if (!nm.empty()) {
                const auto cit = cu.children.find(d->offset);
                if (cit != cu.children.end()) {
                    for (uint32_t ci : cit->second) {
                        if (cu.dies[ci].tag == kTagEnumerator)
                            return "enum " + nm;
                    }
                }
            }
            TypeTarget et;
            const auto eti = d->attrs.find(kAttrType);
            if (eti != d->attrs.end() && attrTypeTarget(cu, eti->second, et)) {
                const std::string u =
                    resolveType(*et.cu, et.off, depth + 1, visiting);
                if (!u.empty()) return u;
            }
            uint64_t esz = 0;
            const auto bsIt = d->attrs.find(kAttrByteSize);
            if (bsIt != d->attrs.end() && bsIt->second.kind == AttrKind::U64)
                esz = bsIt->second.u;
            switch (esz) {
                case 1: return "int8_t";
                case 2: return "int16_t";
                case 8: return "int64_t";
                default: return "int32_t";
            }
        }
        default:
            return {};
    }
}

// Unwraps typedef/qualifier DIEs down to the DIE carrying the real type.
// The result carries its owning unit context: ref_sig8 hops can land in
// a type unit, so the returned DIE is only meaningful together with
// `cu`. nullptr.d marks failure.
CuDie peelQualifiers(const CuContext& cu, uint32_t off, int depth,
                     TypeVisitSet& visiting) {
    if (off == 0xffffffffu || depth > 24) return {};
    const Die* d = dieAt(cu, off);
    if (!d) return {};
    if (!visiting.insert(d).second) return {};
    struct Guard {
        TypeVisitSet& s; const Die* k;
        ~Guard() { s.erase(k); }
    } guard{visiting, d};
    switch (d->tag) {
        case kTagTypedef:
        case kTagConstType:
        case kTagVolatileType:
        case kTagRestrictType: {
            const TypeTarget tr = typeTargetOrChild(cu, *d);
            if (!tr.cu) return {};
            return peelQualifiers(*tr.cu, tr.off, depth + 1, visiting);
        }
        default:
            return {&cu, d};
    }
}

// When `off` is (through typedefs/qualifiers) a pointer to an aggregate
// DIE, returns that DIE and its owning unit context; {nullptr,nullptr}
// otherwise. By-value aggregates and pointers to non-aggregate types are
// not struct candidates. Anonymous aggregates qualify too —
// collectStructMembers assigns them a synthetic layout tag
// (aggregateLayoutName) so `struct { ... } *p` parameters recover member
// names like named tags do. The pointee may live in a type unit reached
// through DW_FORM_ref_sig8.
CuDie structPointee(const CuContext& cu, uint32_t off) {
    TypeVisitSet visiting;
    const CuDie pd = peelQualifiers(cu, off, 0, visiting);
    if (!pd.d || pd.d->tag != kTagPointerType) return {};
    TypeTarget tr;
    if (!typeAttrTarget(*pd.cu, *pd.d, tr)) return {};  // void*/dangling
    visiting.clear();
    const CuDie e = peelQualifiers(*tr.cu, tr.off, 0, visiting);
    if (!e.d || (e.d->tag != kTagStructureType &&
                 e.d->tag != kTagUnionType && e.d->tag != kTagClassType))
        return {};
    return e;
}

// `ptrBytes` is the target's address size in bytes (cu.addrSize): pointer
// types occupy a full pointer slot regardless of pointee width. The
// 64-bit-int pointer spellings only exist on 64-bit targets, so they keep
// reporting 0 on 32-bit ones (status quo). `td` (DwarfTypes::typedefs)
// lets alias spellings resolve through to their underlying canonical
// type; depth guards crafted alias cycles.
int widthOfTypeName(
    const std::string& t, int ptrBytes,
    const std::unordered_map<std::string, DwarfTypedef>* td,
    unsigned depth = 0) {
    if (td && depth < 8) {
        const auto it = td->find(t);
        if (it != td->end())
            return widthOfTypeName(it->second.underlying, ptrBytes, td,
                                   depth + 1);
    }
    if (t == "int8_t" || t == "uint8_t") return 1;
    if (t == "int16_t" || t == "uint16_t") return 2;
    if (t == "int32_t" || t == "uint32_t") return 4;
    if (t == "int32_t *" || t == "uint8_t *" || t == "uint16_t *")
        return ptrBytes;
    if (t == "int64_t" || t == "uint64_t") return 8;
    if (t == "int64_t *" || t == "uint64_t *") return ptrBytes == 8 ? 8 : 0;
    return 0;
}

int typeWidthBytes(const CuContext& cu, uint32_t off);

// Resolves a DW_TAG_member DIE's bitfield attributes to an absolute
// LSB-first bit offset within the containing entity. Returns the bit
// offset, or -1 when the member is not a (representable) bitfield.
//   DWARF5: DW_AT_data_bit_offset is already the absolute bit offset.
//   DWARF4: DW_AT_data_member_location (byte offset of the storage unit)
//   + DW_AT_bit_offset (bits left of the field's MSB within a storage
//   unit the size of the member's declared type) + DW_AT_bit_size.
// Unnamed members and non-U64 forms are rejected by the caller.
int64_t memberBitOffset(const CuContext& cu, const Die& md,
                        const AttrVal* typeAttr, int64_t locBytes) {
    const auto bsIt = md.attrs.find(kAttrBitSize);
    if (bsIt == md.attrs.end() || bsIt->second.kind != AttrKind::U64)
        return -1;
    const uint64_t bitSize = bsIt->second.u;
    if (bitSize == 0 || bitSize > 64) return -1;
    const auto dbo = md.attrs.find(kAttrDataBitOffset);
    if (dbo != md.attrs.end() && dbo->second.kind == AttrKind::U64) {
        const uint64_t b = dbo->second.u;
        // Absolute bit offset must stay inside plausible aggregates.
        if (b > (uint64_t{1} << 23)) return -1;
        return static_cast<int64_t>(b);
    }
    // DWARF4 form: bit_offset counts from the MSB of the member-type-sized
    // storage unit at data_member_location.
    const auto bo = md.attrs.find(kAttrBitOffset);
    if (bo == md.attrs.end() || bo->second.kind != AttrKind::U64 ||
        locBytes < 0 || typeAttr == nullptr)
        return -1;
    int typeBits = 0;
    if (typeAttr != nullptr &&
        (typeAttr->kind == AttrKind::Ref ||
         typeAttr->kind == AttrKind::RefSig)) {
        // The referent may live in a type unit (ref_sig8); measure the
        // width against the resolved DIE's own unit context.
        TypeTarget tr;
        if (attrTypeTarget(cu, *typeAttr, tr))
            typeBits = typeWidthBytes(*tr.cu, tr.off) * 8;
    }
    if (typeBits <= 0 || typeBits > 64) return -1;
    const uint64_t boff = bo->second.u;
    // Subtract form: `boff + bitSize` could wrap u64 for a crafted huge
    // DW_AT_bit_offset and slip past the range check.
    if (boff >= static_cast<uint64_t>(typeBits) ||
        static_cast<uint64_t>(bitSize) >
            static_cast<uint64_t>(typeBits) - boff)
        return -1;
    const int64_t bitPos =
        locBytes * 8 + (typeBits - static_cast<int64_t>(boff) -
                        static_cast<int64_t>(bitSize));
    if (bitPos < 0 || bitPos > (int64_t{1} << 23)) return -1;
    return bitPos;
}

// Member names/offsets/widths of a named aggregate DIE. Members whose
// location is not a plain constant (exprloc bitfields, etc.) are skipped —
// except true DWARF bitfields, which carry DW_AT_bit_size plus
// DW_AT_data_bit_offset (DWARF5) or DW_AT_bit_offset (DWARF4) and are
// recorded with an absolute LSB-first `bitOffset`.
void collectAggregateMembers(const CuContext& cu, const Die& sd,
                             std::vector<DwarfMember>& out) {
    const auto cit = cu.children.find(sd.offset);
    if (cit == cu.children.end()) return;
    for (uint32_t ci : cit->second) {
        const Die& md = cu.dies[ci];
        if (md.tag != kTagMember) continue;
        const auto nm = md.attrs.find(kAttrName);
        const auto loc = md.attrs.find(kAttrDataMemberLocation);
        const auto mt = md.attrs.find(kAttrType);
        const bool hasLoc = loc != md.attrs.end() &&
                            loc->second.kind == AttrKind::U64;
        // DWARF5 bitfields have no data_member_location at all.
        if (nm == md.attrs.end() ||
            (!hasLoc && !md.attrs.count(kAttrDataBitOffset)))
            continue;
        const int64_t locBytes = hasLoc
                                     ? static_cast<int64_t>(loc->second.u)
                                     : -1;
        const int64_t bitOff =
            memberBitOffset(cu, md, mt == md.attrs.end() ? nullptr : &mt->second,
                            locBytes);
        DwarfMember m;
        if (bitOff >= 0) {
            m.bitOffset = bitOff;
            m.bitSize = static_cast<int>(md.attrs.at(kAttrBitSize).u);
            // offset/width describe the declared type's byte size; the
            // member's byte position is the floor of its bit offset.
            m.offset = bitOff / 8;
        } else {
            if (!hasLoc) continue;
            m.offset = locBytes;
        }
        m.name = resolveStr(cu, nm->second);
        // A U64 offset above INT64_MAX wraps negative; absurd offsets would
        // also overflow the emitter's padding arithmetic. Real struct
        // members never sit outside [0, 1 MiB] on RV32 targets.
        if (m.name.empty() || m.offset < 0 || m.offset > (int64_t{1} << 20))
            continue;
        if (bitOff >= 0 &&
            (m.bitOffset + m.bitSize > (int64_t{1} << 23)))
            continue;
        if (mt != md.attrs.end()) {
            // DW_AT_type may be a CU-local ref or a cross-unit
            // ref_sig8 into a type unit; resolve either to its target
            // unit's DIE table.
            TypeTarget tr;
            if (attrTypeTarget(cu, mt->second, tr)) {
                TypeVisitSet visiting;
                const std::string tt = resolveType(
                    *tr.cu, tr.off, 0, visiting);
                m.type = tt;
                m.width = widthOfTypeName(tt, tr.cu->addrSize,
                                          tr.cu->typedefs);
            }
        }
        out.push_back(std::move(m));
    }
}

std::string aggregateName(const CuContext& cu, const Die& sd) {
    const auto nameIt = sd.attrs.find(kAttrName);
    return nameIt == sd.attrs.end() ? std::string()
                                    : resolveStr(cu, nameIt->second);
}

// Tag name used for member-layout recovery (DwarfParam::structName /
// DwarfLocal::structName): the DW_AT_name when present, else a synthetic
// tag derived from the DIE's section-absolute .debug_info offset.
// Anonymous aggregates (`struct { ... } *p`, by-value
// `struct { ... } v`, typedef'd anonymous structs) carry full member
// layouts in DWARF; giving them a deterministic tag lets the emitter's
// existing struct-override/frame-slot paths recover `p->member` /
// `v.member` exactly like named tags. infoOffset + DIE offset is unique
// image-wide, and consumers emit the tag at block scope per function,
// so distinct anonymous types can never share a spelling — while the
// SAME DIE referenced by two parameters still dedups to one declaration.
// This is deliberately separate from aggregateName: the TypeFactory
// lattice (byName / DwarfClassInfo) keeps anonymous aggregates unnamed.
std::string aggregateLayoutName(const CuContext& cu, const Die& sd) {
    const std::string nm = aggregateName(cu, sd);
    if (!nm.empty()) return nm;
    return "__anon_" +
           std::to_string(cu.infoOffset + sd.offset);
}

// Fills prm.structName/structMembers from an aggregate DIE — named or
// anonymous (see aggregateLayoutName).
void collectStructMembers(const CuContext& cu, const Die& sd, DwarfParam& prm) {
    collectAggregateMembers(cu, sd, prm.structMembers);
    if (prm.structMembers.empty()) {
        prm.structName.clear();
        return;
    }
    prm.structName = aggregateLayoutName(cu, sd);
}

// Maximum abstract_origin/specification hops followed when resolving a
// DIE's signature chain. Deeper chains are producer bugs or hostile
// input; the walk stops and consumers use whatever was reached.
constexpr int kMaxOriginChainDepth = 8;

// Follows a DIE's DW_AT_abstract_origin / DW_AT_specification reference
// chain and returns the DIEs visited, starting with `startOff` itself
// (the concrete instance) and ending at the last resolvable DIE — empty
// when `startOff` names no DIE. Bounded by kMaxOriginChainDepth and a
// visited-offset set, so cyclic references (A->B->A) terminate.
//
// Scope: these attributes carry CU-relative ref forms, so resolution
// never leaves `cu` — a concrete instance parsed from a .dwo stream
// resolves its origin inside that same unit's DIE table, and primary-
// stream origins never reach into .dwo units. AttrKind::RefSig
// (DW_FORM_ref_sig8) is intentionally not followed: the DWARF spec
// restricts abstract_origin/specification to unit-relative references.
// Concrete out-of-line copies keep their own low_pc but inherit missing
// signature fields from the origin DIE; member-function definitions
// reach their in-class declaration through DW_AT_specification.
std::vector<const Die*> resolveOriginChain(const CuContext& cu,
                                           uint32_t startOff) {
    std::vector<const Die*> chain;
    uint32_t cur = startOff;
    std::unordered_set<uint32_t> seen;
    for (int depth = 0; depth < kMaxOriginChainDepth &&
                        cur != 0xffffffffu;
         ++depth) {
        const Die* od = dieAt(cu, cur);
        if (!od || !seen.insert(cur).second) break;
        chain.push_back(od);
        uint32_t next = 0xffffffffu;
        for (const uint64_t attr :
             {kAttrAbstractOrigin, kAttrSpecification}) {
            const auto it = od->attrs.find(attr);
            if (it != od->attrs.end() && it->second.kind == AttrKind::Ref) {
                next = static_cast<uint32_t>(it->second.u);
                break;
            }
        }
        if (next == 0xffffffffu || next == cur) break;
        cur = next;
    }
    return chain;
}

// First DIE in `chain` (concrete instance first) whose direct children
// include a DW_TAG_formal_parameter or DW_TAG_unspecified_parameters —
// the DIE supplying the parameter list. Falls back to the chain end so
// callers can probe its children harmlessly when no DIE declares params.
const Die* paramSourceDie(const CuContext& cu,
                          const std::vector<const Die*>& chain) {
    if (chain.empty()) return nullptr;
    for (const Die* cd : chain) {
        const auto it = cu.children.find(cd->offset);
        if (it == cu.children.end()) continue;
        for (uint32_t ci : it->second) {
            const uint64_t t = cu.dies[ci].tag;
            if (t == kTagFormalParameter || t == kTagUnspecifiedParameters)
                return cd;
        }
    }
    return chain.back();
}

// Reads one DW_TAG_formal_parameter DIE into prm: name, canonical type,
// and pointee aggregate members. The parameter DIE itself may carry
// DW_AT_abstract_origin / DW_AT_specification (inlined-instance
// parameter stubs reference the abstract instance's formal_parameter);
// its own chain is walked with the same fill-missing rule as
// subprograms — the concrete DIE's declarations win and the first chain
// DIE supplying each field fills the rest. Returns false when the
// parameter cannot contribute a usable type (artificial, or no chain DIE
// carries a resolvable DW_AT_type) — callers mark the signature
// incomplete, matching the historical subprogram behavior.
bool readParamDie(const CuContext& cu, const Die& pd, DwarfParam& prm) {
    if (pd.attrs.count(kAttrArtificial)) return false;
    const std::vector<const Die*> chain = resolveOriginChain(cu, pd.offset);
    if (chain.empty()) return false;
    TypeTarget tgt;
    bool typeDeclared = false;
    for (const Die* cd : chain) {
        if (prm.name.empty()) {
            const auto nm = cd->attrs.find(kAttrName);
            if (nm != cd->attrs.end())
                prm.name = resolveStr(cu, nm->second);
        }
        const auto pt = cd->attrs.find(kAttrType);
        if (pt == cd->attrs.end()) continue;
        // The first chain DIE declaring DW_AT_type decides, resolved or
        // not: a present-but-unresolvable reference fails here exactly
        // like an unresolvable ref did historically (no guessing at
        // later links, no void/empty-type mislabel).
        typeDeclared = true;
        // DW_FORM_ref_sig8 parameters resolve through the type-unit
        // pool; a dangling signature fails like an unresolvable ref.
        if (attrTypeTarget(cu, pt->second, tgt)) {
            TypeVisitSet visiting;
            prm.type = resolveType(*tgt.cu, tgt.off, 0, visiting);
        }
        break;
    }
    if (!typeDeclared || prm.type.empty()) return false;
    const CuDie sd = structPointee(*tgt.cu, tgt.off);
    if (sd.d) collectStructMembers(*sd.cu, *sd.d, prm);
    return true;
}

// U64 attribute value of `d`, or `fallback` when absent/non-U64.
uint64_t attrU64(const Die& d, uint64_t attr, uint64_t fallback = 0) {
    const auto it = d.attrs.find(attr);
    return it != d.attrs.end() && it->second.kind == AttrKind::U64
               ? it->second.u
               : fallback;
}

// Byte size of a DWARF type for slot-width gating: pointers/refs are
// addrSize, base types carry DW_AT_byte_size, everything else (arrays,
// aggregates, unknown) reports 0.
int typeWidthBytes(const CuContext& cu, uint32_t off) {
    TypeVisitSet visiting;
    const CuDie rd = peelQualifiers(cu, off, 0, visiting);
    if (!rd.d) return 0;
    if (rd.d->tag == kTagPointerType || rd.d->tag == kTagReferenceType)
        return rd.cu->addrSize;
    if (rd.d->tag == kTagBaseType) {
        const auto it = rd.d->attrs.find(kAttrByteSize);
        if (it != rd.d->attrs.end() && it->second.kind == AttrKind::U64 &&
            it->second.u <= 8)
            return static_cast<int>(it->second.u);
    }
    return 0;
}

// ---- Phase 3: aggregate DIEs -> TypeFactory lattice ------------------------
//
// DwarfInfo::types is built here while the CuContext (DIE table + children
// map) is still live: DIE offsets are CU-relative and cannot be resolved
// after parseDwarfSections returns. Two passes per CU:
//
//   1. Every named aggregate DIE gets a forward shell
//      (getIncompleteStruct/getIncompleteUnion), interned by tag name in
//      DwarfTypes::byName so same-named tags across CUs share one record
//      and member references resolve to the shell before its definition
//      completes (recursive types like `struct Node { Node *next; }`).
//   2. Definition DIEs (DW_AT_byte_size present or member/inheritance
//      children) are completed with real member TypeIds. DW_TAG_inheritance
//      becomes a by-value member at its DW_AT_data_member_location (offset
//      0 when absent — the primary-base approximation; virtual bases are
//      not modeled). When DW_AT_byte_size exceeds the member span a
//      trailing `_pad` bitfield member covers the tail so sizeOf() agrees
//      with the declared size.

struct DwarfTypeCtx {
    TypeFactory& tf;
    std::unordered_map<std::string, TypeId>& byName;  // cross-CU
    // DIE -> TypeId. Keyed by DIE identity, not offset: member types can
    // hop into type units through ref_sig8, where the same offset names
    // a different DIE.
    std::unordered_map<const Die*, TypeId> die2id;
    int ptrBits = 32;

    static bool isAggregateTag(uint64_t tag) {
        return tag == kTagStructureType || tag == kTagUnionType ||
               tag == kTagClassType;
    }
    static bool isNamedAggregate(const Die& d) {
        return isAggregateTag(d.tag) &&
               d.attrs.find(kAttrName) != d.attrs.end();
    }

    // Forward shell for a named aggregate DIE, deduped by tag name across
    // the whole DwarfInfo (names are not namespace-qualified). `cu` is
    // the DIE's owning unit — aggregates reached through ref_sig8 live
    // in type units, not the entry CU.
    TypeId shellFor(const CuContext& cu, const Die& d) {
        const std::string name = aggregateName(cu, d);
        if (name.empty()) return kInvalidTypeId;
        const auto it = byName.find(name);
        if (it != byName.end()) {
            die2id[&d] = it->second;
            return it->second;
        }
        const TypeId id = d.tag == kTagUnionType
                              ? tf.getIncompleteUnion(name)
                              : tf.getIncompleteStruct(name);
        if (!tf.valid(id)) return kInvalidTypeId;
        byName.emplace(name, id);
        die2id[&d] = id;
        return id;
    }

    TypeId baseTypeId(const Die& d) {
        const uint64_t size = attrU64(d, kAttrByteSize);
        const uint64_t enc = attrU64(d, kAttrEncoding);
        if (size == 0 || size > 16) return kInvalidTypeId;
        const unsigned bits = static_cast<unsigned>(size * 8);
        switch (enc) {
            case kEncFloat:
                if (size == 4) return tf.getFloat();
                if (size == 8) return tf.getDouble();
                if (size == 16) return tf.getLongDouble(128);
                return kInvalidTypeId;
            case kEncBoolean:
                return size == 1 ? tf.getBool() : tf.getInt(bits, false);
            case kEncSigned:
            case kEncSignedChar:
            case kEncChar:
                return tf.getInt(bits, true);
            case kEncUnsigned:
            case kEncUnsignedChar:
                return tf.getInt(bits, false);
            default:
                return kInvalidTypeId;  // address/decimal/UTF/etc.
        }
    }

    // Element count of a DW_TAG_array_type from its first
    // DW_TAG_subrange_type child: DW_AT_count, else
    // DW_AT_upper_bound - DW_AT_lower_bound + 1; kUnknownArrayCount when
    // the bound is dynamic (exprloc/block forms) or absent.
    uint64_t arrayCount(const CuContext& cu, const Die& d) const {
        const auto cit = cu.children.find(d.offset);
        if (cit == cu.children.end()) return kUnknownArrayCount;
        for (uint32_t ci : cit->second) {
            const Die& sd = cu.dies[ci];
            if (sd.tag != kTagSubrangeType) continue;
            const auto cnt = sd.attrs.find(kAttrCount);
            if (cnt != sd.attrs.end() && cnt->second.kind == AttrKind::U64)
                return cnt->second.u;
            const auto ub = sd.attrs.find(kAttrUpperBound);
            if (ub != sd.attrs.end() && ub->second.kind == AttrKind::U64) {
                const uint64_t upper = ub->second.u;
                const auto lb = sd.attrs.find(kAttrLowerBound);
                const uint64_t lower =
                    (lb != sd.attrs.end() &&
                     lb->second.kind == AttrKind::U64)
                        ? lb->second.u
                        : 0;
                if (upper == ~uint64_t{0} || upper < lower)
                    return kUnknownArrayCount;
                return upper - lower + 1;
            }
            return kUnknownArrayCount;
        }
        return kUnknownArrayCount;
    }

    TypeId enumTypeId(const CuContext& cu, const Die& d, int depth,
                      TypeVisitSet& visiting) {
        TypeId underlying = kInvalidTypeId;
        TypeTarget tr;
        const auto eti = d.attrs.find(kAttrType);
        if (eti != d.attrs.end() && attrTypeTarget(cu, eti->second, tr))
            underlying = typeOf(*tr.cu, tr.off, depth + 1, visiting);
        if (!tf.valid(underlying)) {
            // DWARF4 enums commonly carry byte_size+encoding instead of
            // DW_AT_type; signed int is the safe default.
            const uint64_t size = attrU64(d, kAttrByteSize);
            if (size >= 1 && size <= 16)
                underlying =
                    tf.getInt(static_cast<unsigned>(size * 8), true);
        }
        if (!tf.valid(underlying)) underlying = tf.getInt(32, true);
        const std::string nm = aggregateName(cu, d);
        if (nm.empty()) return underlying;  // anonymous enum decays
        return tf.getEnum(nm, underlying);
    }

    // (cu, DIE offset) -> TypeId. Mirrors resolveType()'s coverage but
    // produces lattice nodes; unresolvable leaves return kInvalidTypeId
    // and the member collector substitutes width-preserving fallbacks.
    // `cu` is the unit owning `off` — member types reached through
    // ref_sig8 recurse into type units with their own context.
    TypeId typeOf(const CuContext& cu, uint32_t off, int depth,
                  TypeVisitSet& visiting) {
        if (off == 0xffffffffu || depth > 24) return kInvalidTypeId;
        const Die* d = dieAt(cu, off);
        if (!d) return kInvalidTypeId;
        if (!visiting.insert(d).second) return kInvalidTypeId;
        struct Guard {
            TypeVisitSet& s;
            const Die* k;
            ~Guard() { s.erase(k); }
        } guard{visiting, d};
        switch (d->tag) {
            case kTagTypedef: {
                const TypeTarget tr = typeTargetOrChild(cu, *d);
                const TypeId target =
                    !tr.cu ? kInvalidTypeId
                           : typeOf(*tr.cu, tr.off, depth + 1, visiting);
                if (!tf.valid(target)) return kInvalidTypeId;
                const std::string nm = aggregateName(cu, *d);
                return nm.empty() ? target : tf.getTypedef(nm, target);
            }
            case kTagConstType:
            case kTagVolatileType:
            case kTagRestrictType: {
                const TypeTarget tr = typeTargetOrChild(cu, *d);
                return !tr.cu ? kInvalidTypeId
                              : typeOf(*tr.cu, tr.off, depth + 1,
                                       visiting);
            }
            case kTagBaseType:
                return baseTypeId(*d);
            case kTagPointerType:
            case kTagReferenceType: {
                TypeTarget tr;
                const auto tt = d->attrs.find(kAttrType);
                const bool have =
                    tt != d->attrs.end() &&
                    attrTypeTarget(cu, tt->second, tr);
                TypeId elem =
                    !have ? tf.getVoid()
                          : typeOf(*tr.cu, tr.off, depth + 1, visiting);
                // Pointer size is arch-determined regardless of pointee;
                // an opaque pointee keeps sizeOf/alignOf honest.
                if (!tf.valid(elem)) elem = tf.getOpaque("dw-pointee");
                return tf.getPointer(elem);
            }
            case kTagArrayType: {
                TypeTarget tr;
                const auto tt = d->attrs.find(kAttrType);
                const bool have =
                    tt != d->attrs.end() &&
                    attrTypeTarget(cu, tt->second, tr);
                const TypeId elem =
                    !have ? kInvalidTypeId
                          : typeOf(*tr.cu, tr.off, depth + 1, visiting);
                if (!tf.valid(elem)) return kInvalidTypeId;
                return tf.getArray(elem, arrayCount(cu, *d));
            }
            case kTagEnumerationType:
                return enumTypeId(cu, *d, depth, visiting);
            case kTagStructureType:
            case kTagUnionType:
            case kTagClassType:
                if (isNamedAggregate(*d)) return shellFor(cu, *d);
                return unnamedAggregate(cu, *d, depth, visiting);
            default:
                return kInvalidTypeId;
        }
    }

    // Anonymous aggregate (no DW_AT_name): build its members inline and
    // intern the resulting record — structural interning still dedupes
    // identical layouts, but there is no tag name for byName.
    TypeId unnamedAggregate(const CuContext& cu, const Die& d, int depth,
                            TypeVisitSet& visiting) {
        std::vector<StructMember> mem;
        uint64_t endBits = 0;
        collectMembers(cu, d, mem, endBits, depth, visiting);
        return d.tag == kTagUnionType ? tf.getUnion("", std::move(mem))
                                      : tf.getStruct("", std::move(mem));
    }

    // DW_TAG_member / DW_TAG_inheritance children of aggregate `agg` ->
    // StructMember records with explicit bit offsets. `endBits` accumulates
    // the highest occupied bit for the byte_size pad computation. `cu`
    // is the aggregate's owning unit (type units included).
    void collectMembers(const CuContext& cu, const Die& agg,
                        std::vector<StructMember>& out, uint64_t& endBits,
                        int depth, TypeVisitSet& visiting) {
        const auto cit = cu.children.find(agg.offset);
        if (cit == cu.children.end()) return;
        for (uint32_t ci : cit->second) {
            const Die& md = cu.dies[ci];
            if (md.tag == kTagMember) {
                const auto nm = md.attrs.find(kAttrName);
                if (nm == md.attrs.end()) continue;
                const std::string mname = resolveStr(cu, nm->second);
                if (mname.empty()) continue;
                const auto loc = md.attrs.find(kAttrDataMemberLocation);
                const auto mt = md.attrs.find(kAttrType);
                const bool hasLoc =
                    loc != md.attrs.end() && loc->second.kind == AttrKind::U64;
                // DWARF5 bitfields carry no data_member_location at all.
                if (!hasLoc && !md.attrs.count(kAttrDataBitOffset))
                    continue;
                const int64_t locBytes =
                    hasLoc ? static_cast<int64_t>(loc->second.u) : -1;
                const int64_t bitOff = memberBitOffset(
                    cu, md,
                    mt == md.attrs.end() ? nullptr : &mt->second, locBytes);
                uint64_t offBits = 0;
                uint32_t bitWidth = 0;
                if (bitOff >= 0) {
                    offBits = static_cast<uint64_t>(bitOff);
                    bitWidth = static_cast<uint32_t>(
                        md.attrs.at(kAttrBitSize).u);
                    if (bitOff + static_cast<int64_t>(bitWidth) >
                        (int64_t{1} << 23))
                        continue;
                } else {
                    if (!hasLoc || loc->second.u > (uint64_t{1} << 20))
                        continue;
                    offBits = loc->second.u * 8;
                }
                TypeId mtype = kInvalidTypeId;
                TypeTarget mtr;
                const bool haveMt =
                    mt != md.attrs.end() &&
                    attrTypeTarget(cu, mt->second, mtr);
                if (haveMt)
                    mtype = typeOf(*mtr.cu, mtr.off, depth + 1, visiting);
                if (!tf.valid(mtype)) {
                    // The type DAG can't express this member (function
                    // pointer, subroutine, exotic form): keep the member
                    // with a width-preserving stand-in so explicit offsets
                    // and sizeOf() stay useful.
                    const int w =
                        haveMt ? typeWidthBytes(*mtr.cu, mtr.off) : 0;
                    mtype = w > 0 ? tf.getInt(static_cast<unsigned>(w) * 8,
                                              true)
                                  : tf.getOpaque("dw-member");
                }
                StructMember sm;
                sm.name = std::move(mname);
                sm.type = mtype;
                sm.offsetBits = offBits;
                sm.bitWidth = bitWidth;
                const uint64_t span =
                    bitWidth > 0 ? bitWidth
                                 : static_cast<uint64_t>(tf.sizeOf(
                                       mtype, ptrBits)) *
                                       8;
                if (offBits + span > endBits) endBits = offBits + span;
                out.push_back(std::move(sm));
                continue;
            }
            if (md.tag != kTagInheritance) continue;
            // Base class subobject -> by-value member named after the base
            // tag at its DW_AT_data_member_location (0 when absent).
            const auto bt = md.attrs.find(kAttrType);
            TypeTarget btr;
            if (bt == md.attrs.end() ||
                !attrTypeTarget(cu, bt->second, btr))
                continue;
            TypeVisitSet bvis;
            const CuDie bd = peelQualifiers(*btr.cu, btr.off, 0, bvis);
            TypeId btype = kInvalidTypeId;
            std::string bname;
            if (bd.d && isAggregateTag(bd.d->tag)) {
                btype = isNamedAggregate(*bd.d) ? shellFor(*bd.cu, *bd.d)
                                                : typeOf(*bd.cu,
                                                         bd.d->offset,
                                                         depth + 1,
                                                         visiting);
                bname = aggregateName(*bd.cu, *bd.d);
            }
            if (!tf.valid(btype)) continue;
            if (bname.empty()) bname = "__base";
            uint64_t offBits = 0;
            const auto bloc = md.attrs.find(kAttrDataMemberLocation);
            if (bloc != md.attrs.end() && bloc->second.kind == AttrKind::U64 &&
                bloc->second.u <= (uint64_t{1} << 20))
                offBits = bloc->second.u * 8;
            StructMember sm;
            sm.name = std::move(bname);
            sm.type = btype;
            sm.offsetBits = offBits;
            const uint64_t span =
                static_cast<uint64_t>(tf.sizeOf(btype, ptrBits)) * 8;
            if (offBits + span > endBits) endBits = offBits + span;
            out.push_back(std::move(sm));
        }
    }
};

// DW_AT_const_value of a DW_TAG_enumerator -> int64. The stored U64 is
// the constant's raw bits: sdata/implicit_const forms already carry a
// sign-extended 64-bit pattern while dataN forms are zero-extended.
// Masking to the enum's underlying width and sign-extending when that
// type is signed makes both forms decode correctly (`data1 0xff` reads
// -1 for a signed-char enum, 255 for an unsigned-char one).
int64_t enumConstValue(const TypeFactory& tf, TypeId underlying,
                       uint64_t raw, int64_t byteSize) {
    unsigned w = 0;
    bool sign = true;  // C enums default to (signed) int
    const TypeId r = tf.resolve(underlying);
    if (tf.valid(r) && tf.kind(r) == TypeKind::Int) {
        w = tf.type(r).widthBits;
        sign = tf.type(r).isSigned;
    } else if (byteSize >= 1 && byteSize <= 8) {
        w = static_cast<unsigned>(byteSize) * 8;
    }
    if (w == 0 || w > 64) w = 32;
    const uint64_t mask =
        w >= 64 ? ~uint64_t{0} : ((uint64_t{1} << w) - 1);
    uint64_t v = raw & mask;
    if (sign && w < 64 && ((v >> (w - 1)) & 1) != 0) v |= ~mask;
    return static_cast<int64_t>(v);
}

// Typedef pass: named DW_TAG_typedef DIEs -> DwarfTypes::typedefs.
// Runs before signature/local resolution so resolveType's alias
// spellings and widthOfTypeName's lookups see the table. Every named
// typedef is recorded — including pointer/array targets whose use
// sites stay canonical — so `typedef <underlying> <name>;`
// declarations remain emittable on demand. First definition wins
// across CUs, matching byName/enums.
void collectCuTypedefs(DwarfInfo& info, const CuContext& cu) {
    for (const auto& d : cu.dies) {
        if (d.tag != kTagTypedef) continue;
        const auto nm = d.attrs.find(kAttrName);
        if (nm == d.attrs.end()) continue;
        const std::string raw = resolveStr(cu, nm->second);
        if (raw.empty()) continue;
        const std::string alias = sanitizeName(raw);
        if (!typedefAliasName(alias) || info.types.typedefs.count(alias))
            continue;
        const TypeTarget t = typeTargetOrChild(cu, d);
        if (!t.cu) continue;
        TypeVisitSet visiting;
        const std::string underlying =
            resolveType(*t.cu, t.off, 0, visiting);
        if (underlying.empty()) continue;
        info.types.typedefs.emplace(alias,
                                    DwarfTypedef{alias, underlying});
    }
}

// Enum pass of buildCuTypes: named DW_TAG_enumeration_type DIEs ->
// DwarfTypes::enums. The TypeFactory Enum node (interned lazily through
// enumTypeId, which also covers enums no member type references) models
// only name+underlying; this table adds the enumerator names/values the
// emitter needs to print `enum Tag { ... };` declarations. First
// definition wins across CUs, matching byName's collapse rule.
// Memberless enums are skipped — they have no printable declaration and
// resolveType degrades their spellings to the underlying integer.
void collectCuEnums(DwarfInfo& info, const CuContext& cu,
                    DwarfTypeCtx& ctx) {
    constexpr size_t kMaxEnumMembers = 4096;
    for (const auto& d : cu.dies) {
        if (d.tag != kTagEnumerationType) continue;
        const std::string nm = aggregateName(cu, d);
        if (nm.empty() || info.types.enums.count(nm)) continue;
        int64_t byteSize = -1;
        const auto bs = d.attrs.find(kAttrByteSize);
        if (bs != d.attrs.end() && bs->second.kind == AttrKind::U64 &&
            bs->second.u <=
                static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
            byteSize = static_cast<int64_t>(bs->second.u);
        DwarfEnum en;
        en.name = nm;
        en.byteSize = byteSize;
        // Intern the enum into the lattice (also covers enums unreachable
        // from any member type) and recover the underlying spelling.
        TypeVisitSet visiting;
        const TypeId eid = ctx.enumTypeId(cu, d, 0, visiting);
        TypeId underlying = kInvalidTypeId;
        if (ctx.tf.valid(eid) && ctx.tf.kind(eid) == TypeKind::Enum)
            underlying = ctx.tf.type(eid).child;
        if (ctx.tf.valid(underlying))
            en.underlying = ctx.tf.typeName(underlying);
        const auto cit = cu.children.find(d.offset);
        if (cit != cu.children.end()) {
            std::unordered_set<std::string> seen;
            int64_t next = 0;  // implicit value: previous + 1 (first: 0)
            for (uint32_t ci : cit->second) {
                const Die& ed = cu.dies[ci];
                if (ed.tag != kTagEnumerator) continue;
                if (en.members.size() >= kMaxEnumMembers) break;
                const auto mn = ed.attrs.find(kAttrName);
                if (mn == ed.attrs.end()) continue;
                const std::string mname = resolveStr(cu, mn->second);
                if (mname.empty() || !seen.insert(mname).second) continue;
                const auto cv = ed.attrs.find(kAttrConstValue);
                int64_t value = next;
                if (cv != ed.attrs.end() &&
                    cv->second.kind == AttrKind::U64) {
                    value = enumConstValue(ctx.tf, underlying, cv->second.u,
                                           byteSize);
                }
                // Saturate instead of overflowing on INT64_MAX so a
                // crafted const_value cannot wrap the implicit sequence.
                next = value == std::numeric_limits<int64_t>::max()
                           ? value
                           : value + 1;
                DwarfEnumMember em;
                em.name = std::move(mname);
                em.value = value;
                en.members.push_back(std::move(em));
            }
        }
        if (en.members.empty()) continue;
        info.types.enums.emplace(nm, std::move(en));
    }
}

// Named aggregate DIEs: class/struct/union metadata — byte size,
// base classes (DW_TAG_inheritance -> resolved type name +
// subobject offset), data members, member-function declaration
// names, and the `_vptr$*` vtable slot. Feeds DwarfTypes (the
// TypeFactory lattice built by buildCuTypes) and future struct-recovery
// consumers; per-parameter member layouts already flow through
// DwarfParam::structMembers. Shared by compile units and type units —
// a type unit's whole payload is these DIEs.
void collectCuClasses(DwarfInfo& info, const CuContext& cu) {
    for (const auto& d : cu.dies) {
        if (d.tag != kTagClassType && d.tag != kTagStructureType &&
            d.tag != kTagUnionType)
            continue;
        const auto nm = d.attrs.find(kAttrName);
        if (nm == d.attrs.end()) continue;
        DwarfClassInfo ci;
        ci.name = resolveStr(cu, nm->second);
        if (ci.name.empty()) continue;
        ci.tag = d.tag;
        const auto bs = d.attrs.find(kAttrByteSize);
        if (bs != d.attrs.end() && bs->second.kind == AttrKind::U64 &&
            bs->second.u <= static_cast<uint64_t>(
                                  std::numeric_limits<int64_t>::max()))
            ci.byteSize = static_cast<int64_t>(bs->second.u);
        const auto cit = cu.children.find(d.offset);
        if (cit != cu.children.end()) {
            for (uint32_t cii : cit->second) {
                const Die& cd2 = cu.dies[cii];
                if (cd2.tag == kTagInheritance &&
                    ci.baseClasses.size() < 256) {
                    const auto bt = cd2.attrs.find(kAttrType);
                    TypeTarget btr;
                    if (bt != cd2.attrs.end() &&
                        attrTypeTarget(cu, bt->second, btr)) {
                        TypeVisitSet visiting;
                        const CuDie bd = peelQualifiers(
                            *btr.cu, btr.off, 0, visiting);
                        if (bd.d &&
                            (bd.d->tag == kTagClassType ||
                             bd.d->tag == kTagStructureType ||
                             bd.d->tag == kTagUnionType)) {
                            const std::string bn =
                                aggregateName(*bd.cu, *bd.d);
                            if (!bn.empty()) {
                                ci.baseClasses.push_back(bn);
                                // Base-subobject offset; -1 marks
                                // "not stated" (primary base at 0 is
                                // the documented approximation).
                                const auto bloc = cd2.attrs.find(
                                    kAttrDataMemberLocation);
                                ci.baseOffsets.push_back(
                                    bloc != cd2.attrs.end() &&
                                            bloc->second.kind ==
                                                AttrKind::U64 &&
                                            bloc->second.u <=
                                                (uint64_t{1} << 20)
                                        ? static_cast<int64_t>(
                                              bloc->second.u)
                                        : -1);
                            }
                        }
                    }
                } else if (cd2.tag == kTagSubprogram &&
                           ci.memberFunctions.size() < 256) {
                    const auto mn = cd2.attrs.find(kAttrName);
                    if (mn != cd2.attrs.end()) {
                        const std::string mnn = resolveStr(cu, mn->second);
                        if (!mnn.empty())
                            ci.memberFunctions.push_back(mnn);
                    }
                }
            }
        }
        // Data members via the shared aggregate walk (same recovery
        // depth as DwarfParam::structMembers), then pick out the
        // compiler-emitted vtable pointer slot.
        collectAggregateMembers(cu, d, ci.members);
        for (const auto& m : ci.members) {
            if (m.name.rfind("_vptr$", 0) == 0) {
                ci.vtableMember = m.name;
                break;
            }
        }
        info.classes.push_back(std::move(ci));
    }
}

// Builds DwarfInfo::types for one CU's aggregate DIEs. Called from
// parseDwarfSections while `cu` is alive; aggregates referenced but defined
// in a later CU still resolve through the shared byName map.
void buildCuTypes(DwarfInfo& info, const CuContext& cu) {
    DwarfTypeCtx ctx{info.types.tf, info.types.byName, {},
                     cu.addrSize * 8};
    // Pass 1: forward shells for every named aggregate DIE.
    for (const auto& d : cu.dies)
        if (ctx.isNamedAggregate(d)) ctx.shellFor(cu, d);
    // Enum recovery is independent of aggregates — run it even when the
    // CU carries no named struct/union/class DIEs.
    collectCuEnums(info, cu, ctx);
    if (ctx.die2id.empty()) return;
    // Pass 2: complete definition DIEs. Declaration-only DIEs
    // (`struct S;`) carry neither byte_size nor member children and stay
    // forward-declared.
    for (const auto& d : cu.dies) {
        if (!ctx.isNamedAggregate(d)) continue;
        const auto bsIt = d.attrs.find(kAttrByteSize);
        const bool hasSize = bsIt != d.attrs.end() &&
                             bsIt->second.kind == AttrKind::U64;
        bool hasMembers = false;
        const auto cit = cu.children.find(d.offset);
        if (cit != cu.children.end()) {
            for (uint32_t ci : cit->second) {
                const uint64_t t = cu.dies[ci].tag;
                if (t == kTagMember || t == kTagInheritance) {
                    hasMembers = true;
                    break;
                }
            }
        }
        if (!hasSize && !hasMembers) continue;
        const auto dit = ctx.die2id.find(&d);
        if (dit == ctx.die2id.end()) continue;
        const TypeId id = dit->second;
        std::vector<StructMember> mem;
        uint64_t endBits = 0;
        TypeVisitSet visiting;
        ctx.collectMembers(cu, d, mem, endBits, 0, visiting);
        // Honor DW_AT_byte_size: a trailing `_pad` bitfield member covers
        // alignment/tail padding the member list doesn't reach, so
        // sizeOf() reports the declared size.
        if (hasSize && bsIt->second.u > 0 &&
            bsIt->second.u <= (uint64_t{1} << 20) &&
            bsIt->second.u * 8 > endBits &&
            bsIt->second.u * 8 - endBits <= (uint64_t{1} << 23)) {
            StructMember pad;
            pad.name = "_pad";
            pad.type = ctx.tf.getInt(8, true);
            pad.offsetBits = endBits;
            pad.bitWidth =
                static_cast<uint32_t>(bsIt->second.u * 8 - endBits);
            mem.push_back(std::move(pad));
        }
        const TypeId done = d.tag == kTagUnionType
                                ? ctx.tf.completeUnion(id, std::move(mem))
                                : ctx.tf.completeStruct(id, std::move(mem));
        if (ctx.tf.valid(done)) {
            // completeStruct may return a different canonical id when an
            // identical complete type already exists.
            const std::string nm = aggregateName(cu, d);
            if (!nm.empty()) ctx.byName[nm] = done;
            ctx.die2id[&d] = done;
        }
        // kInvalidTypeId (e.g. a crafted by-value containment cycle): the
        // shell stays forward-declared — a usable, if incomplete, type.
    }
}

// ---- location expressions & .debug_loclists --------------------------------
//
// LocSlot/parseLocExpr and the frame-base/piece helpers live further down,
// next to collectLocSlots: they need LocEnt, the loclist parsers, and
// recordLocList, all defined between here and there.

// One .debug_loclists entry: the [begin,end) PC range plus the location
// expression bytes. end == UINT64_MAX marks DW_LLE_default_location, which
// applies to the variable's whole scope.
struct LocEnt {
    uint64_t begin = 0;
    uint64_t end = 0;
    std::vector<uint8_t> expr;
};

uint64_t readRawAddr(Reader& r, int addrSize) {
    if (addrSize == 8) return r.u64();
    if (addrSize == 4) return r.u32();
    if (addrSize == 2) return r.u16();
    r.ok = false;
    return 0;
}

// Reads .debug_addr[index] — entries are addrSize bytes, indexed from 0.
uint64_t addrTableAt(std::span<const uint8_t> sec, uint64_t index,
                     int addrSize) {
    if (addrSize <= 0 ||
        index > static_cast<uint64_t>(sec.size() / addrSize)) return 0;
    const size_t off = static_cast<size_t>(index) *
                       static_cast<size_t>(addrSize);
    Reader r{sec};
    r.pos = off;
    return readRawAddr(r, addrSize);
}

// ---- .debug_loclists/.debug_rnglists offset tables (DWARF5 §7.28-7.29) ---
//
// Each CU's contribution begins with a 12-byte dwarf32 header
// (unit_length, version=5, address_size, segment_selector_size,
// offset_entry_count) followed by `offset_entry_count` offsets of
// `offsetSize` bytes each. DW_AT_*lists_base points at the first offset
// entry — 12 bytes into the contribution. Each entry holds an offset
// *from that first entry* to the target list.

// Reads the offset_entry_count of the dwarf32 contribution header at `hdr`.
// Returns ~0 when fewer than 12 bytes remain or the header isn't a
// plausible DWARF5 header (version/address_size sanity only — entry
// offsets are still bounds-checked by the caller).
uint64_t listsHeaderCount(std::span<const uint8_t> sec, size_t hdr) {
    if (hdr > sec.size() || sec.size() - hdr < 12) return ~uint64_t{0};
    const uint16_t ver = static_cast<uint16_t>(sec[hdr + 4]) |
                         static_cast<uint16_t>(sec[hdr + 5] << 8);
    const uint8_t addrSize = sec[hdr + 6];
    if (ver != 5 || addrSize < 1 || addrSize > 8) return ~uint64_t{0};
    uint32_t count = 0;
    for (int i = 0; i < 4; ++i)
        count |= static_cast<uint32_t>(sec[hdr + 8 + i]) << (8 * i);
    return count;
}

// Resolves a DW_FORM_loclistx/DW_FORM_rnglistx index to the section offset
// of the target list. `attrBase` is the CU's DW_AT_*lists_base (the first
// offset-table entry); when absent (0) a lone leading contribution's table
// is used instead — its first entry sits 12 bytes into the section
// (fallback for producers that omit the base attribute, dwarfstd issue
// 240618.2). The index is checked against the contribution's
// offset_entry_count whenever the header is readable, then the stored
// offset (relative to the first entry) is bounds-checked. Returns
// SIZE_MAX on any failure.
size_t listIndexPos(std::span<const uint8_t> sec, uint64_t attrBase,
                    uint64_t index, int offsetSize) {
    const size_t npos = static_cast<size_t>(-1);
    uint64_t base;
    if (attrBase != 0) {
        // The base points just past a 12-byte header; anything smaller
        // cannot address an offset entry.
        if (attrBase < 12 || attrBase >= sec.size()) return npos;
        base = attrBase;
    } else {
        // No DW_AT_*lists_base: only a section whose first contribution
        // carries a non-empty offset table is resolvable.
        const uint64_t count = listsHeaderCount(sec, 0);
        if (count == ~uint64_t{0} || count == 0) return npos;
        base = 12;
    }
    const uint64_t cnt = listsHeaderCount(sec, base - 12);
    if (cnt != ~uint64_t{0} && index >= cnt) return npos;
    const uint64_t os = static_cast<uint64_t>(offsetSize);
    if (os == 0 || os > 8 || base > sec.size()) return npos;
    const uint64_t avail = sec.size() - base;
    if (index >= avail / os) return npos;
    const size_t eoff = static_cast<size_t>(base) +
                        static_cast<size_t>(index) * static_cast<size_t>(os);
    uint64_t stored = 0;
    for (uint64_t i = 0; i < os; ++i)
        stored |= static_cast<uint64_t>(sec[eoff + static_cast<size_t>(i)])
                  << (8 * i);
    if (stored > avail) return npos;
    return static_cast<size_t>(base + stored);
}

// Parses the DW_LLE entry list starting at `pos` in .debug_loclists, stopping
// at end_of_list or the first unknown/malformed entry (entries already read
// are kept — a later corruption doesn't invalidate earlier ranges).
// `cuBase` seeds the base address for DW_LLE_offset_pair entries (the CU's
// base — typically its low_pc); DW_LLE_base_address(0x06)/base_addressx(0x01)
// entries update it.
std::vector<LocEnt> parseLocEntries(std::span<const uint8_t> sec, size_t pos,
                                    int addrSize,
                                    std::span<const uint8_t> addrSec,
                                    uint64_t cuBase) {
    std::vector<LocEnt> out;
    if (pos >= sec.size()) return out;
    Reader r{sec};
    r.pos = pos;
    uint64_t base = cuBase;
    const auto readExpr = [&](std::vector<uint8_t>& e) {
        const uint64_t n = r.uleb();
        if (!r.ok || n > r.d.size() - r.pos) { r.ok = false; return; }
        e.assign(r.d.begin() + static_cast<ptrdiff_t>(r.pos),
                 r.d.begin() + static_cast<ptrdiff_t>(r.pos + n));
        r.pos += n;
    };
    for (int guard = 0; guard < 4096 && r.ok; ++guard) {
        const uint8_t lle = r.u8();
        LocEnt e;
        switch (lle) {
            case 0x00:  // DW_LLE_end_of_list
                return out;
            case 0x01: {  // DW_LLE_base_addressx
                const uint64_t idx = r.uleb();
                if (r.ok) base = addrTableAt(addrSec, idx, addrSize);
                break;
            }
            case 0x02: {  // DW_LLE_startx_endx
                const uint64_t bi = r.uleb(), ei = r.uleb();
                e.begin = addrTableAt(addrSec, bi, addrSize);
                e.end = addrTableAt(addrSec, ei, addrSize);
                readExpr(e.expr);
                if (r.ok) out.push_back(std::move(e));
                break;
            }
            case 0x03: {  // DW_LLE_startx_length
                const uint64_t bi = r.uleb(), len = r.uleb();
                e.begin = addrTableAt(addrSec, bi, addrSize);
                e.end = len > ~0ull - e.begin ? ~0ull : e.begin + len;
                readExpr(e.expr);
                if (r.ok) out.push_back(std::move(e));
                break;
            }
            case 0x04: {  // DW_LLE_offset_pair
                const uint64_t s = r.uleb(), t = r.uleb();
                e.begin = base + s;
                e.end = base + t;
                readExpr(e.expr);
                if (r.ok) out.push_back(std::move(e));
                break;
            }
            case 0x05: {  // DW_LLE_default_location
                readExpr(e.expr);
                e.end = ~0ull;
                if (r.ok) out.push_back(std::move(e));
                break;
            }
            case 0x06:  // DW_LLE_base_address
                base = readRawAddr(r, addrSize);
                break;
            case 0x07: {  // DW_LLE_start_end
                e.begin = readRawAddr(r, addrSize);
                e.end = readRawAddr(r, addrSize);
                readExpr(e.expr);
                if (r.ok) out.push_back(std::move(e));
                break;
            }
            case 0x08: {  // DW_LLE_start_length
                e.begin = readRawAddr(r, addrSize);
                const uint64_t len = r.uleb();
                e.end = len > ~0ull - e.begin ? ~0ull : e.begin + len;
                readExpr(e.expr);
                if (r.ok) out.push_back(std::move(e));
                break;
            }
            default:
                return out;  // unknown LLE: keep entries read so far
        }
    }
    return out;
}

// DWARF2-4 .debug_loc: repeated {begin, end, uleb len, expr} entries.
// (0,0) ends the list; (0, base) is a base-address selection entry after
// which begin/end are offsets from `base`. Without a selection entry the
// addresses are absolute.
std::vector<LocEnt> parseLocEntries4(std::span<const uint8_t> sec, size_t pos,
                                     int addrSize, uint64_t cuBase) {
    std::vector<LocEnt> out;
    Reader r{sec};
    r.pos = pos;
    uint64_t base = cuBase;
    bool baseSelected = false;
    for (int guard = 0; guard < 4096 && r.ok; ++guard) {
        const uint64_t b0 = readRawAddr(r, addrSize);
        const uint64_t e0 = readRawAddr(r, addrSize);
        if (!r.ok) break;
        if (b0 == 0 && e0 == 0) break;           // end of list
        if (b0 == 0) { base = e0; baseSelected = true; continue; }
        const uint64_t n = r.uleb();
        if (!r.ok || n > r.d.size() - r.pos) break;
        LocEnt e;
        e.begin = baseSelected ? base + b0 : b0;
        e.end = baseSelected ? base + e0 : e0;
        e.expr.assign(r.d.begin() + static_cast<ptrdiff_t>(r.pos),
                      r.d.begin() + static_cast<ptrdiff_t>(r.pos + n));
        r.pos += n;
        out.push_back(std::move(e));
    }
    return out;
}

// One .debug_rnglists entry: a [begin,end) PC range. Range lists never
// carry location expressions, so there is no DW_RLE_default_location —
// the kind numbering differs from DW_LLE after offset_pair.
struct RngEnt {
    uint64_t begin = 0;
    uint64_t end = 0;
};

// Parses the DW_RLE entry list starting at `pos` in .debug_rnglists,
// stopping at end_of_list or the first unknown/malformed entry (entries
// already read are kept). `cuBase` seeds the base address for
// DW_RLE_offset_pair entries (the CU's base — typically its low_pc);
// DW_RLE_base_address(0x05)/base_addressx(0x01) entries update it.
std::vector<RngEnt> parseRngEntries(std::span<const uint8_t> sec, size_t pos,
                                    int addrSize,
                                    std::span<const uint8_t> addrSec,
                                    uint64_t cuBase) {
    std::vector<RngEnt> out;
    if (pos >= sec.size()) return out;
    Reader r{sec};
    r.pos = pos;
    uint64_t base = cuBase;
    const auto addLen = [](uint64_t b, uint64_t len) {
        return len > ~uint64_t{0} - b ? ~uint64_t{0} : b + len;
    };
    for (int guard = 0; guard < 4096 && r.ok; ++guard) {
        const uint8_t rle = r.u8();
        RngEnt e;
        switch (rle) {
            case 0x00:  // DW_RLE_end_of_list
                return out;
            case 0x01: {  // DW_RLE_base_addressx
                const uint64_t idx = r.uleb();
                if (r.ok) base = addrTableAt(addrSec, idx, addrSize);
                break;
            }
            case 0x02: {  // DW_RLE_startx_endx
                const uint64_t bi = r.uleb(), ei = r.uleb();
                e.begin = addrTableAt(addrSec, bi, addrSize);
                e.end = addrTableAt(addrSec, ei, addrSize);
                if (r.ok) out.push_back(std::move(e));
                break;
            }
            case 0x03: {  // DW_RLE_startx_length
                const uint64_t bi = r.uleb(), len = r.uleb();
                e.begin = addrTableAt(addrSec, bi, addrSize);
                e.end = addLen(e.begin, len);
                if (r.ok) out.push_back(std::move(e));
                break;
            }
            case 0x04: {  // DW_RLE_offset_pair
                const uint64_t s = r.uleb(), t = r.uleb();
                e.begin = base + s;
                e.end = base + t;
                if (r.ok) out.push_back(std::move(e));
                break;
            }
            case 0x05:  // DW_RLE_base_address
                base = readRawAddr(r, addrSize);
                break;
            case 0x06:  // DW_RLE_start_end
                e.begin = readRawAddr(r, addrSize);
                e.end = readRawAddr(r, addrSize);
                if (r.ok) out.push_back(std::move(e));
                break;
            case 0x07: {  // DW_RLE_start_length
                e.begin = readRawAddr(r, addrSize);
                const uint64_t len = r.uleb();
                e.end = addLen(e.begin, len);
                if (r.ok) out.push_back(std::move(e));
                break;
            }
            default:
                return out;  // unknown RLE: keep entries read so far
        }
    }
    return out;
}

// Reads the dwarf32 contribution header at `hdr` of a .debug_{loc,rng}lists
// section: unitEnd (one past the contribution), the contribution's
// address_size, and offset_entry_count. Returns false for truncated
// headers, non-v5 contributions, implausible address sizes, or dwarf64
// lengths (0xffffffff) this parser doesn't frame.
bool listsHeaderInfo(std::span<const uint8_t> sec, size_t hdr,
                     size_t& unitEnd, int& addrSize, uint64_t& count) {
    if (hdr > sec.size() || sec.size() - hdr < 16) return false;
    uint32_t len = 0;
    for (int i = 0; i < 4; ++i)
        len |= static_cast<uint32_t>(sec[hdr + i]) << (8 * i);
    if (len == 0 || len == 0xffffffffu) return false;
    unitEnd = hdr + 4 + static_cast<size_t>(len);
    if (unitEnd > sec.size() || unitEnd <= hdr + 12) return false;
    const uint16_t ver = static_cast<uint16_t>(sec[hdr + 4]) |
                         static_cast<uint16_t>(sec[hdr + 5] << 8);
    if (ver != 5) return false;
    addrSize = sec[hdr + 6];
    if (addrSize < 1 || addrSize > 8) return false;
    // segment_selector_size (hdr+7) is ignored — always 0 in practice.
    count = 0;
    for (int i = 0; i < 4; ++i)
        count |= static_cast<uint64_t>(sec[hdr + 8 + i]) << (8 * i);
    return true;
}

// Records a decoded location list into DwarfInfo::locLists, deduplicated
// by (stream, section offset) — the same list is reachable both through
// the contribution's offset table and through DIE attributes, while
// equal offsets in different streams' sections are distinct lists.
void recordLocList(DwarfInfo& info, uint64_t offset, uint64_t stream,
                   uint64_t version, const std::vector<LocEnt>& ents) {
    if (info.locListAt(offset, stream)) return;
    DwarfLocList l;
    l.offset = offset;
    l.stream = stream;
    l.version = version;
    l.entries.reserve(ents.size());
    for (const LocEnt& e : ents)
        l.entries.push_back({e.begin, e.end, e.expr});
    info.locLists.push_back(std::move(l));
}

void recordRngList(DwarfInfo& info, uint64_t offset, uint64_t stream,
                   const std::vector<RngEnt>& ents) {
    if (info.rngListAt(offset, stream)) return;
    DwarfRangeList l;
    l.offset = offset;
    l.stream = stream;
    l.entries.reserve(ents.size());
    for (const RngEnt& e : ents) l.entries.push_back({e.begin, e.end});
    info.rngLists.push_back(std::move(l));
}

// Enumerates every list in one CU's .debug_{loc,rng}lists contribution:
// `listsBase` is the CU's DW_AT_*lists_base (the first offset-table
// entry); when absent the lone-leading-contribution fallback (base = 12)
// is used, matching listIndexPos. Each offset-table entry resolves to a
// list start; the list is decoded with the contribution's own
// address_size and appended to `info` (deduped by stream+section
// offset). `stream` is the owning unit stream's id (CuContext::streamId)
// so lists from different .dwo files' sections never collide.
// `cuBase` seeds offset_pair entries — the CU DIE's DW_AT_low_pc.
void recordListsContribution(DwarfInfo& info, std::span<const uint8_t> sec,
                             uint64_t listsBase, int offsetSize, bool isLoc,
                             std::span<const uint8_t> addrSec,
                             uint64_t cuBase, uint64_t stream) {
    const size_t npos = static_cast<size_t>(-1);
    uint64_t base = listsBase;
    if (base == 0) {
        size_t ue = 0;
        int as = 0;
        uint64_t cnt = 0;
        if (!listsHeaderInfo(sec, 0, ue, as, cnt) || cnt == 0) return;
        base = 12;
    }
    if (base < 12 || base >= sec.size()) return;
    size_t unitEnd = 0;
    int addrSize = 0;
    uint64_t count = 0;
    if (!listsHeaderInfo(sec, static_cast<size_t>(base) - 12, unitEnd,
                         addrSize, count))
        return;
    for (uint64_t i = 0; i < count; ++i) {
        const size_t pos = listIndexPos(sec, base, i, offsetSize);
        // Bound the list to its contribution so a missing end_of_list
        // can't bleed into the next contribution's tables.
        if (pos == npos || pos >= unitEnd) continue;
        const auto sub = sec.subspan(pos, unitEnd - pos);
        if (isLoc) {
            const auto ents = parseLocEntries(sub, 0, addrSize, addrSec,
                                              cuBase);
            recordLocList(info, pos, stream, 5, ents);
        } else {
            const auto ents = parseRngEntries(sub, 0, addrSize, addrSec,
                                              cuBase);
            recordRngList(info, pos, stream, ents);
        }
    }
}

// Resolves a DW_AT_ranges attribute to its .debug_rnglists entry list.
// DW_FORM_rnglistx is a ULEB index into the CU's offset table
// (DW_AT_rnglists_base); DW_FORM_sec_offset is a section-absolute offset
// (the rnglist class, like loclist). Only DWARF5 CUs qualify —
// .debug_rnglists is a v5 section, and pre-v5 DW_AT_ranges address the
// unplumbed .debug_ranges section instead. When `listsOut` is non-null
// the resolved list is recorded into DwarfInfo::rngLists.
std::vector<RngEnt> resolveRanges(const CuContext& cu, const AttrVal& v,
                                  DwarfInfo* listsOut = nullptr) {
    std::vector<RngEnt> out;
    if (cu.version < 5 || cu.rnglists.empty()) return out;
    const size_t npos = static_cast<size_t>(-1);
    size_t pos = npos;
    if (v.form == kFormRnglistx) {
        pos = listIndexPos(cu.rnglists, cu.rnglistsBase, v.u, cu.offsetSize);
    } else if (v.form == kFormSecOffset && v.u <= cu.rnglists.size()) {
        pos = static_cast<size_t>(v.u);
    }
    if (pos == npos) return out;
    // offset_pair ranges are relative to the compilation unit's base
    // address — the CU DIE's DW_AT_low_pc, or 0 when absent.
    uint64_t cuBase = 0;
    if (!cu.dies.empty()) {
        const auto clo = cu.dies.front().attrs.find(kAttrLowPc);
        if (clo != cu.dies.front().attrs.end() &&
            clo->second.kind == AttrKind::U64)
            cuBase = clo->second.u;
    }
    const std::vector<RngEnt> ents =
        parseRngEntries(cu.rnglists, pos, cu.addrSize, cu.debugAddr, cuBase);
    if (listsOut) recordRngList(*listsOut, pos, cu.streamId, ents);
    return ents;
}

// ---- location-expression -> slot recovery ----------------------------------
//
// LocSlot is the parser-internal projection of an evaluated location:
// kind 1 is an fbreg slot (frame-base-relative stack slot — the only
// memory form the emit layer can name), kind 2 a register-resident
// value, kind 0 anything else.
struct LocSlot {
    int kind = 0;        // 0=unsupported, 1=fbreg, 2=register
    int64_t fbreg = 0;   // kind 1: offset from the frame base (s0)
    int reg = -1;        // kind 2: architectural register number (x0-x31)
};

// Frame-base descriptor resolved from DW_AT_frame_base at one PC: kind 0
// = absent/unusable (the legacy CFA==frame-base approximation applies),
// 1 = CFA + off, 2 = register `reg` + off. DWARF fbreg X addresses
// frameBase + X; the emit layer names accesses FPVAL + F where FPVAL is
// the architectural frame pointer's runtime value, so only conversions
// that provably share that base are performed (see locSlotFromValue).
struct FrameBaseDesc {
    int kind = 0;
    int64_t off = 0;
    int reg = -1;
};

// Maps an evaluated frame-base expression to a FrameBaseDesc. Only the
// two address-producing slot kinds qualify; constants, absolute
// addresses, composites, and entry/stack values describe something else.
FrameBaseDesc frameBaseFromValue(const DwarfLocValue& v) {
    FrameBaseDesc fb;
    if (v.entryValue || v.stackValue) return fb;
    if (v.kind == DwarfLocKind::CfaSlot) {
        fb.kind = 1;
        fb.off = v.offset;
    } else if (v.kind == DwarfLocKind::RegSlot && v.reg >= 0 &&
               v.reg < 32) {
        fb.kind = 2;
        fb.reg = v.reg;
        fb.off = v.offset;
    }
    return fb;
}

// Fetches the decoded location entries a location-class attribute
// references: DW_FORM_sec_offset/data4/data8 name a .debug_loclists
// (DWARF5 CUs) or .debug_loc (DWARF<=4) list, DW_FORM_loclistx indexes
// the CU's .debug_loclists offset table. `fnBegin` seeds the
// offset_pair base when the CU DIE lacks DW_AT_low_pc (exact for
// single-function CUs, the common case). When `listsOut` is non-null
// the resolved list is recorded into DwarfInfo::locLists —
// DIE-referenced lists are only reachable this way. Empty for
// non-location forms or absent sections; never an error.
std::vector<LocEnt> locEntsForAttr(const CuContext& cu, const AttrVal& loc,
                                   uint64_t fnBegin,
                                   DwarfInfo* listsOut = nullptr) {
    std::vector<LocEnt> ents;
    const bool isLocOffset =
        loc.form == kFormSecOffset || loc.form == kFormData4 ||
        loc.form == kFormData8;
    const bool isLocIndex = loc.form == kFormLoclistx;
    if (!((isLocOffset || isLocIndex) &&
          (!cu.loclists.empty() || !cu.loc.empty())))
        return ents;
    // DW_LLE_offset_pair offsets are relative to the COMPILATION UNIT's
    // base address (the CU DIE's DW_AT_low_pc), not the function's —
    // a multi-function CU would otherwise shift every range by the
    // low_pc delta and drop them all. When the CU DIE lacks
    // DW_AT_low_pc we fall back to fnBegin, which is exact for
    // single-function CUs (the common case for CU DIEs without an
    // address) and merely imprecise for the rare multi-function CU
    // that omits it — loclist entries then fail the range filters
    // rather than misattributing names.
    uint64_t cuBaseAddr = fnBegin;
    if (!cu.dies.empty()) {
        const auto& cd = cu.dies.front();
        const auto clo = cd.attrs.find(kAttrLowPc);
        if (clo != cd.attrs.end() && clo->second.kind == AttrKind::U64)
            cuBaseAddr = clo->second.u;
    }
    // .debug_loclists is a DWARF5 section; DWARF<=4 CUs must read the
    // .debug_loc {begin,end,len,expr} format even when a .debug_loclists
    // section exists (mixed-version or crafted ELFs). A v5 CU with no
    // .debug_loclists yields no entries rather than misparsing .debug.loc.
    if (cu.version >= 5) {
        if (!cu.loclists.empty()) {
            const size_t npos = static_cast<size_t>(-1);
            size_t pos = npos;
            if (isLocIndex) {
                pos = listIndexPos(cu.loclists, cu.loclistsBase, loc.u,
                                   cu.offsetSize);
            } else if (isLocOffset) {
                // The loclist class's DW_FORM_sec_offset operand is a
                // byte offset from the start of .debug_loclists — it is
                // NOT relative to DW_AT_loclists_base (which only
                // anchors the offset table used by loclistx).
                pos = static_cast<size_t>(loc.u);
            }
            if (pos != npos) {
                ents = parseLocEntries(cu.loclists, pos, cu.addrSize,
                                       cu.debugAddr, cuBaseAddr);
                if (listsOut)
                    recordLocList(*listsOut, pos, cu.streamId, cu.version,
                                  ents);
            }
        }
    } else if (isLocOffset && !cu.loc.empty()) {
        ents = parseLocEntries4(cu.loc, static_cast<size_t>(loc.u),
                                cu.addrSize, cuBaseAddr);
        if (listsOut)
            recordLocList(*listsOut, loc.u, cu.streamId, cu.version, ents);
    }
    return ents;
}

// LocEnt counterpart of locEntryForAddr: first containing range wins,
// the default_location sentinel (end == ~0) is the fallback, empty or
// inverted ranges are skipped.
const LocEnt* locEntCovering(const std::vector<LocEnt>& ents,
                             uint64_t addr) {
    const LocEnt* fallback = nullptr;
    for (const LocEnt& e : ents) {
        if (e.end == ~uint64_t{0}) {
            if (!fallback) fallback = &e;
            continue;
        }
        if (e.begin >= e.end) continue;
        if (addr >= e.begin && addr < e.end) return &e;
    }
    return fallback;
}

// Resolves DW_AT_frame_base at code address `addr`: exprloc/block
// payloads are address-independent; loclist forms (sec_offset/data4/
// data8/loclistx) pick the entry covering `addr`. Returns kind 0 when
// the attribute is absent, malformed, or describes a non-slot location.
FrameBaseDesc evalFrameBaseAttr(const CuContext& cu, const AttrVal& fb,
                                uint64_t addr, DwarfInfo* listsOut) {
    FrameBaseDesc out;
    const DwarfLocEvalCtx ctx{cu.addrSize, cu.offsetSize, cu.debugAddr};
    if (!fb.bytes.empty())
        return frameBaseFromValue(evalLocExpr(fb.bytes, ctx));
    const bool isLocForm =
        fb.form == kFormSecOffset || fb.form == kFormData4 ||
        fb.form == kFormData8 || fb.form == kFormLoclistx;
    if (!isLocForm || fb.kind != AttrKind::U64) return out;
    const std::vector<LocEnt> ents = locEntsForAttr(cu, fb, addr, listsOut);
    const LocEnt* e = locEntCovering(ents, addr);
    if (!e) return out;
    return frameBaseFromValue(evalLocExpr(e->expr, ctx));
}

// Finds the DW_AT_frame_base attribute governing a subprogram: the
// concrete DIE first (its frame layout is authoritative), then the
// signature DIE it resolved to, then the CU DIE. nullptr when absent —
// callers keep the legacy approximations.
const AttrVal* findFrameBase(const CuContext& cu, const Die& sub,
                             const Die* sig) {
    for (const Die* d : {&sub, sig}) {
        if (!d) continue;
        const auto it = d->attrs.find(kAttrFrameBase);
        if (it != d->attrs.end()) return &it->second;
    }
    if (!cu.dies.empty()) {
        const auto it = cu.dies.front().attrs.find(kAttrFrameBase);
        if (it != cu.dies.front().attrs.end()) return &it->second;
    }
    return nullptr;
}

// The fbreg-unit displacement a location piece occupies, when the piece
// is a frame slot: DW_OP_fbreg/DW_OP_call_frame_cfa map directly (the
// same CFA==frame-base approximation parseLocExpr always used), and
// DW_OP_breg of the DW_AT_frame_base register maps when the resolved
// base descriptor names it. `out` receives the displacement; returns
// false for register/constant/implicit/unknown pieces.
bool pieceFbregOffset(const DwarfLocPiece& p, const FrameBaseDesc& fb,
                      int64_t& out) {
    if (p.kind == DwarfLocKind::FrameSlot ||
        p.kind == DwarfLocKind::CfaSlot) {
        out = p.offset;
        return true;
    }
    if (p.kind == DwarfLocKind::RegSlot && fb.kind == 2 &&
        p.reg == fb.reg && p.reg > 0 && p.reg < 32) {
        out = p.offset;
        return true;
    }
    return false;
}

// Converts one evaluated (non-composite) location to a LocSlot.
LocSlot locSlotFromValue(const DwarfLocValue& v, const FrameBaseDesc& fb) {
    LocSlot out;
    if (v.kind == DwarfLocKind::FrameSlot ||
        v.kind == DwarfLocKind::CfaSlot) {
        // CfaSlot keeps the historical approximation that CFA == frame
        // base (the parser has no CFI here); the displacement carries
        // over so cfa+plus_uconst forms still yield a slot.
        out.fbreg = v.offset;
        out.kind = 1;
    } else if (v.kind == DwarfLocKind::Register && v.reg >= 0 &&
               v.reg < 32) {
        out.reg = v.reg;
        out.kind = 2;
    } else if (v.kind == DwarfLocKind::RegSlot && fb.kind == 2 &&
               v.reg == fb.reg && v.reg > 0 && v.reg < 32) {
        // DW_OP_breg<frameBaseReg> + off addresses FPVAL + off — the
        // same base emit's frameSlotMatch uses. Only converted when
        // DW_AT_frame_base itself names this register; a breg sp frame
        // base (omit-frame-pointer functions) yields declarations emit
        // never matches, never mislabels.
        out.fbreg = v.offset;
        out.kind = 1;
    }
    return out;
}

// Collapses a DW_OP_piece/bit_piece composite into a LocSlot when the
// pieces provably tile one whole object: every piece must be
// byte-aligned, non-overlapping, and sum to exactly `widthBytes` — the
// declared type size callers pass down. Two shapes qualify: all pieces
// in one register (the value is register-resident), or all pieces
// frame slots tiling a contiguous fbreg range (values split across
// adjacent stack slots). Anything else — register+stack splits,
// constants, implicit bytes, bit-level pieces — stays unsupported
// rather than mislabeling part of the object.
LocSlot locSlotFromPieces(const std::vector<DwarfLocPiece>& pcs,
                          int widthBytes, const FrameBaseDesc& fb) {
    LocSlot out;
    if (widthBytes <= 0 || pcs.empty() || pcs.size() > 256 ||
        widthBytes > (1 << 20))
        return out;
    const uint64_t want = static_cast<uint64_t>(widthBytes) * 8;
    uint64_t total = 0;
    for (const DwarfLocPiece& p : pcs) {
        if (p.bitOffset != 0 || p.sizeBits == 0 || p.sizeBits % 8 != 0)
            return out;
        total += p.sizeBits;
        if (total > want) return out;
    }
    if (total != want) return out;
    // All-register composite: every piece must name the same register.
    if (pcs[0].kind == DwarfLocKind::Register) {
        const int reg = pcs[0].reg;
        if (reg <= 0 || reg >= 32) return out;
        for (const DwarfLocPiece& p : pcs)
            if (p.kind != DwarfLocKind::Register || p.reg != reg)
                return out;
        out.reg = reg;
        out.kind = 2;
        return out;
    }
    // Frame-slot composite: every piece must resolve to an fbreg offset
    // and the offsets must tile a contiguous range. Pieces are ordered
    // by object layout, not necessarily by address, so sort first.
    std::vector<std::pair<int64_t, uint64_t>> iv;
    iv.reserve(pcs.size());
    for (const DwarfLocPiece& p : pcs) {
        int64_t off = 0;
        if (!pieceFbregOffset(p, fb, off)) return out;
        iv.emplace_back(off, p.sizeBits / 8);
    }
    std::sort(iv.begin(), iv.end());
    for (size_t i = 1; i < iv.size(); ++i) {
        // Contiguity: each piece must start exactly where the previous
        // (lower-address) piece ended. The unsigned difference avoids
        // signed-overflow UB on crafted near-INT64_MIN/MAX
        // displacements; sizes are <= 128 KiB so a wrapped delta can
        // never alias a real byte count.
        if (static_cast<uint64_t>(iv[i].first) -
                static_cast<uint64_t>(iv[i - 1].first) !=
            iv[i - 1].second)
            return out;
    }
    out.fbreg = iv.front().first;
    out.kind = 1;
    return out;
}

// Parses one location expression (an exprloc/block payload or a single
// loclists entry's expression) by delegating to evalLocExpr. fbreg/cfa
// slots, architectural registers, DW_AT_frame_base-identified breg
// slots, and provably-whole piece composites map to LocSlot; every
// other evaluated kind (constants, addresses, split composites, derefs,
// entry values) stays unsupported here. `frameBase` is the function's
// DW_AT_frame_base attribute (may be null) and `addr` the PC the
// expression covers — together they resolve breg-of-frame-base
// locations and loclist-form frame bases. `widthBytes` is the
// variable's declared size, required for piece collapse.
LocSlot parseLocExpr(std::span<const uint8_t> expr, const CuContext& cu,
                     const AttrVal* frameBase, uint64_t addr,
                     int widthBytes, DwarfInfo* listsOut) {
    LocSlot out;
    const DwarfLocEvalCtx ctx{cu.addrSize, cu.offsetSize, cu.debugAddr};
    const DwarfLocValue v = evalLocExpr(expr, ctx);
    // DW_OP_entry_value describes the location at function entry, not at
    // the current PC — never safe as a whole-function slot.
    if (v.entryValue) return out;
    FrameBaseDesc fb;
    if (frameBase)
        fb = evalFrameBaseAttr(cu, *frameBase, addr, listsOut);
    if (v.kind == DwarfLocKind::Pieces)
        return locSlotFromPieces(v.pieces, widthBytes, fb);
    return locSlotFromValue(v, fb);
}

// A candidate slot harvested from a DW_AT_location: fbreg slots are always
// safe (the physical stack slot exists for the whole function); register
// slots are only emitted when they provably cover (nearly) the whole
// function because the emitter renames registers globally.
struct LocCand {
    int kind = 0;        // 1=fbreg, 2=register
    int64_t fbreg = 0;
    int reg = -1;
};

// Collects slots described by a DW_AT_location attribute within
// [fnBegin, fnEnd). `allowReg` permits register candidates from plain
// exprloc locations — callers restrict that to variables whose DIE sits
// directly under the subprogram (whole-function scope); loclist register
// entries must cover >=90% of the function range regardless. `frameBase`
// is the governing DW_AT_frame_base attribute (exprloc or loclist form),
// resolved per entry address; `widthBytes` is the variable's declared
// size, required for piece-composite collapse. When `listsOut` is
// non-null the resolved location list — and any loclist-form frame
// base — is recorded into DwarfInfo::locLists (sec_offset lists outside
// the offset tables and every DIE-referenced .debug_loc list are only
// reachable this way).
void collectLocSlots(const CuContext& cu, const AttrVal& loc,
                     uint64_t fnBegin, uint64_t fnEnd, bool allowReg,
                     std::vector<LocCand>& out, const AttrVal* frameBase,
                     int widthBytes, DwarfInfo* listsOut = nullptr) {
    // DWARF <= 3 encodes loclist offsets as data4/data8; DWARF4+ uses
    // sec_offset (a byte offset into .debug_loc for v<=4, into
    // .debug_loclists for v5). DWARF5 additionally offers
    // DW_FORM_loclistx, a ULEB index into the CU's .debug_loclists offset
    // table (DW_AT_loclists_base).
    const bool isLocForm =
        loc.form == kFormSecOffset || loc.form == kFormData4 ||
        loc.form == kFormData8 || loc.form == kFormLoclistx;
    if (isLocForm && (!cu.loclists.empty() || !cu.loc.empty())) {
        const std::vector<LocEnt> ents =
            locEntsForAttr(cu, loc, fnBegin, listsOut);
        // Register candidates: merge each register's covered ranges, then
        // accept only when the union covers ~the whole function.
        std::unordered_map<int, std::vector<std::pair<uint64_t, uint64_t>>> regIv;
        for (const LocEnt& e : ents) {
            if (e.end <= fnBegin || e.begin >= fnEnd) continue;
            // The frame base is evaluated at the entry's (clipped)
            // start — a loclist-form DW_AT_frame_base picks its own
            // covering entry there.
            const uint64_t qaddr = e.begin > fnBegin ? e.begin : fnBegin;
            const LocSlot s = parseLocExpr(e.expr, cu, frameBase, qaddr,
                                           widthBytes, listsOut);
            if (s.kind == 1) {
                out.push_back({1, s.fbreg, -1});
            } else if (s.kind == 2 && s.reg > 0 && s.reg < 32) {
                uint64_t b = e.begin > fnBegin ? e.begin : fnBegin;
                uint64_t t = e.end < fnEnd ? e.end : fnEnd;
                if (t > b) regIv[s.reg].push_back({b, t});
            }
        }
        const uint64_t fnLen = fnEnd - fnBegin;
        for (auto& [reg, ivs] : regIv) {
            std::sort(ivs.begin(), ivs.end());
            uint64_t cov = 0, curB = 0, curE = 0;
            for (const auto& [b, e] : ivs) {
                if (e <= curB) continue;
                if (b > curE) { cov += curE - curB; curB = b; }
                curE = std::max(curE, e);
            }
            cov += curE - curB;
            // >=90% coverage: the register rename is faithful almost
            // everywhere; boundary slivers stay on the ABI spelling.
            // Multiply-free form: cov*10/fnLen*9 can wrap u64 when fnEnd
            // is ~0 (no high_pc) or wrapped.
            if (fnLen > 0 && cov >= fnLen - fnLen / 10)
                out.push_back({2, 0, reg});
        }
        return;
    }
    if (loc.bytes.empty()) return;
    const LocSlot s = parseLocExpr(loc.bytes, cu, frameBase, fnBegin,
                                   widthBytes, listsOut);
    if (s.kind == 1) {
        out.push_back({1, s.fbreg, -1});
    } else if (s.kind == 2 && allowReg && s.reg > 0 && s.reg < 32) {
        out.push_back({2, 0, s.reg});
    }
}

// True when the DIE's ancestor chain reaches the subprogram without crossing
// a lexical block — i.e. the variable's scope is (approximately) the whole
// function body, so a register location applies function-wide.
bool wholeFunctionScope(const CuContext& cu, uint32_t dieOff) {
    const auto it = cu.byOffset.find(dieOff);
    if (it == cu.byOffset.end()) return false;
    uint32_t cur = cu.dies[it->second].parent;
    for (int depth = 0; depth < 64; ++depth) {
        const auto pi = cu.byOffset.find(cur);
        if (pi == cu.byOffset.end()) return false;
        const Die& pd = cu.dies[pi->second];
        if (pd.tag == kTagSubprogram) return true;
        if (pd.tag == kTagLexicalBlock) return false;
        if (!pd.hasParent) return false;
        cur = pd.parent;
    }
    return false;
}

// Collects DW_TAG_variable DIE indices in a subprogram's subtree,
// descending through lexical blocks but not into nested subprograms or
// inlined instances (their variables belong to a different function).
void collectLocalDies(const CuContext& cu, uint32_t dieOff,
                      std::vector<uint32_t>& out, int depth) {
    if (depth > 64) return;
    const auto it = cu.children.find(dieOff);
    if (it == cu.children.end()) return;
    for (uint32_t ci : it->second) {
        const Die& cd = cu.dies[ci];
        if (cd.tag == kTagSubprogram || cd.tag == kTagInlinedSubroutine)
            continue;
        if (cd.tag == kTagVariable) out.push_back(ci);
        collectLocalDies(cu, cd.offset, out, depth + 1);
    }
}

// ---- .debug_line file table -----------------------------------------------
//
// String resolution context for line-header content fields. DWARF5 allows
// DW_FORM_string/.debug_str (strp), DW_FORM_line_strp (.debug_line_str),
// and the DW_FORM_strx* indexed forms — the latter resolve through the
// CU's .debug_str_offsets contribution (base = DW_AT_str_offsets_base)
// into .debug_str, exactly as strx attributes do in .debug_info. There is
// no .debug_line_str_offsets section in DWARF (DWARF5 §6.2.4.1); the strx
// forms never index .debug_line_str_offsets.
struct LineStrCtx {
    std::span<const uint8_t> strSec;        // .debug_str (strp, strx target)
    std::span<const uint8_t> lineStrSec;    // .debug_line_str (line_strp)
    std::span<const uint8_t> strOffsets;    // .debug_str_offsets (strx)
    uint64_t strOffsetsBase = 0;            // CU's DW_AT_str_offsets_base
    int offsetSize = 4;                     // dwarf32 entry width
};

// Resolves a DW_FORM_strx* index from a line-header field to a string.
// Out-of-range indices or missing sections yield "" — the file entry
// keeps its slot (empty name) so later indices stay aligned.
std::string lineStrxAt(const LineStrCtx& ctx, uint64_t index) {
    const uint64_t strOff =
        strxEntryAt(ctx.strOffsets, ctx.strOffsetsBase, index, ctx.offsetSize);
    if (strOff == ~uint64_t{0} || strOff > 0xffffffffull) return {};
    return strAt(ctx.strSec, static_cast<uint32_t>(strOff));
}

// Reads one directory/file entry field of a DWARF5 line header. String
// forms land in `str`; everything else is consumed and counted in `num`.
// Unsupported forms (addrx/indirect/split-dwarf strp_sup) return false so
// the caller can abandon the table rather than misalign every later entry.
bool readLineField(Reader& r, uint64_t form, const LineStrCtx& lctx,
                   std::string& str, uint64_t& num) {
    str.clear();
    num = 0;
    switch (form) {
        case kFormString: str = r.cstr(); return r.ok;
        case kFormStrp:
            num = r.u32();
            str = strAt(lctx.strSec, static_cast<uint32_t>(num));
            return r.ok;
        case kFormLineStrp:
            num = r.u32();
            str = strAt(lctx.lineStrSec, static_cast<uint32_t>(num));
            return r.ok;
        case kFormStrx:
        case kFormStrx1:
        case kFormStrx2:
        case kFormStrx3:
        case kFormStrx4: {
            // Indexed string into .debug_str_offsets -> .debug_str.
            uint64_t idx = 0;
            switch (form) {
                case kFormStrx:  idx = r.uleb(); break;
                case kFormStrx1: idx = r.u8(); break;
                case kFormStrx2: idx = r.u16(); break;
                case kFormStrx3:
                    idx = static_cast<uint64_t>(r.u8()) |
                          (static_cast<uint64_t>(r.u8()) << 8) |
                          (static_cast<uint64_t>(r.u8()) << 16);
                    break;
                case kFormStrx4: idx = r.u32(); break;
                default: break;
            }
            if (!r.ok) return false;
            str = lineStrxAt(lctx, idx);
            return true;
        }
        case kFormData1: num = r.u8(); return r.ok;
        case kFormData2: num = r.u16(); return r.ok;
        case kFormData4: num = r.u32(); return r.ok;
        case kFormData8: num = r.u64(); return r.ok;
        case kFormUdata: num = r.uleb(); return r.ok;
        case kFormSdata: num = static_cast<uint64_t>(r.sleb()); return r.ok;
        default: return false;
    }
}

// Parses the file-name table of one .debug_line header at `offset`.
// Returns names indexed by the DWARF decl_file value: DWARF5 indexes the
// table directly (0 = the CU's primary file); DWARF4 reserves index 0, so
// a leading empty entry keeps later indices aligned. Empty result means
// "no usable table" — callers treat source locations as best-effort.
// Parsed .debug_line unit header: the file table plus everything the
// line-number state machine needs. progPos/progEnd bound the bytecode.
struct LineHeader {
    std::vector<std::string> files;
    size_t progPos = 0;
    size_t progEnd = 0;
    uint16_t version = 0;
    uint8_t minLen = 1;
    uint8_t maxOps = 1;
    int8_t lineBase = -5;
    uint8_t lineRange = 14;
    uint8_t opcodeBase = 13;
    uint8_t addrSize = 4;
};

bool parseLineHeader(std::span<const uint8_t> sec, uint32_t offset,
                     const LineStrCtx& lctx, uint8_t defAddrSize,
                     LineHeader& h) {
    if (offset + 6 > sec.size()) return false;
    Reader r{sec};
    r.pos = offset;
    const uint32_t unitLen = r.u32();
    if (!r.ok || unitLen == 0 || unitLen == 0xffffffffu ||
        r.pos + unitLen > sec.size())
        return false;
    const size_t unitEnd = r.pos + unitLen;
    r.limit = unitEnd;
    h.progEnd = unitEnd;
    const uint16_t version = r.u16();
    if (!r.ok || version < 2 || version > 5) return false;
    h.version = version;
    if (version >= 5) {
        h.addrSize = r.u8();
        r.u8();  // segment_selector
    } else {
        // Pre-v5 line headers carry no address_size field: set_address
        // operands are the target's address size, supplied by the CU.
        h.addrSize = defAddrSize;
    }
    // set_address shifts by 8*i — addr_size > 8 is UB; >8 is invalid.
    if (!r.ok || h.addrSize < 1 || h.addrSize > 8) return false;
    const uint32_t headerLen = r.u32();
    if (!r.ok) return false;
    // header_length counts the bytes between this field and the first line
    // program byte. Bound every header/table read to that point so a table
    // that claims more entries than the header holds cannot read program
    // bytes (or fail open into the next line unit).
    const size_t headerStart = r.pos;
    if (headerLen > unitEnd - headerStart) return false;
    const size_t progPos = headerStart + headerLen;
    r.limit = progPos;
    h.progPos = progPos;

    const auto fail = [&]() { return false; };
    // Line-number program header proper.
    h.minLen = r.u8();       // minimum_instruction_length
    // maximum_operations_per_instruction was added in DWARF4; v2/v3 line
    // headers go straight from minimum_instruction_length to
    // default_is_stmt (reading it for v3 would misalign the whole header).
    if (version >= 4) h.maxOps = r.u8();
    r.u8();                  // default_is_stmt
    h.lineBase = static_cast<int8_t>(r.u8());
    h.lineRange = r.u8();
    h.opcodeBase = r.u8();
    // line_range is a divisor in the special-opcode advance math — a zero
    // would fault; opcode_base bounds the standard_opcode_lengths skip.
    if (!r.ok || h.opcodeBase < 1 || h.lineRange < 1 ||
        r.pos + h.opcodeBase - 1 > progPos)
        return fail();
    r.skip(h.opcodeBase - 1);  // standard_opcode_lengths

    if (version >= 5) {
        // directory_entry_format pairs, then directory entries.
        // (DWARF5: the two *_format_count fields are ubyte, not ULEB.)
        const uint64_t dirFmtCount = r.u8();
        std::vector<std::pair<uint64_t, uint64_t>> dirFmts;
        for (uint64_t i = 0; i < dirFmtCount && r.ok; ++i) {
            const uint64_t ct = r.uleb();
            const uint64_t fm = r.uleb();
            dirFmts.emplace_back(ct, fm);
        }
        const uint64_t dirCount = r.uleb();
        // Zero format pairs with nonzero entries would consume no bytes per
        // entry — an infinite loop on a huge ULEB count.
        if (!r.ok || (dirFmtCount == 0 && dirCount != 0)) return fail();
        for (uint64_t i = 0; i < dirCount && r.ok; ++i) {
            for (const auto& f : dirFmts) {
                std::string s; uint64_t n;
                if (!readLineField(r, f.second, lctx, s, n))
                    return fail();
            }
        }
        // file_name_entry_format pairs, then file entries; content type
        // 1 (DW_LNCT_path) carries the file name.
        const uint64_t fileFmtCount = r.u8();
        std::vector<std::pair<uint64_t, uint64_t>> fileFmts;
        for (uint64_t i = 0; i < fileFmtCount && r.ok; ++i) {
            const uint64_t ct = r.uleb();
            const uint64_t fm = r.uleb();
            fileFmts.emplace_back(ct, fm);
        }
        const uint64_t fileCount = r.uleb();
        if (!r.ok || (fileFmtCount == 0 && fileCount != 0)) return fail();
        // ULEB128 can claim absurd counts; the loop below is already bounded
        // by r.ok, so cap only the reservation.
        h.files.reserve(static_cast<size_t>(std::min<uint64_t>(fileCount, 1u << 16)));
        for (uint64_t i = 0; i < fileCount && r.ok; ++i) {
            std::string name;
            for (const auto& f : fileFmts) {
                std::string s; uint64_t n;
                if (!readLineField(r, f.second, lctx, s, n))
                    return fail();
                if (f.first == 0x1) name = std::move(s);  // DW_LNCT_path
            }
            h.files.push_back(std::move(name));
        }
        if (!r.ok) return fail();
    } else {
        // DWARF2-4: NUL-terminated include directories, then file entries of
        // (name, dir_idx, mtime, size) ending at an empty name.
        for (;;) {
            const std::string dir = r.cstr();
            if (!r.ok || dir.empty()) break;
        }
        h.files.push_back("");  // index 0 is reserved in DWARF <= 4
        for (;;) {
            const std::string name = r.cstr();
            if (!r.ok || name.empty()) break;
            r.uleb(); r.uleb(); r.uleb();  // dir idx, mtime, size
            h.files.push_back(name);
        }
        if (!r.ok) return fail();
    }
    // The program starts at headerStart + header_length regardless of how
    // many bytes the tables consumed (r.pos <= progPos is guaranteed by
    // the limit; well-formed units end the tables exactly there).
    return true;
}

std::vector<std::string> parseLineFiles(std::span<const uint8_t> sec,
                                        uint32_t offset,
                                        const LineStrCtx& lctx,
                                        uint8_t addrSize) {
    LineHeader h;
    if (!parseLineHeader(sec, offset, lctx, addrSize, h))
        return {};
    return std::move(h.files);
}

// Runs the DWARF line-number state machine over [progPos, progEnd) and
// returns (address -> file/line) rows clipped to [lo, hi). File indices
// resolve through the header's file table; rows arrive in address order.
std::vector<DwarfLineRow> parseLineRows(std::span<const uint8_t> sec,
                                        uint32_t offset,
                                        const LineStrCtx& lctx,
                                        uint8_t addrSize,
                                        uint32_t lo, uint32_t hi) {
    std::vector<DwarfLineRow> rows;
    LineHeader h;
    if (!parseLineHeader(sec, offset, lctx, addrSize, h) ||
        h.progPos >= h.progEnd || h.progEnd > sec.size())
        return rows;
    Reader r{sec};
    r.pos = h.progPos;
    r.limit = h.progEnd;  // opcodes must not read into the next unit
    const size_t end = h.progEnd;
    const uint32_t fileInit = h.version >= 5 ? 0 : 1;

    uint64_t addr = 0;
    uint64_t opIndex = 0;
    uint32_t file = fileInit;
    int64_t line = 1;
    const auto emitRow = [&]() {
        if (addr < lo || addr >= hi || file >= h.files.size() || line <= 0)
            return;
        if (h.files[file].empty()) return;
        DwarfLineRow row;
        row.addr = static_cast<uint32_t>(addr);
        row.file = h.files[file];
        row.line = static_cast<int32_t>(
            line > std::numeric_limits<int32_t>::max()
                ? std::numeric_limits<int32_t>::max()
                : line);
        rows.push_back(std::move(row));
    };
    const auto resetSeq = [&]() {
        addr = 0;
        opIndex = 0;
        file = fileInit;
        line = 1;
    };

    while (r.ok && r.pos < end) {
        const uint8_t op = r.u8();
        if (!r.ok) break;
        if (op == 0) {
            // Extended opcode: uleb length, sub-opcode, operands.
            const uint64_t len = r.uleb();
            // Subtraction form: `r.pos + len` can wrap for len near 2^64.
            if (!r.ok || len == 0 || len > end - r.pos) break;
            const size_t extEnd = r.pos + len;
            const uint8_t sub = r.u8();
            switch (sub) {
                case 1:  // end_sequence: emit the final row, reset state
                    emitRow();
                    resetSeq();
                    break;
                case 2: {  // set_address
                    if (r.pos + h.addrSize <= extEnd) {
                        uint64_t a = 0;
                        for (uint32_t i = 0; i < h.addrSize; ++i)
                            a |= static_cast<uint64_t>(r.u8()) << (8 * i);
                        if (r.ok) { addr = a; opIndex = 0; }
                    }
                    break;
                }
                case 4:  // set_discriminator (operand skipped via extEnd)
                    break;
                default:
                    break;  // define_file et al. — payload skipped below
            }
            r.pos = extEnd;
            continue;
        }
        if (op < h.opcodeBase) {
            // Standard opcodes: operand shapes are fixed per opcode, so
            // standard_opcode_lengths is not needed.
            switch (op) {
                case 1:  // copy
                    emitRow();
                    opIndex = 0;
                    break;
                case 2:  // advance_pc
                    addr += r.uleb() * h.minLen;
                    opIndex = 0;
                    break;
                case 3: {  // advance_line — SLEB deltas can overflow int64
                    const int64_t d = r.sleb();
                    if (d > 0) {
                        if (line > std::numeric_limits<int64_t>::max() - d)
                            line = std::numeric_limits<int64_t>::max();
                        else
                            line += d;
                    } else if (d < 0) {
                        if (line < std::numeric_limits<int64_t>::min() - d)
                            line = std::numeric_limits<int64_t>::min();
                        else
                            line += d;
                    }
                    break;
                }
                case 4:  // set_file
                    file = static_cast<uint32_t>(r.uleb());
                    break;
                case 5:  // set_column
                    r.uleb();
                    break;
                case 6:  // negate_stmt
                case 7:  // set_basic_block
                case 10: // set_prologue_end
                case 11: // set_epilogue_begin
                    break;
                case 8: {  // const_add_pc == special opcode 255
                    const uint64_t adjusted = 255 - h.opcodeBase;
                    const uint64_t adv = adjusted / h.lineRange;
                    addr += h.minLen *
                            ((opIndex + adv) / std::max<uint8_t>(h.maxOps, 1));
                    opIndex = (opIndex + adv) % std::max<uint8_t>(h.maxOps, 1);
                    break;
                }
                case 9: {  // fixed_advance_pc: u16 operand
                    if (r.pos + 2 <= end) {
                        const uint16_t a =
                            static_cast<uint16_t>(r.u8() |
                                                  (static_cast<uint16_t>(r.u8()) << 8));
                        if (r.ok) addr += a;
                    } else {
                        r.ok = false;
                    }
                    break;
                }
                case 12:  // set_isa
                    r.uleb();
                    break;
                default:
                    break;
            }
            continue;
        }
        // Special opcode: bundle advance + line advance + row.
        const uint64_t adjusted = op - h.opcodeBase;
        const uint64_t adv = adjusted / h.lineRange;
        addr += h.minLen * ((opIndex + adv) / std::max<uint8_t>(h.maxOps, 1));
        opIndex = (opIndex + adv) % std::max<uint8_t>(h.maxOps, 1);
        line += static_cast<int64_t>(h.lineBase) +
                static_cast<int64_t>(adjusted % h.lineRange);
        emitRow();
        opIndex = 0;
    }
    return rows;
}

// ---- .debug_names accelerator index (DWARF5 §6.1) ------------------------
//
// Only the final DWARF5 layout is supported (header version 5, dwarf32):
// the header carries unit *counts*, and every table offset is derived from
// them — the pre-standard draft layout with explicit
// hash_table_offset/name_table_offset/abbrev_table_offset/
// entry_pool_offset fields is rejected, as is dwarf64 (unit_length ==
// 0xffffffff) and any non-5 version, matching the rest of this parser.
//
// Layout after the header (offsets computed, all section-absolute):
//   CU offsets        comp_unit_count * offsetSize       (into .debug_info)
//   local TU offsets  local_type_unit_count * offsetSize
//   foreign TU sigs   foreign_type_unit_count * 8        (signatures only)
//   buckets           bucket_count * 4   (1-based name index, 0 = empty)
//   hashes            name_count * 4     (only when bucket_count > 0)
//   string offsets    name_count * offsetSize  (.debug_str offsets)
//   entry offsets     name_count * offsetSize  (relative to entry pool)
//   abbrev table      abbrev_table_size bytes
//   entry pool        ULEB abbrev code + attribute values per entry; code
//                     0 terminates a name's chain. Abbrev entries are
//                     (code, tag, (DW_IDX, form)*, (0,0)) — no has-children
//                     byte and no implicit_const payload, unlike
//                     .debug_abbrev.
//
// The bucket/hash arrays are a lookup accelerator only; this parser walks
// every name-table entry directly, so a corrupt hash table cannot hide
// names. Every read is bounds-checked against the index unit's unitEnd
// through Reader::limit; truncated tables yield partial results.

constexpr uint64_t kIdxCompileUnit = 0x01;  // DW_IDX_compile_unit
constexpr uint64_t kIdxTypeUnit = 0x02;     // DW_IDX_type_unit
constexpr uint64_t kIdxDieOffset = 0x03;    // DW_IDX_die_offset

constexpr size_t kMaxNamesIndexUnits = 64;
constexpr size_t kMaxNamesAbbrevs = size_t{1} << 16;
constexpr size_t kMaxNameEntries = size_t{1} << 20;  // entry-pool entries decoded
constexpr size_t kMaxNameChain = 4096;              // entries per name
constexpr size_t kMaxNameHits = 4096;               // hits kept per name
constexpr size_t kMaxNameTableNames = size_t{1} << 20;

struct NamesAbbrev {
    uint64_t tag = 0;
    std::vector<std::pair<uint64_t, uint64_t>> attrs;  // (DW_IDX_*, form)
};
using NamesAbbrevTable = std::unordered_map<uint64_t, NamesAbbrev>;

// Parses the .debug_names abbreviations table over [pos, end): ULEB code,
// ULEB tag, then (index, form) ULEB pairs terminated by (0,0). A code of
// 0 ends the table; truncation keeps whatever parsed (entries referencing
// missing codes simply fail later).
void parseNamesAbbrevs(std::span<const uint8_t> sec, size_t pos, size_t end,
                       NamesAbbrevTable& out) {
    Reader r{sec};
    r.pos = pos;
    r.limit = end;  // never bleed into the entry pool on a missing (0,0)
    size_t count = 0;
    while (r.ok && r.pos < end && count < kMaxNamesAbbrevs) {
        const uint64_t code = r.uleb();
        if (!r.ok || code == 0) break;
        NamesAbbrev a;
        a.tag = r.uleb();
        for (;;) {
            const uint64_t idx = r.uleb();
            const uint64_t form = r.uleb();
            if (!r.ok) return;
            if (idx == 0 && form == 0) break;
            a.attrs.emplace_back(idx, form);
        }
        out[code] = std::move(a);
        ++count;
    }
}

// Reads one .debug_names index-attribute value, consuming exactly the
// form's payload. `val` receives the little-endian payload for numeric
// and reference forms; string/block payloads are only consumed (val = 0)
// — the name index never needs their contents for DIE resolution.
// Returns false for forms the index cannot legally carry
// (DW_FORM_implicit_const has no abbrev payload here, DW_FORM_addr has no
// address-size context) or that are unrecognized; the caller then
// abandons that name's entry chain only.
bool readNamesForm(Reader& r, uint64_t form, uint64_t& val, int depth = 0) {
    val = 0;
    if (depth > 8) return false;  // DW_FORM_indirect chain cap (SKILL #75)
    switch (form) {
        case kFormData1: val = r.u8(); return r.ok;
        case kFormData2: val = r.u16(); return r.ok;
        case kFormData4: val = r.u32(); return r.ok;
        case kFormData8: val = r.u64(); return r.ok;
        case kFormUdata: val = r.uleb(); return r.ok;
        case kFormSdata: val = static_cast<uint64_t>(r.sleb()); return r.ok;
        case kFormFlag: val = r.u8(); return r.ok;
        case kFormFlagPresent: val = 1; return true;
        case kFormString: r.cstr(); return r.ok;
        case kFormBlock1: { const uint64_t n = r.u8(); r.skip(n); return r.ok; }
        case kFormBlock2: { const uint64_t n = r.u16(); r.skip(n); return r.ok; }
        case kFormBlock4: { const uint64_t n = r.u32(); r.skip(n); return r.ok; }
        case kFormBlock:
        case kFormExprloc: {
            const uint64_t n = r.uleb();
            r.skip(n);
            return r.ok;
        }
        case kFormData16: r.skip(16); return r.ok;
        // dwarf32 section offsets (4 bytes): strp/line_strp/sec_offset and
        // the split-DWARF sup variants.
        case kFormStrp:
        case kFormLineStrp:
        case kFormSecOffset:
        case kFormStrpSup:
        case kFormRefSup4:
        case kFormRefAddr:
            val = r.u32();
            return r.ok;
        case kFormRef1: val = r.u8(); return r.ok;
        case kFormRef2: val = r.u16(); return r.ok;
        case kFormRef4: val = r.u32(); return r.ok;
        case kFormRef8: val = r.u64(); return r.ok;
        case kFormRefSig8:
        case kFormRefSup8: r.skip(8); return r.ok;
        case kFormRefUdata: val = r.uleb(); return r.ok;
        case kFormStrx:
        case kFormAddrx:
        case kFormLoclistx:
        case kFormRnglistx: val = r.uleb(); return r.ok;
        case kFormStrx1:
        case kFormAddrx1: val = r.u8(); return r.ok;
        case kFormStrx2:
        case kFormAddrx2: val = r.u16(); return r.ok;
        case kFormStrx3:
        case kFormAddrx3:
            val = static_cast<uint64_t>(r.u8()) |
                  (static_cast<uint64_t>(r.u8()) << 8) |
                  (static_cast<uint64_t>(r.u8()) << 16);
            return r.ok;
        case kFormStrx4:
        case kFormAddrx4: val = r.u32(); return r.ok;
        case kFormIndirect: {
            const uint64_t realForm = r.uleb();
            if (!r.ok) return false;
            return readNamesForm(r, realForm, val, depth + 1);
        }
        default:
            return false;
    }
}

// Decodes every index unit in `sec` into info.nameIndex. `strSec` is
// .debug_str — the name-table string offsets index it. Section presence
// is reported through info.hasDebugNames (set by the caller); this
// function only fills the index.
void parseDebugNames(std::span<const uint8_t> sec,
                     std::span<const uint8_t> strSec, DwarfInfo& info,
                     uint64_t infoOffsetBias = 0) {
    size_t pos = 0;
    size_t entriesDecoded = 0;
    for (size_t unitIdx = 0;
         unitIdx < kMaxNamesIndexUnits && pos + 4 <= sec.size() &&
         entriesDecoded < kMaxNameEntries;
         ++unitIdx) {
        Reader r{sec};
        r.pos = pos;
        const uint32_t unitLength = r.u32();
        // unit_length == 0 or 0xffffffff (dwarf64): unsupported.
        if (!r.ok || unitLength == 0 || unitLength == 0xffffffffu ||
            unitLength > sec.size() - pos - 4)
            break;
        const size_t unitEnd = pos + 4 + unitLength;
        r.limit = unitEnd;
        pos = unitEnd;  // next index unit starts here regardless of outcome
        const uint16_t version = r.u16();
        // Sequential reads into locals only (SKILL #27).
        r.skip(2);  // padding
        const uint32_t cuCount = r.u32();
        const uint32_t tuLocal = r.u32();
        const uint32_t tuForeign = r.u32();
        const uint32_t bucketCount = r.u32();
        const uint32_t nameCount = r.u32();
        const uint32_t abbrevSize = r.u32();
        const uint32_t augSize = r.u32();
        if (!r.ok) continue;                 // truncated header
        if (version != 5) continue;          // pre-standard layouts rejected
        // augmentation_string_size is the unpadded length; the field
        // occupies align4(size) bytes (possibly a NUL terminator + pad).
        const uint64_t augBytes =
            (static_cast<uint64_t>(augSize) + 3) & ~uint64_t{3};
        if (!r.left(static_cast<size_t>(augBytes))) continue;
        r.pos += static_cast<size_t>(augBytes);

        // Derived table offsets (dwarf32: offsetSize = 4 everywhere).
        const uint64_t p = r.pos;
        const uint64_t cuBase = p;
        const uint64_t bucketsBase =
            cuBase + (static_cast<uint64_t>(cuCount) + tuLocal) * 4 +
            static_cast<uint64_t>(tuForeign) * 8;
        const uint64_t hashesBase =
            bucketsBase + static_cast<uint64_t>(bucketCount) * 4;
        const uint64_t strOffsBase =
            hashesBase +
            (bucketCount != 0 ? static_cast<uint64_t>(nameCount) * 4 : 0);
        const uint64_t entryOffsBase =
            strOffsBase + static_cast<uint64_t>(nameCount) * 4;
        const uint64_t abbrevBase =
            entryOffsBase + static_cast<uint64_t>(nameCount) * 4;
        const uint64_t entriesBase = abbrevBase + abbrevSize;
        // Monotonic layout: if the entry pool start fits the unit, every
        // declared table does too. Otherwise the unit is malformed —
        // skip it (partial earlier units keep their results).
        if (entriesBase > unitEnd) continue;

        // 4-byte little-endian read at an absolute section offset,
        // bounded by this unit. Returns 0 out of range (offset 0 is a
        // plausible .debug_info/CU-table value anyway).
        const auto readU32 = [&](uint64_t at) -> uint64_t {
            if (at > unitEnd || unitEnd - at < 4) return 0;
            Reader rr{sec};
            rr.pos = static_cast<size_t>(at);
            rr.limit = unitEnd;
            return rr.u32();
        };

        NamesAbbrevTable abbrevs;
        parseNamesAbbrevs(sec, static_cast<size_t>(abbrevBase),
                          static_cast<size_t>(entriesBase), abbrevs);

        const uint64_t nNames =
            std::min<uint64_t>(nameCount, kMaxNameTableNames);
        for (uint64_t i = 0; i < nNames &&
                            entriesDecoded < kMaxNameEntries;
             ++i) {
            const uint64_t strOff = readU32(strOffsBase + i * 4);
            const uint64_t entryRel = readU32(entryOffsBase + i * 4);
            if (strOff > 0xffffffffull) continue;
            const std::string name =
                strAt(strSec, static_cast<uint32_t>(strOff));
            if (name.empty()) continue;
            if (entryRel > static_cast<uint64_t>(unitEnd - entriesBase))
                continue;

            // Walk this name's entry-pool chain: each entry is a ULEB
            // abbrev code followed by its attribute values; code 0 ends
            // the chain. A malformed entry abandons only this name.
            std::vector<DwarfNameHit> hits;
            Reader er{sec};
            er.pos = static_cast<size_t>(entriesBase + entryRel);
            er.limit = unitEnd;
            for (int guard = 0;
                 er.ok && er.pos < unitEnd && guard < static_cast<int>(kMaxNameChain);
                 ++guard) {
                const uint64_t code = er.uleb();
                if (!er.ok || code == 0) break;
                const auto ait = abbrevs.find(code);
                if (ait == abbrevs.end()) break;
                uint64_t dieOff = ~uint64_t{0};
                bool dieAbsolute = false;
                uint64_t cuIdx = ~uint64_t{0};
                uint64_t tuIdx = ~uint64_t{0};
                bool bad = false;
                for (const auto& [idx, form] : ait->second.attrs) {
                    uint64_t v = 0;
                    if (!readNamesForm(er, form, v)) { bad = true; break; }
                    if (idx == kIdxDieOffset) {
                        dieOff = v;
                        // Section-absolute forms carry a .debug_info
                        // offset, not a unit-relative one.
                        dieAbsolute = form == kFormRefAddr ||
                                      form == kFormSecOffset;
                    } else if (idx == kIdxCompileUnit) {
                        cuIdx = v;
                    } else if (idx == kIdxTypeUnit) {
                        tuIdx = v;
                    }
                }
                if (bad || !er.ok) break;
                if (dieOff == ~uint64_t{0}) continue;
                ++entriesDecoded;
                // Resolve the owning unit. DW_IDX_type_unit indexes the
                // local-TU offsets first, then foreign-TU signatures —
                // only local TUs have .debug_info offsets (foreign ones
                // live in .dwo files we don't open). Without a TU
                // attribute, DW_IDX_compile_unit indexes the CU list;
                // when it is absent too, a single-CU index implicitly
                // refers to CU 0 (per-CU .debug_names convention).
                uint64_t unitByteOff = ~uint64_t{0};
                if (tuIdx != ~uint64_t{0}) {
                    if (tuIdx < tuLocal)
                        unitByteOff =
                            cuBase + (static_cast<uint64_t>(cuCount) + tuIdx) * 4;
                } else {
                    const uint64_t c =
                        cuIdx != ~uint64_t{0}
                            ? cuIdx
                            : (cuCount == 1 ? uint64_t{0} : ~uint64_t{0});
                    if (c != ~uint64_t{0} && c < cuCount)
                        unitByteOff = cuBase + c * 4;
                }
                if (unitByteOff == ~uint64_t{0}) continue;
                if (hits.size() >= kMaxNameHits) break;
                DwarfNameHit h;
                h.cuOffset = readU32(unitByteOff) + infoOffsetBias;
                h.dieOffset = dieOff;
                h.dieOffsetAbsolute = dieAbsolute;
                hits.push_back(h);
            }
            if (hits.empty()) continue;
            std::sort(hits.begin(), hits.end(),
                      [](const DwarfNameHit& a, const DwarfNameHit& b) {
                          return a.cuOffset != b.cuOffset
                                     ? a.cuOffset < b.cuOffset
                                     : a.dieOffset < b.dieOffset;
                      });
            hits.erase(std::unique(hits.begin(), hits.end(),
                                   [](const DwarfNameHit& a,
                                      const DwarfNameHit& b) {
                                       return a.cuOffset == b.cuOffset &&
                                              a.dieOffset == b.dieOffset &&
                                              a.dieOffsetAbsolute ==
                                                  b.dieOffsetAbsolute;
                                   }),
                       hits.end());
            auto& slot = info.nameIndex[name];
            slot.insert(slot.end(), hits.begin(), hits.end());
        }
    }
    // Cross-unit duplicates (same name+hit emitted by two index units)
    // collapse here; per-name vectors stay small.
    for (auto& [name, hits] : info.nameIndex) {
        (void)name;
        std::sort(hits.begin(), hits.end(),
                  [](const DwarfNameHit& a, const DwarfNameHit& b) {
                      return a.cuOffset != b.cuOffset
                                 ? a.cuOffset < b.cuOffset
                                 : a.dieOffset < b.dieOffset;
                  });
        hits.erase(std::unique(hits.begin(), hits.end(),
                               [](const DwarfNameHit& a, const DwarfNameHit& b) {
                                   return a.cuOffset == b.cuOffset &&
                                          a.dieOffset == b.dieOffset &&
                                          a.dieOffsetAbsolute ==
                                              b.dieOffsetAbsolute;
                               }),
                   hits.end());
    }
}

// ---- .debug_aranges ---------------------------------------------------------
//
// Section layout (version 2 since DWARF3 and still 2 in DWARF5): a series
// of length-prefixed contributions, each:
//   unit_length u32 | version u16 | debug_info_offset offset_size(4, dwarf32)
//   address_size u8 | segment_selector_size u8 | tuples...
// Each tuple is (address, length) — both address_size bytes — and an
// all-zero pair terminates the set. debug_info_offset points at the
// compile unit's header (its unit_length field) in .debug_info, matching
// the cu.infoOffset convention used for cuNames/funcDieAddrs keys.
// Malformed contributions are skipped by unit length; the section is an
// advisory index, so a bad unit never disturbs DIE parsing.
constexpr size_t kMaxArangeEntries = size_t{1} << 20;

void parseAranges(std::span<const uint8_t> sec, DwarfInfo& info,
                  uint64_t cuOffsetBias = 0) {
    if (sec.empty()) return;
    Reader r{sec};
    while (r.ok && r.pos + 4 <= r.d.size() &&
           info.aranges.size() < kMaxArangeEntries) {
        const size_t unitStart = r.pos;
        const uint32_t unitLength = r.u32();
        // unit_length == 0 is alignment padding between contributions
        // (producers pad to the tuple alignment with zero bytes); skip
        // the 4 length bytes and resync on the next contribution. A
        // dwarf64 length (0xffffffff) cannot be walked — stop.
        if (!r.ok) break;
        if (unitLength == 0) continue;
        if (unitLength == 0xffffffffu) break;
        const size_t unitEnd = unitStart + 4 + unitLength;
        if (unitEnd > r.d.size()) break;
        r.limit = unitEnd;
        const uint16_t version = r.u16();
        const uint32_t cuOff = r.u32();  // debug_info_offset (dwarf32 = 4B)
        const uint8_t addrSize = r.u8();
        r.u8();  // segment_selector_size (unused: entries carry no segment)
        if (!r.ok) break;
        if (version < 2 || version > 5 ||
            (addrSize != 2 && addrSize != 4 && addrSize != 8) ||
            unitEnd <= r.pos) {
            r.pos = unitEnd;
            r.limit = r.d.size();
            continue;
        }
        for (;;) {
            // A truncated final tuple fails the bounded read; the
            // contribution then ends without its terminator.
            const uint64_t begin = readRawAddr(r, addrSize);
            const uint64_t len = readRawAddr(r, addrSize);
            if (!r.ok || r.pos > unitEnd) {
                r.pos = unitEnd;
                r.ok = true;
                break;
            }
            if (begin == 0 && len == 0) break;  // set terminator
            // Zero-length entries carry no coverage; addr+len wrap or
            // empty-after-truncation ranges are dropped.
            if (len != 0 && len <= ~uint64_t{0} - begin &&
                info.aranges.size() < kMaxArangeEntries)
                info.aranges.push_back(
                    {begin, begin + len, cuOff + cuOffsetBias});
            if (r.pos >= unitEnd) break;
        }
        r.pos = unitEnd;
        r.limit = r.d.size();
        r.ok = true;
    }
    std::sort(info.aranges.begin(), info.aranges.end(),
              [](const DwarfArange& a, const DwarfArange& b) {
                  return a.begin < b.begin;
              });
}

// ---- .debug_cu_index / .debug_tu_index (DWARF package files) ---------------
//
// Layout (no initial-length field; little-endian, dwarf32 throughout):
//   version          u32 == 2 -> GNU DebugFission (DWARF4);
//                    else u16 == 5 + u16 padding -> DWARF5
//   section_count    u32   (columns: one per contributing .debug_*.dwo section)
//   unit_count       u32   (indexed units / rows in the offset+size tables)
//   slot_count       u32   (hash table slots; spec wants >= unit_count)
//   signatures       slot_count x u64   (0 = empty slot)
//   indices          slot_count x u32   (1-based row number; 0 = empty)
//   section_kinds    section_count x u32 (DW_SECT_* per column)
//   section_offsets  unit_count x section_count x u32
//   section_sizes    unit_count x section_count x u32
// Every read is bounds-checked with 64-bit math; any structural
// inconsistency rejects the whole index (ok stays false) rather than
// risking a misparse. Size caps keep hostile headers from forcing huge
// allocations (unit_count is already bounded by the remaining bytes via
// the table-size check, but a small crafted section could still claim
// millions of tiny rows).
constexpr uint32_t kMaxPkgUnits = 1u << 18;
constexpr uint32_t kMaxPkgSlots = 1u << 22;
constexpr uint32_t kMaxPkgColumns = 256;

DwarfPackageIndex parsePackageIndex(std::span<const uint8_t> sec,
                                    bool isTu) {
    DwarfPackageIndex out;
    out.isTu = isTu;
    if (sec.size() < 16) return out;
    Reader r{sec};
    uint32_t version = 0;
    const uint64_t v32 = r.u32();
    if (v32 == 2) {
        version = 2;
    } else {
        r.pos = 0;
        if (r.u16() != 5) return out;
        r.skip(2);  // padding
        version = 5;
    }
    const uint32_t sectionCount = r.u32();
    const uint32_t unitCount = r.u32();
    const uint32_t slotCount = r.u32();
    if (!r.ok || sectionCount == 0 || sectionCount > kMaxPkgColumns ||
        unitCount == 0 || unitCount > kMaxPkgUnits ||
        slotCount < unitCount || slotCount > kMaxPkgSlots)
        return out;
    // slot_count*12 + section_count*4 + unit_count*section_count*8 covers
    // signatures+indices+kinds+offsets+sizes; all products fit u64.
    const uint64_t need =
        static_cast<uint64_t>(slotCount) * 12 +
        static_cast<uint64_t>(sectionCount) * 4 +
        static_cast<uint64_t>(unitCount) * sectionCount * 8;
    if (need > sec.size() - r.pos) return out;

    std::vector<uint64_t> sigs(slotCount);
    std::vector<uint32_t> rows(slotCount);
    for (uint32_t i = 0; i < slotCount; ++i) sigs[i] = r.u64();
    for (uint32_t i = 0; i < slotCount; ++i) rows[i] = r.u32();
    if (!r.ok) return out;
    std::vector<uint32_t> kinds(sectionCount);
    for (uint32_t i = 0; i < sectionCount; ++i) kinds[i] = r.u32();
    if (!r.ok) return out;

    out.units.resize(unitCount);
    for (uint32_t u = 0; u < unitCount; ++u) {
        auto& secs = out.units[u].sections;
        secs.reserve(sectionCount);
        for (uint32_t c = 0; c < sectionCount; ++c) {
            DwarfPkgSectionRef ref;
            ref.section = kinds[c];
            ref.offset = r.u32();
            ref.size = 0;  // sizes table follows the offsets table
            secs.push_back(ref);
        }
    }
    // Rewind-free two-pass would need the sizes base; sizes start right
    // after unit_count*section_count offsets — r.pos already sits there.
    for (uint32_t u = 0; u < unitCount; ++u)
        for (uint32_t c = 0; c < sectionCount; ++c)
            out.units[u].sections[c].size = r.u32();
    if (!r.ok) return out;

    // Hash slots map signature -> 1-based row. Empty slots carry
    // sig == 0 && row == 0; a slot with exactly one of those set, a row
    // outside [1, unitCount], or two slots claiming the same row all
    // mark the index malformed.
    for (uint32_t i = 0; i < slotCount; ++i) {
        const uint64_t sig = sigs[i];
        const uint32_t row = rows[i];
        if (sig == 0 && row == 0) continue;
        if (row == 0 || row > unitCount || sig == 0) return DwarfPackageIndex{};
        DwarfPkgUnit& u = out.units[row - 1];
        if (u.signature != 0) return DwarfPackageIndex{};  // duplicate row
        u.signature = sig;
    }
    out.ok = true;
    out.version = version;
    out.unitCount = unitCount;
    return out;
}

// ---- type-unit pool (DW_FORM_ref_sig8 resolution) ---------------------------
//
// Pre-pass over one unit stream that walks ONLY type units into `pool`.
// It runs before any compile-unit harvest so ref_sig8 attributes resolve
// regardless of unit order: a CU may precede its type unit in the same
// stream, live in .debug_types (parsed after .debug_info), or sit in a
// .dwo stream parsed after the primary one. Non-type units are skipped
// by unit_length without a DIE walk; the main pass re-parses every unit
// (type units included) for the regular harvest, so this pass only
// fills the pool — it never touches DwarfInfo products. Header handling
// mirrors runUnits' exactly: same unit_type selection, same truncated-
// trailer and wrong-root-tag rejection.
void harvestTypeUnits(TypeUnitPool& pool,
                      std::span<const uint8_t> infoSec,
                      std::span<const uint8_t> abbrevSec,
                      std::span<const uint8_t> strSec,
                      std::span<const uint8_t> strOffsetsSec,
                      uint64_t infoBias, bool typeSection,
                      const std::unordered_map<std::string, DwarfTypedef>*
                          typedefs) {
    if (infoSec.empty() || abbrevSec.empty()) return;
    Reader r{infoSec};
    while (r.ok && r.pos + 4 <= r.d.size()) {
        const size_t unitStart = r.pos;
        const uint32_t unitLength = r.u32();
        if (!r.ok || unitLength == 0 || unitLength == 0xffffffffu) break;
        const size_t unitEnd = r.pos + unitLength;
        if (unitEnd > r.d.size()) break;
        r.limit = unitEnd;
        const uint16_t version = r.u16();
        if (!r.ok || version < 2 || version > 5) {
            r.pos = unitEnd;
            r.limit = r.d.size();
            continue;
        }
        uint8_t unitType = 0;
        uint32_t abbrevOff = 0;
        uint8_t addrSize = 4;
        if (version >= 5) {
            unitType = r.u8();
            addrSize = r.u8();
            abbrevOff = r.u32();
        } else {
            abbrevOff = r.u32();
            addrSize = r.u8();
        }
        if (!r.ok || unitEnd <= r.pos || addrSize < 1 || addrSize > 8) {
            r.pos = unitEnd;
            r.limit = r.d.size();
            r.ok = true;
            continue;
        }
        const bool isTypeUnit =
            version >= 5 ? (unitType == 2 || unitType == 6) : typeSection;
        if (!isTypeUnit) {
            r.pos = unitEnd;
            r.limit = r.d.size();
            r.ok = true;
            continue;
        }
        // Type-unit header trailer: 8-byte signature + type_offset
        // (offset_size bytes; dwarf64 is rejected above, so 4).
        const uint64_t sig = r.u64();
        const uint64_t typeDieOffset = r.u32();
        if (!r.ok) {
            r.pos = unitEnd;
            r.limit = r.d.size();
            r.ok = true;
            continue;
        }
        CuContext cu;
        cu.debugStr = strSec;
        cu.strOffsets = strOffsetsSec;
        cu.addrSize = addrSize;
        cu.offsetSize = 4;
        cu.version = version;
        cu.infoOffset = static_cast<uint64_t>(unitStart) + infoBias;
        cu.streamId = infoBias / kDwoInfoBias;
        cu.typedefs = typedefs;
        cu.isTypeUnit = true;
        cu.typeSignature = sig;
        cu.typeDieOffset = typeDieOffset;
        cu.typePool = &pool;
        AbbrevTable abbrevs;
        if (!parseAbbrevTable(abbrevSec, abbrevOff, abbrevs)) {
            r.pos = unitEnd;
            r.limit = r.d.size();
            r.ok = true;
            continue;
        }
        const bool walked =
            walkDies(r, unitStart, unitEnd, abbrevs, cu, 0xffffffffu, 0);
        r.pos = unitEnd;
        r.limit = r.d.size();
        r.ok = true;  // a malformed unit abandons only itself
        if (!walked || cu.dies.empty() ||
            cu.dies.front().tag != kTagTypeUnit)
            continue;
        // Same strx/addrx base recovery the main pass applies: strx*
        // attribute values inside the unit resolve lazily through
        // cu.strOffsetsBase once the unit DIE's DW_AT_str_offsets_base
        // is known (addrx forms in type DIEs are left raw — they never
        // feed type resolution).
        {
            const auto& cd = cu.dies.front();
            const auto sb = cd.attrs.find(kAttrStrOffsetsBase);
            if (sb != cd.attrs.end() && sb->second.kind == AttrKind::U64)
                cu.strOffsetsBase = sb->second.u;
        }
        // First signature wins on collision (see TypeUnitPool docs).
        if (pool.bySignature.count(sig) != 0) continue;
        const size_t idx = pool.units.size();
        pool.bySignature.emplace(sig, idx);
        pool.units.push_back(std::make_unique<CuContext>(std::move(cu)));
    }
}

}  // namespace

const DwarfPkgUnit* DwarfPackageIndex::find(uint64_t signature) const {
    if (!ok || signature == 0) return nullptr;
    for (const auto& u : units)
        if (u.signature == signature) return &u;
    return nullptr;
}

const DwarfPkgUnit* DwarfPackageIndex::findByInfoOffset(uint64_t off) const {
    if (!ok) return nullptr;
    for (const auto& u : units) {
        for (const auto& s : u.sections) {
            if (s.section != kSectInfo || s.size == 0) continue;
            if (off >= s.offset && off - s.offset < s.size) return &u;
        }
    }
    return nullptr;
}

DwarfInfo parseDwarfSections(std::span<const uint8_t> infoSec,
                             std::span<const uint8_t> abbrevSec,
                             std::span<const uint8_t> strSec,
                             std::span<const uint8_t> lineStrSec,
                             std::span<const uint8_t> lineSec,
                             std::span<const uint8_t> loclistsSec,
                             std::span<const uint8_t> addrSec,
                             std::span<const uint8_t> locSec,
                             std::span<const uint8_t> strOffsetsSec,
                             std::span<const uint8_t> rnglistsSec,
                             std::span<const uint8_t> namesSec,
                             std::span<const uint8_t> arangesSec,
                             std::span<const uint8_t> cuIndexSec,
                             std::span<const uint8_t> tuIndexSec,
                             DwarfDwoSections dwo,
                             std::span<const DwarfDwoSections> extraDwos,
                             std::span<const uint8_t> typesSec) {
    DwarfInfo info;
    // .debug_names presence is reported even when the DIE sections are
    // absent (the index alone cannot produce hits without .debug_info,
    // but hasDebugNames means "section supplied", not "index usable").
    // The .dwo-side names sections count too: in a pure .dwp they are the
    // only accelerator present.
    info.hasDebugNames = !namesSec.empty() || !dwo.names.empty();
    for (const auto& s : extraDwos)
        info.hasDebugNames = info.hasDebugNames || !s.names.empty();
    // Package indexes are advisory: parsed up front so skeleton dwo_id
    // signatures can be correlated after the unit streams run, and a
    // malformed index simply leaves ok == false.
    info.cuIndex = parsePackageIndex(cuIndexSec, false);
    info.tuIndex = parsePackageIndex(tuIndexSec, true);
    // A usable primary side needs .debug_abbrev plus at least one
    // unit-DIE section: .debug_info (DWARF5 compile/skeleton/split
    // units AND DW_UT_type/DW_UT_split_type units) or .debug_types
    // (DWARF4 type units — every unit there is a type unit).
    const bool havePrimary =
        !abbrevSec.empty() && (!infoSec.empty() || !typesSec.empty());
    // Every usable .dwo unit stream: the `dwo` argument (in-image or
    // caller-supplied second stream) first, then each extraDwos entry
    // (cross-file .dwo files). A stream needs both .debug_info and
    // .debug_abbrev — the same gate the single-stream haveDwo applied.
    struct DwoStream {
        DwarfDwoSections sec;
        uint64_t bias = 0;
    };
    std::vector<DwoStream> streams;
    const auto addStream = [&](const DwarfDwoSections& s) {
        // A stream needs .debug_abbrev plus at least one unit-DIE
        // section — .debug_info(.dwo) for DWARF5 (compile + type units
        // share it) or .debug_types for DWARF4 type units.
        if (s.abbrev.empty() || (s.info.empty() && s.types.empty()))
            return;
        // .debug_info-space keys bias per stream so the primary stream
        // (offsets as-is), the in-image/caller dwo stream, and every
        // file stream can never collide: stream i keys at
        // (i + (havePrimary ? 1 : 0)) << 40.
        const uint64_t bias =
            (havePrimary ? kDwoInfoBias : 0) +
            static_cast<uint64_t>(streams.size()) * kDwoInfoBias;
        streams.push_back({s, bias});
    };
    addStream(dwo);
    for (const auto& s : extraDwos) addStream(s);
    if (!havePrimary && streams.empty()) return info;

    // Cross-unit type resolution: harvest every type unit's DIE table
    // into a pool BEFORE any compile-unit signature/local resolution
    // runs, so DW_FORM_ref_sig8 attributes resolve no matter where the
    // referenced unit sits — later in the same stream, in .debug_types
    // (a separate stream parsed after .debug_info), or in a .dwo stream.
    // The main pass below re-walks every unit for the regular harvest;
    // this pre-pass only fills the pool.
    TypeUnitPool tuPool;
    if (havePrimary) {
        harvestTypeUnits(tuPool, infoSec, abbrevSec, strSec,
                         strOffsetsSec, 0, false, &info.types.typedefs);
        harvestTypeUnits(tuPool, typesSec, abbrevSec, strSec,
                         strOffsetsSec, 0, true, &info.types.typedefs);
    }
    for (const auto& st : streams) {
        harvestTypeUnits(tuPool, st.sec.info, st.sec.abbrev, st.sec.str,
                         st.sec.strOffsets, st.bias, false,
                         &info.types.typedefs);
        harvestTypeUnits(tuPool, st.sec.types, st.sec.abbrev, st.sec.str,
                         st.sec.strOffsets, st.bias, true,
                         &info.types.typedefs);
    }

    // Parses one .debug_info-style unit stream into `info`. The eleven
    // section spans mirror the primary arguments; `infoBias` is added to
    // every CU's infoOffset so two streams never share key namespaces.
    // Lambda parameter names deliberately shadow the outer ones so the
    // unit-walk body below is stream-agnostic verbatim.
    const auto runUnits = [&](std::span<const uint8_t> infoSec,
                              std::span<const uint8_t> abbrevSec,
                              std::span<const uint8_t> strSec,
                              std::span<const uint8_t> lineStrSec,
                              std::span<const uint8_t> lineSec,
                              std::span<const uint8_t> loclistsSec,
                              std::span<const uint8_t> addrSec,
                              std::span<const uint8_t> locSec,
                              std::span<const uint8_t> strOffsetsSec,
                              std::span<const uint8_t> rnglistsSec,
                              uint64_t infoBias,
                              bool typeSection = false) {
    Reader r{infoSec};
    while (r.ok && r.pos + 4 <= r.d.size()) {
        const size_t unitStart = r.pos;
        const uint32_t unitLength = r.u32();
        if (!r.ok || unitLength == 0 || unitLength == 0xffffffffu) break;  // dwarf64 unsupported
        const size_t unitEnd = r.pos + unitLength;
        if (unitEnd > r.d.size()) break;
        // Bound every read in this unit (header fields and DIE attributes)
        // to unitEnd so a malformed DIE cannot pull bytes from the next CU.
        r.limit = unitEnd;
        const uint16_t version = r.u16();
        if (!r.ok) break;
        // Only DWARF2-5 use the unit_length/version/(unit_type/)abbrev_offset/
        // addr_size header family this parser understands; anything else
        // (v1, future versions) is skipped by unit length.
        if (version < 2 || version > 5) {
            r.pos = unitEnd;
            r.limit = r.d.size();
            continue;
        }
        uint8_t unitType = 0;
        uint32_t abbrevOff = 0;
        uint8_t addrSize = 4;
        if (version >= 5) {
            unitType = r.u8();
            addrSize = r.u8();
            abbrevOff = r.u32();
        } else {
            abbrevOff = r.u32();
            addrSize = r.u8();
        }
        if (!r.ok || unitEnd <= r.pos) break;
        // DW_UT_compile = 1 shares the CU path with DW_UT_skeleton (4)
        // and DW_UT_split_compile (5): skeleton contributes dwo-name
        // references (its DIEs carry no addresses), split_compile is the
        // .dwo-side unit carrying the real code DIEs. DW_UT_type (2) and
        // DW_UT_split_type (6) are type units — same leading header plus
        // a type_signature/type_offset trailer; their DIEs feed only the
        // type tables (see the harvest branch below). In a .debug_types
        // stream (`typeSection`) every pre-v5 unit is a type unit — the
        // section itself is the marker, there is no unit_type field —
        // while v5 units still self-identify through unit_type.
        const bool isTypeUnit =
            version >= 5 ? (unitType == 2 || unitType == 6) : typeSection;
        if (version >= 5 && unitType != 1 && unitType != 2 &&
            unitType != 4 && unitType != 5 && unitType != 6) {
            r.pos = unitEnd;
            r.limit = r.d.size();
            continue;
        }
        // addr_size feeds every DW_FORM_addr read and the .debug_loc entry
        // widths; values outside [1,8] would fault the address math.
        if (addrSize < 1 || addrSize > 8) {
            r.pos = unitEnd;
            r.limit = r.d.size();
            continue;
        }
        // Type-unit header trailer (DWARF5 type units, and DWARF4
        // .debug_types units which share the same layout): the 8-byte
        // type_signature followed by type_offset (offset_size bytes —
        // 4 here since dwarf64 is rejected above).
        uint64_t typeSignature = 0;
        uint64_t typeDieOffset = 0;
        if (isTypeUnit) {
            typeSignature = r.u64();
            typeDieOffset = r.u32();
            if (!r.ok) {
                // Truncated trailer: abandon this unit only.
                r.pos = unitEnd;
                r.limit = r.d.size();
                r.ok = true;
                continue;
            }
        }
        CuContext cu;
        cu.debugStr = strSec;
        cu.lineStr = lineStrSec;
        cu.loclists = loclistsSec;
        cu.loc = locSec;
        cu.rnglists = rnglistsSec;
        cu.debugAddr = addrSec;
        cu.strOffsets = strOffsetsSec;
        cu.addrSize = addrSize;
        cu.offsetSize = 4;  // dwarf32 only
        cu.version = version;
        cu.infoOffset = static_cast<uint64_t>(unitStart) + infoBias;
        // infoBias is always a whole multiple of kDwoInfoBias (0 for the
        // primary stream, kDwoInfoBias<<i per .dwo stream), so the
        // quotient is the stream's namespace id for loc/rng lists.
        cu.streamId = infoBias / kDwoInfoBias;
        cu.typedefs = &info.types.typedefs;
        cu.typePool = &tuPool;
        cu.isTypeUnit = isTypeUnit;
        cu.typeSignature = typeSignature;
        cu.typeDieOffset = typeDieOffset;

        AbbrevTable abbrevs;
        if (!parseAbbrevTable(abbrevSec, abbrevOff, abbrevs)) {
            r.pos = unitEnd;
            r.limit = r.d.size();
            continue;
        }

        const bool walked = walkDies(r, unitStart, unitEnd, abbrevs, cu,
                                     0xffffffffu, 0);
        r.pos = unitEnd;
        r.limit = r.d.size();
        r.ok = true;  // a malformed CU abandons only itself, not later CUs
        if (!walked || cu.dies.empty()) continue;

        // DWARF5 indexed forms: DW_AT_str_offsets_base / DW_AT_addr_base
        // on the unit DIE locate this CU's .debug_str_offsets/.debug_addr
        // tables. Both point at the first entry (past the contribution
        // header) and may trail DIEs that already used strx/addrx forms,
        // so strx values resolve lazily in resolveStr and addrx indices
        // are patched here now that the base is known. This runs before
        // the line-table parse because DW_FORM_strx* in .debug_line file
        // entries indexes this same .debug_str_offsets contribution, and
        // before dwo-name resolution so strx forms work there too.
        {
            const auto& cd = cu.dies.front();
            const auto sb = cd.attrs.find(kAttrStrOffsetsBase);
            if (sb != cd.attrs.end() && sb->second.kind == AttrKind::U64)
                cu.strOffsetsBase = sb->second.u;
            const auto ab = cd.attrs.find(kAttrAddrBase);
            if (ab != cd.attrs.end() && ab->second.kind == AttrKind::U64)
                cu.addrBase = ab->second.u;
        }

        // Split DWARF: skeleton (DW_UT_skeleton) and .dwo
        // (DW_UT_split_compile) units name their .dwo file through
        // DW_AT_dwo_name / DW_AT_GNU_dwo_name on the unit DIE, and carry
        // the package signature in DW_AT_dwo_id / DW_AT_GNU_dwo_id —
        // the key .debug_cu_index/.debug_tu_index lookups use. Record
        // both before the tag gate so skeleton units still surface them.
        // Cross-file .dwo resolution (opening the named file, or a
        // sibling .dwp on disk — there is no path context here) is out
        // of scope; in-image .dwo sections are parsed as a second unit
        // stream by the caller, and signatures correlate through
        // DwarfInfo::dwoLinks.
        {
            std::string dn;
            uint64_t dsig = 0;
            std::string compDir;
            const auto cd = cu.dies.front().attrs.find(kAttrCompDir);
            if (cd != cu.dies.front().attrs.end())
                compDir = resolveStr(cu, cd->second);
            for (const uint64_t attr : {kAttrDwoName, kAttrGNUdwoName}) {
                const auto it = cu.dies.front().attrs.find(attr);
                if (it == cu.dies.front().attrs.end()) continue;
                const std::string v = resolveStr(cu, it->second);
                if (!v.empty() && dn.empty()) dn = v;
            }
            for (const uint64_t attr : {kAttrDwoId, kAttrGNUdwoId}) {
                const auto it = cu.dies.front().attrs.find(attr);
                if (it == cu.dies.front().attrs.end()) continue;
                if (it->second.kind == AttrKind::U64 && dsig == 0)
                    dsig = it->second.u;
            }
            if (!dn.empty() &&
                std::find(info.dwoNames.begin(), info.dwoNames.end(), dn) ==
                    info.dwoNames.end())
                info.dwoNames.push_back(dn);
            if (!dn.empty() || dsig != 0)
                info.dwoRefs.push_back(
                    {std::move(dn), dsig, std::move(compDir)});
        }

        // A well-formed unit's first DIE is its unit DIE — the
        // compile-unit DIE for CUs, DW_TAG_type_unit for type units.
        // Every base/stmt_list attribute below is read from it
        // unconditionally, so a crafted leading DIE of another tag
        // would misdirect all downstream resolution for the unit.
        const uint64_t wantTag =
            cu.isTypeUnit ? kTagTypeUnit : kTagCompileUnit;
        if (cu.dies.front().tag != wantTag)
            continue;

        // CU -> parse-stream back-pointer, keyed like cuNames (the
        // possibly infoBias-shifted .debug_info header offset) so every
        // CU — named or not — resolves to the stream whose
        // .debug_{loc,rng}lists section its DIE-referenced offsets
        // index. Recorded before the DIE harvest so even CUs whose
        // units produced no functions still map. Type units record here
        // too (same key space; they never reference loc/rng lists).
        info.cuStreamIds[cu.infoOffset] = cu.streamId;

        // Type units carry type DIEs only — no code, line program, or
        // loc/rng lists. Harvest the shared type tables (typedefs,
        // named aggregates, enums, the TypeFactory lattice) and record
        // the signature bookkeeping DW_FORM_ref_sig8 references resolve
        // through, then skip the compile-unit harvest entirely.
        if (cu.isTypeUnit) {
            DwarfTypeUnit tu;
            tu.signature = cu.typeSignature;
            tu.typeOffset = cu.typeDieOffset;
            tu.infoOffset = cu.infoOffset;
            tu.streamId = cu.streamId;
            const auto tnm = cu.dies.front().attrs.find(kAttrName);
            if (tnm != cu.dies.front().attrs.end())
                tu.name = resolveStr(cu, tnm->second);
            info.typeUnits.push_back(std::move(tu));
            collectCuTypedefs(info, cu);
            collectCuClasses(info, cu);
            buildCuTypes(info, cu);
            info.ok = true;
            continue;
        }

        // .debug_aranges maps code addresses back to this CU's header
        // offset; keep the CU DIE's DW_AT_name (primary source file) so
        // addr -> CU -> file attribution works even for functions whose
        // subprogram DIEs were never harvested.
        {
            const auto cn = cu.dies.front().attrs.find(kAttrName);
            if (cn != cu.dies.front().attrs.end()) {
                const std::string cuName = resolveStr(cu, cn->second);
                if (!cuName.empty())
                    info.cuNames[cu.infoOffset] = cuName;
            }
        }

        // The CU DIE's DW_AT_stmt_list offsets into .debug_line; its file
        // table resolves DW_AT_decl_file indices to source names.
        if (!lineSec.empty() && !cu.dies.empty()) {
            const auto sl = cu.dies.front().attrs.find(kAttrStmtList);
            if (sl != cu.dies.front().attrs.end() &&
                sl->second.kind == AttrKind::U64) {
                const LineStrCtx lctx{strSec, lineStrSec, strOffsetsSec,
                                      cu.strOffsetsBase, cu.offsetSize};
                const uint32_t loff = static_cast<uint32_t>(sl->second.u);
                cu.lineFiles = parseLineFiles(lineSec, loff, lctx,
                                              static_cast<uint8_t>(cu.addrSize));
                cu.lineRows = parseLineRows(lineSec, loff, lctx,
                                            static_cast<uint8_t>(cu.addrSize),
                                            0, 0xffffffffu);
                // Sorted once per CU so per-function lookups can
                // binary-search the [lowPc, highPc) window instead of
                // scanning every row (O(functions x rows) otherwise).
                std::sort(cu.lineRows.begin(), cu.lineRows.end(),
                          [](const DwarfLineRow& a, const DwarfLineRow& b) {
                              return a.addr < b.addr;
                          });
            }
        }
        if (cu.addrBase <= cu.debugAddr.size()) {
            const auto entries =
                cu.debugAddr.subspan(static_cast<size_t>(cu.addrBase));
            for (auto& d : cu.dies) {
                for (auto& [attrName, v] : d.attrs) {
                    (void)attrName;
                    if (v.kind == AttrKind::U64 &&
                        (v.form == kFormAddrx || v.form == kFormAddrx1 ||
                         v.form == kFormAddrx2 || v.form == kFormAddrx3 ||
                         v.form == kFormAddrx4))
                        v.u = addrTableAt(entries, v.u, cu.addrSize);
                }
            }
        }
        // DW_AT_loclists_base marks this CU's contribution inside
        // .debug_loclists (first offset-table entry); DW_FORM_loclistx
        // location attributes index that table. DW_FORM_sec_offset
        // locations are section-absolute and ignore the base.
        if (!loclistsSec.empty() && !cu.dies.empty()) {
            const auto lb = cu.dies.front().attrs.find(kAttrLoclistsBase);
            if (lb != cu.dies.front().attrs.end() &&
                lb->second.kind == AttrKind::U64)
                cu.loclistsBase = lb->second.u;
        }
        // DW_AT_rnglists_base is the .debug_rnglists counterpart for
        // DW_FORM_rnglistx DW_AT_ranges.
        if (!rnglistsSec.empty() && !cu.dies.empty()) {
            const auto rb = cu.dies.front().attrs.find(kAttrRnglistsBase);
            if (rb != cu.dies.front().attrs.end() &&
                rb->second.kind == AttrKind::U64)
                cu.rnglistsBase = rb->second.u;
        }

        // Expose the raw location/range lists on DwarfInfo: enumerate
        // each CU's .debug_{loc,rng}lists contribution through its offset
        // table so every list — not only DIE-referenced ones — is
        // decoded. offset_pair entries are relative to the CU's base
        // address (the CU DIE's DW_AT_low_pc, 0 when absent). .debug_loc
        // has no contribution framing; its lists are recorded as DIEs
        // reference them in collectLocSlots below.
        {
            uint64_t cuBaseAddr = 0;
            const auto& cd0 = cu.dies.front();
            const auto clo0 = cd0.attrs.find(kAttrLowPc);
            if (clo0 != cd0.attrs.end() &&
                clo0->second.kind == AttrKind::U64)
                cuBaseAddr = clo0->second.u;
            if (!loclistsSec.empty())
                recordListsContribution(info, loclistsSec, cu.loclistsBase,
                                        cu.offsetSize, true, addrSec,
                                        cuBaseAddr, cu.streamId);
            if (!rnglistsSec.empty())
                recordListsContribution(info, rnglistsSec, cu.rnglistsBase,
                                        cu.offsetSize, false, addrSec,
                                        cuBaseAddr, cu.streamId);
        }

        // Typedef aliases must be recorded before signature/local type
        // resolution: resolveType spells named typedefs by alias and
        // widthOfTypeName resolves those spellings through this table.
        collectCuTypedefs(info, cu);

        // Extract subprograms.
        for (const auto& d : cu.dies) {
            if (d.tag != kTagSubprogram) continue;
            // True inlined call-site instances carry call_file/call_line;
            // declaration-only DIEs carry no usable signature of their
            // own. DW_AT_specification does NOT disqualify: out-of-line
            // member-function definitions reference their in-class
            // declaration through it while keeping a concrete low_pc —
            // resolveOriginChain recovers the signature from the spec target.
            if (d.attrs.count(kAttrCallFile) || d.attrs.count(kAttrCallLine))
                continue;
            const auto lo = d.attrs.find(kAttrLowPc);
            uint64_t fnLo = 0;
            uint64_t rngEnd = 0;  // absolute end when bounds came from ranges
            bool haveLo = false;
            if (lo != d.attrs.end() && lo->second.kind == AttrKind::U64) {
                fnLo = lo->second.u;
                haveLo = true;
            } else {
                // No DW_AT_low_pc: a single contiguous DW_AT_ranges entry
                // still identifies the function's extent — DW_FORM_rnglistx
                // indexes the CU's .debug_rnglists offset table
                // (DW_AT_rnglists_base), DW_FORM_sec_offset is a
                // section-absolute offset. Disjoint multi-range functions
                // stay unsupported: DwarfFunc models one [lowPc, highPc)
                // window and gaps would misattribute addresses.
                const auto rg = d.attrs.find(kAttrRanges);
                if (rg != d.attrs.end()) {
                    const std::vector<RngEnt> rs =
                        resolveRanges(cu, rg->second, &info);
                    if (rs.size() == 1 && rs[0].end > rs[0].begin) {
                        fnLo = rs[0].begin;
                        rngEnd = rs[0].end;
                        haveLo = true;
                    }
                }
            }
            if (!haveLo) continue;
            // Concrete out-of-line copies of an abstract (inlined) function
            // and out-of-line member-function definitions inherit the
            // signature fields they lack from the abstract_origin /
            // specification chain. `chain` runs concrete instance first,
            // so the DIE's own declarations always win over the origin's.
            const std::vector<const Die*> chain =
                resolveOriginChain(cu, d.offset);
            if (chain.empty()) continue;
            const Die* sigDie = chain.back();
            // DW_AT_frame_base (concrete DIE, then signature DIE, then CU
            // DIE) governs breg-of-frame-base and loclist-form frame-base
            // resolution for every location collected below.
            const AttrVal* frameBase = findFrameBase(cu, d, sigDie);
            DwarfFunc f;
            // CU -> stream back-pointer: this DIE's loc/rng list offsets
            // resolve against cu.streamId's .debug_{loc,rng}lists section.
            f.streamId = cu.streamId;
            f.lowPc = static_cast<uint32_t>(fnLo);
            const auto hi = d.attrs.find(kAttrHighPc);
            if (hi != d.attrs.end() && hi->second.kind == AttrKind::U64) {
                // u64 math: offset-form high_pc added to a u32 lowPc could
                // wrap; an end <= lowPc or beyond 4 GiB silently drops all
                // loclist ranges and line rows for the function.
                const uint64_t endAddr =
                    hi->second.uIsAddrForm
                        ? hi->second.u
                        : static_cast<uint64_t>(f.lowPc) + hi->second.u;
                if (endAddr > f.lowPc && endAddr <= 0xffffffffull) {
                    f.hasHighPc = true;
                    f.highPc = static_cast<uint32_t>(endAddr);
                }
            } else if (rngEnd > f.lowPc && rngEnd <= 0xffffffffull) {
                // Ranges-derived bound: the entry's end is already absolute.
                f.hasHighPc = true;
                f.highPc = static_cast<uint32_t>(rngEnd);
            }
            // Return type: the first chain DIE (concrete instance first)
            // declaring DW_AT_type wins — a concrete declaration
            // overrides the abstract/specification target's. A
            // declared-but-unresolvable type leaves both flags clear (no
            // void mislabel); no chain DIE declaring a type means void.
            bool retDeclared = false;
            for (const Die* cd : chain) {
                const auto tt = cd->attrs.find(kAttrType);
                if (tt == cd->attrs.end()) continue;
                retDeclared = true;
                // DW_FORM_ref_sig8 return types resolve through the
                // type-unit pool.
                TypeTarget rt_tgt;
                if (attrTypeTarget(cu, tt->second, rt_tgt)) {
                    TypeVisitSet visiting;
                    const std::string rt = resolveType(
                        *rt_tgt.cu, rt_tgt.off, 0, visiting);
                    if (!rt.empty()) { f.hasRetType = true; f.retType = rt; }
                }
                break;
            }
            if (!retDeclared) f.returnsVoid = true;
            // Formal parameters: direct children, in declaration order, of
            // the first chain DIE declaring any — concrete definitions
            // keep their parameter list (and locations) on the definition
            // itself; the abstract/specification target supplies them
            // only when no closer DIE declares parameters. Parameter DIEs
            // that are themselves origin references resolve through
            // readParamDie's own chain walk.
            const Die* paramDie = paramSourceDie(cu, chain);
            bool complete = true;
            const auto cit =
                paramDie ? cu.children.find(paramDie->offset)
                         : cu.children.end();
            if (cit != cu.children.end()) {
                for (uint32_t ci : cit->second) {
                    const Die& pd = cu.dies[ci];
                    if (pd.tag == kTagUnspecifiedParameters) {
                        f.variadic = true;  // ...
                        continue;
                    }
                    if (pd.tag != kTagFormalParameter) continue;
                    DwarfParam prm;
                    if (!readParamDie(cu, pd, prm)) {
                        complete = false;
                        break;
                    }
                    // The parameter's home slot (spill slot at -O0) lets
                    // the emitter name `s0 - N` accesses after the param.
                    // Loclist entries contribute every fbreg offset found
                    // in the function's ranges; register locations are not
                    // used for params (a0-a7 already carry param names).
                    const auto ploc = pd.attrs.find(kAttrLocation);
                    const int pw =
                        widthOfTypeName(prm.type, cu.addrSize, cu.typedefs);
                    if (!prm.name.empty() && ploc != pd.attrs.end() &&
                        pw > 0) {
                        std::vector<LocCand> pc;
                        collectLocSlots(cu, ploc->second, f.lowPc,
                                        f.hasHighPc ? f.highPc : ~0ull,
                                        false, pc, frameBase, pw, &info);
                        for (const LocCand& c : pc) {
                            if (c.kind != 1) continue;
                            DwarfLocal lv;
                            lv.name = prm.name;
                            lv.fbreg = c.fbreg;
                            lv.type = prm.type;
                            lv.width = widthOfTypeName(prm.type, cu.addrSize,
                                                       cu.typedefs);
                            lv.isParam = true;
                            lv.paramIndex = static_cast<int>(f.params.size());
                            // For params structName/structMembers hold the
                            // pointee layout (`struct S *p` params); expose
                            // it uniformly under pointee* so pointer locals
                            // and param home slots share one merge path.
                            lv.pointeeName = prm.structName;
                            lv.pointeeMembers = prm.structMembers;
                            f.locals.push_back(std::move(lv));
                        }
                    }
                    f.params.push_back(std::move(prm));
                }
            }
            f.paramsComplete = complete;
            // Source location: decl_file/decl_line are filled per-field
            // from the first chain DIE (concrete instance first) carrying
            // each — concrete declarations win over the origin's.
            {
                const AttrVal* df = nullptr;
                const AttrVal* dl = nullptr;
                for (const Die* ld : chain) {
                    if (!df) {
                        const auto it = ld->attrs.find(kAttrDeclFile);
                        if (it != ld->attrs.end() && it->second.kind == AttrKind::U64)
                            df = &it->second;
                    }
                    if (!dl) {
                        const auto it = ld->attrs.find(kAttrDeclLine);
                        if (it != ld->attrs.end() && it->second.kind == AttrKind::U64)
                            dl = &it->second;
                    }
                }
                if (df && dl && df->u < cu.lineFiles.size() &&
                    !cu.lineFiles[df->u].empty()) {
                    f.srcFile = cu.lineFiles[df->u];
                    f.srcLine = static_cast<int>(dl->u);
                }
            }
            // Local variables: DW_TAG_variable DIEs in the concrete body's
            // subtree (and the abstract signature DIE's, for out-of-line
            // copies whose declarations live there). Scalar/pointer types
            // with fbreg or whole-function register locations qualify;
            // aggregates keep their fbreg member layout. Loclists
            // (DW_FORM_sec_offset/DW_FORM_loclistx into .debug_loclists)
            // contribute every
            // fbreg offset and >=90%-coverage register slots found in the
            // function's PC ranges.
            {
                std::vector<uint32_t> varDies;
                for (const Die* cd : chain)
                    collectLocalDies(cu, cd->offset, varDies, 0);
                std::unordered_set<std::string> seen;
                for (const DwarfLocal& pl : f.locals)
                    seen.insert(pl.name + (pl.reg >= 0 && !pl.isParam
                                               ? "@r" + std::to_string(pl.reg)
                                               : "@f" + std::to_string(pl.fbreg)));
                const uint64_t fnEnd = f.hasHighPc ? f.highPc : ~0ull;
                for (uint32_t vi : varDies) {
                    const Die& vd = cu.dies[vi];
                    if (vd.attrs.count(kAttrArtificial)) continue;
                    const auto nm = vd.attrs.find(kAttrName);
                    const auto loc = vd.attrs.find(kAttrLocation);
                    const auto tp = vd.attrs.find(kAttrType);
                    if (nm == vd.attrs.end() || loc == vd.attrs.end() ||
                        tp == vd.attrs.end())
                        continue;
                    DwarfLocal base;
                    base.name = resolveStr(cu, nm->second);
                    if (base.name.empty()) continue;
                    // Local type refs may be CU-local or cross-unit
                    // (ref_sig8); everything below runs against the
                    // resolved target's own unit context.
                    TypeTarget tgt;
                    if (!attrTypeTarget(cu, tp->second, tgt)) continue;
                    TypeVisitSet visiting;
                    base.type = resolveType(*tgt.cu, tgt.off, 0, visiting);
                    base.width = typeWidthBytes(*tgt.cu, tgt.off);
                    if (base.type.empty()) continue;
                    if (base.width <= 0) {
                        // By-value aggregate local: keep the member layout
                        // so `s0 - (base - off)` accesses print `v.member`.
                        visiting.clear();
                        const CuDie ad =
                            peelQualifiers(*tgt.cu, tgt.off, 0, visiting);
                        if (!ad.d ||
                            (ad.d->tag != kTagStructureType &&
                             ad.d->tag != kTagUnionType &&
                             ad.d->tag != kTagClassType))
                            continue;
                        // Named or anonymous aggregates both qualify;
                        // anonymous ones get a synthetic layout tag.
                        base.structName =
                            aggregateLayoutName(*ad.cu, *ad.d);
                        collectAggregateMembers(*ad.cu, *ad.d,
                                                base.structMembers);
                        if (base.structMembers.empty()) {
                            base.structName.clear();
                            continue;
                        }
                        const auto bs = ad.d->attrs.find(kAttrByteSize);
                        if (bs != ad.d->attrs.end() &&
                            bs->second.kind == AttrKind::U64)
                            base.structSize = static_cast<int>(bs->second.u);
                        base.type = "struct " + base.structName;
                        base.width = base.structSize;
                    } else {
                        // Pointer-to-aggregate local (`struct S *p`): keep
                        // the pointee's member layout so accesses through
                        // the slot's loaded value print `p->member`.
                        // resolveType already spelled the pointer type
                        // canonically (`int32_t *`), so the aggregate
                        // identity survives only on the DIE.
                        const CuDie pd = structPointee(*tgt.cu, tgt.off);
                        if (pd.d) {
                            collectAggregateMembers(*pd.cu, *pd.d,
                                                    base.pointeeMembers);
                            if (!base.pointeeMembers.empty())
                                base.pointeeName =
                                    aggregateLayoutName(*pd.cu, *pd.d);
                        }
                    }
                    std::vector<LocCand> cands;
                    collectLocSlots(cu, loc->second, f.lowPc, fnEnd,
                                    wholeFunctionScope(cu, vd.offset), cands,
                                    frameBase, base.width, &info);
                    for (const LocCand& c : cands) {
                        if (c.kind == 2 && !base.structName.empty())
                            continue;  // registers can't carry aggregates
                        DwarfLocal lv = base;
                        const std::string key =
                            c.kind == 1
                                ? lv.name + "@f" + std::to_string(c.fbreg)
                                : lv.name + "@r" + std::to_string(c.reg);
                        if (!seen.insert(key).second) continue;
                        if (c.kind == 1) {
                            lv.fbreg = c.fbreg;
                        } else {
                            lv.reg = c.reg;
                        }
                        f.locals.push_back(std::move(lv));
                    }
                }
            }
            // Line-program rows overlapping this function's address range
            // become per-block source comments in the emitter. cu.lineRows
            // is address-sorted, so binary-search the window.
            if (f.hasHighPc && !cu.lineRows.empty()) {
                const auto rowLo = std::lower_bound(
                    cu.lineRows.begin(), cu.lineRows.end(), f.lowPc,
                    [](const DwarfLineRow& r, Addr a) {
                        return r.addr < a;
                    });
                const auto rowHi = std::lower_bound(
                    rowLo, cu.lineRows.end(), f.highPc,
                    [](const DwarfLineRow& r, Addr a) {
                        return r.addr < a;
                    });
                f.lines.assign(rowLo, rowHi);
            }
            // Tie the DIE's section-absolute .debug_info offset to this
            // function's entry address so .debug_names hits can be
            // resolved back to it (DwarfInfo::funcNames). Every DIE in
            // the origin chain is keyed too: producers index the name on
            // the abstract/specification declaration DIE, which has no
            // low_pc of its own, while funcNames attaches to the
            // concrete instance's entry address. When several concrete
            // copies share one abstract DIE the first harvested wins —
            // funcNames candidates are advisory spellings, not identity.
            for (const Die* cd : chain)
                info.funcDieAddrs.try_emplace(cu.infoOffset + cd->offset,
                                              f.lowPc);
            info.funcs[f.lowPc] = std::move(f);
        }

        // DW_TAG_inlined_subroutine instances: recover each inlined call
        // site's address span plus the callee signature resolved through
        // its abstract_origin/specification chain. These DIEs are distinct
        // from concrete out-of-line subprogram copies (which keep the
        // subprogram tag and carry call_file/call_line ONLY when they are
        // true inline instances — handled above), so no subprogram/signature
        // confusion arises here.
        for (const auto& d : cu.dies) {
            if (d.tag != kTagInlinedSubroutine) continue;
            DwarfInlineSite s;
            s.streamId = cu.streamId;
            const auto lo = d.attrs.find(kAttrLowPc);
            if (lo != d.attrs.end() && lo->second.kind == AttrKind::U64)
                s.lowPc = static_cast<Addr>(lo->second.u);
            const auto hi = d.attrs.find(kAttrHighPc);
            if (hi != d.attrs.end() && hi->second.kind == AttrKind::U64) {
                const uint64_t endAddr =
                    hi->second.uIsAddrForm
                        ? hi->second.u
                        : static_cast<uint64_t>(s.lowPc) + hi->second.u;
                if (endAddr > s.lowPc && endAddr <= 0xffffffffull) {
                    s.hasHighPc = true;
                    s.highPc = static_cast<Addr>(endAddr);
                }
            }
            const auto rg = d.attrs.find(kAttrRanges);
            if (rg != d.attrs.end()) {
                for (const RngEnt& e :
                     resolveRanges(cu, rg->second, &info)) {
                    // Keep only wholly in-range, non-empty, u32-sized spans;
                    // cap the count so a hostile rnglist cannot balloon the
                    // record (real inline sites have a handful of ranges).
                    if (e.end <= e.begin || e.end > 0xffffffffull ||
                        s.ranges.size() >= 1024)
                        continue;
                    s.ranges.push_back({static_cast<Addr>(e.begin),
                                        static_cast<Addr>(e.end)});
                }
            }
            // A site needs at least one usable span to be annotatable.
            if ((!s.hasHighPc || s.highPc <= s.lowPc) && s.ranges.empty())
                continue;

            // Signature chain: walk abstract_origin/specification refs from
            // the instance outward (bounded, cycle-safe). The FIRST DIE
            // providing each field wins for name/decl location (nearest
            // the instance is most specific); the first chain DIE
            // declaring parameters supplies the parameter list, same
            // fill-missing rule as concrete subprogram copies.
            const std::vector<const Die*> chain =
                resolveOriginChain(cu, d.offset);
            const Die* sigDie = chain.empty() ? nullptr : chain.back();
            if (sigDie && sigDie->offset != d.offset) {
                for (const Die* cd2 : chain) {
                    if (s.name.empty()) {
                        const auto nm = cd2->attrs.find(kAttrName);
                        if (nm != cd2->attrs.end())
                            s.name = resolveStr(cu, nm->second);
                    }
                    const auto tt = cd2->attrs.find(kAttrType);
                    if (!s.hasRetType && tt != cd2->attrs.end()) {
                        TypeTarget rt_tgt;
                        if (attrTypeTarget(cu, tt->second, rt_tgt)) {
                            TypeVisitSet visiting;
                            const std::string rt = resolveType(
                                *rt_tgt.cu, rt_tgt.off, 0, visiting);
                            if (!rt.empty()) {
                                s.hasRetType = true;
                                s.retType = rt;
                            }
                        }
                    }
                    if (s.declFile.empty()) {
                        const auto df = cd2->attrs.find(kAttrDeclFile);
                        const auto dl = cd2->attrs.find(kAttrDeclLine);
                        if (df != cd2->attrs.end() &&
                            df->second.kind == AttrKind::U64 &&
                            dl != cd2->attrs.end() &&
                            dl->second.kind == AttrKind::U64 &&
                            df->second.u < cu.lineFiles.size() &&
                            !cu.lineFiles[df->second.u].empty()) {
                            s.declFile = cu.lineFiles[df->second.u];
                            s.declLine = static_cast<int>(dl->second.u);
                        }
                    }
                }
                if (sigDie && !s.hasRetType) {
                    const auto tt = sigDie->attrs.find(kAttrType);
                    if (tt == sigDie->attrs.end()) s.returnsVoid = true;
                }
                // Parameters: formal_parameter children of the first
                // chain DIE declaring any (the instance's own stubs
                // resolve their name/type through readParamDie's origin
                // walk), same fill-missing rule as subprograms.
                bool complete = true;
                const Die* psd = paramSourceDie(cu, chain);
                const auto pcit =
                    psd ? cu.children.find(psd->offset)
                        : cu.children.end();
                if (pcit != cu.children.end()) {
                    for (uint32_t ci : pcit->second) {
                        const Die& pd = cu.dies[ci];
                        if (pd.tag == kTagUnspecifiedParameters) {
                            s.variadic = true;
                            continue;
                        }
                        if (pd.tag != kTagFormalParameter) continue;
                        DwarfParam prm;
                        if (!readParamDie(cu, pd, prm)) {
                            complete = false;
                            break;
                        }
                        s.params.push_back(std::move(prm));
                    }
                }
                s.paramsComplete = complete;
            }
            // Call-site location lives on the instance DIE itself.
            const auto cf = d.attrs.find(kAttrCallFile);
            if (cf != d.attrs.end() && cf->second.kind == AttrKind::U64 &&
                cf->second.u < cu.lineFiles.size())
                s.callFile = cu.lineFiles[cf->second.u];
            s.callLine = static_cast<int>(attrU64(d, kAttrCallLine));
            // Enclosing subprogram = nearest subprogram ancestor.
            uint32_t p = d.parent;
            for (int depth = 0; depth < 64 && p != 0xffffffffu;
                 ++depth) {
                const Die* pd = dieAt(cu, p);
                if (!pd) break;
                if (pd->tag == kTagSubprogram) {
                    s.callerLowPc =
                        static_cast<Addr>(attrU64(*pd, kAttrLowPc));
                    break;
                }
                if (!pd->hasParent) break;
                p = pd->parent;
            }
            info.inlineSites.push_back(std::move(s));
        }

        // Named aggregate DIEs -> DwarfClassInfo records (shared with
        // the type-unit path above via collectCuClasses).
        collectCuClasses(info, cu);

        // TypeFactory lattice over this CU's aggregate DIEs (must run
        // while `cu` is alive — DIE offsets are CU-relative).
        buildCuTypes(info, cu);

        // Accumulate this CU's line rows into the flat cross-CU table
        // (sorted once after the unit loop).
        info.lineRows.insert(info.lineRows.end(), cu.lineRows.begin(),
                             cu.lineRows.end());
        info.ok = true;
    }
    };

    if (havePrimary) {
        runUnits(infoSec, abbrevSec, strSec, lineStrSec, lineSec,
                 loclistsSec, addrSec, locSec, strOffsetsSec, rnglistsSec,
                 0);
        // DWARF4 .debug_types: a parallel unit stream in which every
        // pre-v5 unit is a type unit (typeSection selects that header
        // variant; DWARF5 type units already arrive inside infoSec via
        // DW_UT_type/DW_UT_split_type and need no separate stream).
        runUnits(typesSec, abbrevSec, strSec, lineStrSec, lineSec,
                 loclistsSec, addrSec, locSec, strOffsetsSec, rnglistsSec,
                 0, true);
    }
    // Split-DWARF second streams: .debug_*.dwo sections (in-image or
    // caller-supplied) plus cross-file .dwo files carry the real code
    // DIEs skeleton units point at. Every self-delimiting unit in each
    // supplied info section parses — the package index is advisory and
    // does not gate which contributions are read (it correlates them via
    // dwoLinks below). Each stream uses its own section set throughout:
    // .debug_abbrev.dwo/.debug_str.dwo offsets are meaningless against
    // the primary tables, and likewise across files.
    for (const auto& st : streams) {
        runUnits(st.sec.info, st.sec.abbrev, st.sec.str, st.sec.lineStr,
                 st.sec.line, st.sec.loclists, st.sec.addr, st.sec.loc,
                 st.sec.strOffsets, st.sec.rnglists, st.bias);
        // .debug_types inside a .dwo file: DWARF4 split type units.
        // (DWARF5 type units live in .debug_info(.dwo) itself.)
        runUnits(st.sec.types, st.sec.abbrev, st.sec.str, st.sec.lineStr,
                 st.sec.line, st.sec.loclists, st.sec.addr, st.sec.loc,
                 st.sec.strOffsets, st.sec.rnglists, st.bias, true);
    }
    std::sort(info.inlineSites.begin(), info.inlineSites.end(),
              [](const DwarfInlineSite& a, const DwarfInlineSite& b) {
                  return a.lowPc != b.lowPc ? a.lowPc < b.lowPc
                                            : a.highPc < b.highPc;
              });
    std::sort(info.lineRows.begin(), info.lineRows.end(),
              [](const DwarfLineRow& a, const DwarfLineRow& b) {
                  return a.addr < b.addr;
              });
    // The name index is independent of the CU walk — decode it last so
    // a malformed index can never disturb the DIE harvest above. Each
    // .dwo-side accelerator decodes against its own stream's string
    // section and gets that stream's infoOffset bias so hits resolve
    // against the biased funcDieAddrs keys.
    if (!namesSec.empty()) parseDebugNames(namesSec, strSec, info, 0);
    for (const auto& st : streams)
        if (!st.sec.names.empty())
            parseDebugNames(st.sec.names, st.sec.str, info, st.bias);
    // .debug_aranges is likewise independent of the CU walk; decode it
    // last for the same reason — a malformed section can never disturb
    // the DIE harvest above. (Requires the DIE sections: the early
    // return above skips it when infoSec/abbrevSec are absent, which is
    // fine — aranges without .debug_info has no CU names to resolve.)
    if (!arangesSec.empty()) parseAranges(arangesSec, info, 0);
    for (const auto& st : streams)
        if (!st.sec.aranges.empty())
            parseAranges(st.sec.aranges, info, st.bias);
    // Resolve index hits back to harvested subprograms: each name-table
    // spelling that lands on a funcDieAddrs DIE contributes a candidate
    // name for that function's entry address. Declaration/abstract DIEs
    // and non-subprogram tags simply miss the map; hits whose DIE was
    // skipped by the harvest (no low_pc, inlined call-site copies)
    // likewise produce no name — the advisory index can only fill gaps.
    if (!info.nameIndex.empty() && !info.funcDieAddrs.empty()) {
        for (const auto& [name, hits] : info.nameIndex) {
            for (const DwarfNameHit& h : hits) {
                const uint64_t dieKey = h.dieOffsetAbsolute
                                            ? h.dieOffset
                                            : h.cuOffset + h.dieOffset;
                const auto it = info.funcDieAddrs.find(dieKey);
                if (it == info.funcDieAddrs.end()) continue;
                auto& cands = info.funcNames[it->second];
                if (std::find(cands.begin(), cands.end(), name) ==
                    cands.end())
                    cands.push_back(name);
            }
        }
        for (auto& [addr, cands] : info.funcNames)
            std::sort(cands.begin(), cands.end());
    }
    // Deterministic ordering for the exposed list tables (CUs append in
    // .debug_info order; offsets within a contribution are ascending).
    std::sort(info.locLists.begin(), info.locLists.end(),
              [](const DwarfLocList& a, const DwarfLocList& b) {
                  return a.stream != b.stream ? a.stream < b.stream
                                              : a.offset < b.offset;
              });
    std::sort(info.rngLists.begin(), info.rngLists.end(),
              [](const DwarfRangeList& a, const DwarfRangeList& b) {
                  return a.stream != b.stream ? a.stream < b.stream
                                              : a.offset < b.offset;
              });
    // Correlate skeleton dwo_id signatures with the package index: each
    // ref whose signature names a cu_index row yields the contribution
    // window inside .debug_info.dwo. Signatures absent from the index —
    // or a missing/malformed index — simply produce no link; the .dwo
    // stream itself was already parsed unconditionally above.
    if (info.cuIndex.ok) {
        for (const auto& ref : info.dwoRefs) {
            if (ref.signature == 0) continue;
            const DwarfPkgUnit* u = info.cuIndex.find(ref.signature);
            if (!u) continue;
            // The INFO column (DW_SECT_INFO == 1) carries the
            // .debug_info.dwo window; producers numbering columns
            // differently still get their first column as fallback.
            const DwarfPkgSectionRef* infoRef = nullptr;
            for (const auto& s : u->sections) {
                if (s.section == kSectInfo) {
                    infoRef = &s;
                    break;
                }
            }
            if (!infoRef && !u->sections.empty())
                infoRef = &u->sections.front();
            if (!infoRef) continue;
            info.dwoLinks.push_back(
                {ref.name, ref.signature,
                 static_cast<uint64_t>(infoRef->offset),
                 static_cast<uint64_t>(infoRef->size)});
        }
    }
    return info;
}

// DwarfInlineSite span helpers (declared in dwarf.hpp).
std::vector<Addr> DwarfInlineSite::entries() const {
    std::vector<Addr> out;
    out.push_back(lowPc);  // 0 is harmless: no emitted block starts there
    for (const auto& r : ranges) out.push_back(r.first);
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

bool DwarfInlineSite::contains(Addr addr) const {
    if (hasHighPc && addr >= lowPc && addr < highPc) return true;
    for (const auto& r : ranges)
        if (addr >= r.first && addr < r.second) return true;
    return false;
}

const DwarfLineRow* DwarfInfo::lineForAddr(Addr addr) const {
    // Rows are address-sorted; find the last row at or before addr.
    const auto it = std::upper_bound(
        lineRows.begin(), lineRows.end(), addr,
        [](Addr a, const DwarfLineRow& r) { return a < r.addr; });
    if (it == lineRows.begin()) return nullptr;
    return &*(it - 1);
}

std::vector<DwarfLineRow> DwarfInfo::linesForRange(Addr lo, Addr hi) const {
    std::vector<DwarfLineRow> out;
    const auto first = std::lower_bound(
        lineRows.begin(), lineRows.end(), lo,
        [](const DwarfLineRow& r, Addr a) { return r.addr < a; });
    const auto last = std::lower_bound(
        first, lineRows.end(), hi,
        [](const DwarfLineRow& r, Addr a) { return r.addr < a; });
    out.assign(first, last);
    return out;
}

const DwarfArange* DwarfInfo::arangeForAddr(Addr addr) const {
    if (aranges.empty()) return nullptr;
    // aranges are sorted by begin. The candidate is the last range with
    // begin <= addr; producers do not emit overlapping ranges, but scan
    // a bounded window backwards so a straddling earlier range still
    // resolves.
    const auto it = std::upper_bound(
        aranges.begin(), aranges.end(), addr,
        [](Addr a, const DwarfArange& r) { return a < r.begin; });
    size_t scanned = 0;
    for (auto jt = it; jt != aranges.begin() && scanned < 256;) {
        --jt;
        ++scanned;
        if (addr >= jt->begin && addr < jt->end) return &*jt;
    }
    return nullptr;
}

const std::string* DwarfInfo::cuNameForAddr(Addr addr) const {
    const DwarfArange* r = arangeForAddr(addr);
    if (!r) return nullptr;
    const auto it = cuNames.find(r->cuOffset);
    return it == cuNames.end() ? nullptr : &it->second;
}

const uint64_t* DwarfInfo::streamIdForCu(uint64_t infoOffset) const {
    const auto it = cuStreamIds.find(infoOffset);
    return it == cuStreamIds.end() ? nullptr : &it->second;
}

const DwarfLocList* DwarfInfo::locListAt(uint64_t offset,
                                         uint64_t stream) const {
    for (const DwarfLocList& l : locLists)
        if (l.offset == offset && l.stream == stream) return &l;
    return nullptr;
}

const DwarfRangeList* DwarfInfo::rngListAt(uint64_t offset,
                                           uint64_t stream) const {
    for (const DwarfRangeList& l : rngLists)
        if (l.offset == offset && l.stream == stream) return &l;
    return nullptr;
}

std::vector<DwarfNameHit> DwarfInfo::lookupName(const std::string& name) const {
    const auto it = nameIndex.find(name);
    return it == nameIndex.end() ? std::vector<DwarfNameHit>{} : it->second;
}

std::vector<DwarfNameHit> DwarfInfo::lookupLinkageName(
    const std::string& name) const {
    // The index stores linkage and index spellings as separate,
    // unmarked keys — a linkage-spelling query is the same exact match.
    return lookupName(name);
}

namespace {

// Decodes one location-expression bytecode stream into a "; "-separated
// DW_OP_* listing. `depth` bounds entry_value recursion (a crafted
// self-referential nesting is impossible — operands are length-prefixed
// byte spans — but the cap keeps the output bounded regardless).
std::string locExprString(std::span<const uint8_t> expr, int addrSize,
                          int offsetSize, int depth) {
    std::string out;
    if (expr.empty() || depth > 4) return out;
    Reader r{expr};
    auto emit = [&](const std::string& s) {
        if (!out.empty()) out += "; ";
        out += s;
    };
    auto hex = [](uint64_t v) {
        char b[17];
        std::snprintf(b, sizeof b, "0x%llx",
                      static_cast<unsigned long long>(v));
        return std::string(b);
    };
    auto emitOp = [&](const std::string& name, const std::string& arg = {}) {
        emit(arg.empty() ? std::string(name)
                         : std::string(name) + " " + arg);
    };
    while (r.ok && r.pos < r.d.size()) {
        const uint8_t op = r.u8();
        if (!r.ok) break;
        // Register/literal families: fixed mnemonic + number, no operands.
        if (op >= 0x30 && op <= 0x4f) {  // DW_OP_lit0-31
            emit("DW_OP_lit" + std::to_string(op - 0x30));
            continue;
        }
        if (op >= 0x50 && op <= 0x6f) {  // DW_OP_reg0-31
            emit("DW_OP_reg" + std::to_string(op - 0x50));
            continue;
        }
        if (op >= 0x70 && op <= 0x8f) {  // DW_OP_breg0-31 + sleb
            const int64_t off = r.sleb();
            if (r.ok)
                emitOp("DW_OP_breg" + std::to_string(op - 0x70),
                       std::to_string(off));
            continue;
        }
        switch (op) {
            // No-operand ops: emit the mnemonic and move on.
            case 0x06: emit("DW_OP_deref"); continue;
            case 0x12: emit("DW_OP_dup"); continue;
            case 0x13: emit("DW_OP_drop"); continue;
            case 0x14: emit("DW_OP_over"); continue;
            case 0x16: emit("DW_OP_swap"); continue;
            case 0x17: emit("DW_OP_rot"); continue;
            case 0x18: emit("DW_OP_xderef"); continue;
            case 0x19: emit("DW_OP_abs"); continue;
            case 0x1a: emit("DW_OP_and"); continue;
            case 0x1b: emit("DW_OP_div"); continue;
            case 0x1c: emit("DW_OP_minus"); continue;
            case 0x1d: emit("DW_OP_mod"); continue;
            case 0x1e: emit("DW_OP_mul"); continue;
            case 0x1f: emit("DW_OP_neg"); continue;
            case 0x20: emit("DW_OP_not"); continue;
            case 0x21: emit("DW_OP_or"); continue;
            case 0x22: emit("DW_OP_plus"); continue;
            case 0x24: emit("DW_OP_shl"); continue;
            case 0x25: emit("DW_OP_shr"); continue;
            case 0x26: emit("DW_OP_shra"); continue;
            case 0x27: emit("DW_OP_xor"); continue;
            case 0x2a: emit("DW_OP_eq"); continue;
            case 0x2b: emit("DW_OP_ge"); continue;
            case 0x2c: emit("DW_OP_gt"); continue;
            case 0x2d: emit("DW_OP_le"); continue;
            case 0x2e: emit("DW_OP_lt"); continue;
            case 0x2f: emit("DW_OP_ne"); continue;
            case 0x96: emit("DW_OP_nop"); continue;
            case 0x97: emit("DW_OP_push_object_address"); continue;
            case 0x9b: emit("DW_OP_form_tls_address"); continue;
            case 0x9c: emit("DW_OP_call_frame_cfa"); continue;
            case 0x9f: emit("DW_OP_stack_value"); continue;
            case 0xe0: emit("DW_OP_GNU_push_tls_address"); continue;
            case 0xf0: emit("DW_OP_GNU_uninit"); continue;
            // Fixed-width / variable-width operands.
            case 0x03: {  // DW_OP_addr
                const uint64_t a = readRawAddr(r, addrSize);
                if (r.ok) emitOp("DW_OP_addr", hex(a));
                continue;
            }
            case 0x08: {  // DW_OP_const1u
                const uint64_t v = r.u8();
                if (r.ok) emitOp("DW_OP_const1u", std::to_string(v));
                continue;
            }
            case 0x09: {  // DW_OP_const1s
                const int v = static_cast<int8_t>(r.u8());
                if (r.ok) emitOp("DW_OP_const1s", std::to_string(v));
                continue;
            }
            case 0x0a: {  // DW_OP_const2u
                const uint64_t v = r.u16();
                if (r.ok) emitOp("DW_OP_const2u", std::to_string(v));
                continue;
            }
            case 0x0b: {  // DW_OP_const2s
                const int v = static_cast<int16_t>(r.u16());
                if (r.ok) emitOp("DW_OP_const2s", std::to_string(v));
                continue;
            }
            case 0x0c: {  // DW_OP_const4u
                const uint64_t v = r.u32();
                if (r.ok) emitOp("DW_OP_const4u", std::to_string(v));
                continue;
            }
            case 0x0d: {  // DW_OP_const4s
                const int64_t v = static_cast<int32_t>(r.u32());
                if (r.ok) emitOp("DW_OP_const4s", std::to_string(v));
                continue;
            }
            case 0x0e: {  // DW_OP_const8u
                const uint64_t v = r.u64();
                if (r.ok) emitOp("DW_OP_const8u", hex(v));
                continue;
            }
            case 0x0f: {  // DW_OP_const8s
                const int64_t v = static_cast<int64_t>(r.u64());
                if (r.ok) emitOp("DW_OP_const8s", std::to_string(v));
                continue;
            }
            case 0x10: {  // DW_OP_constu
                const uint64_t v = r.uleb();
                if (r.ok) emitOp("DW_OP_constu", std::to_string(v));
                continue;
            }
            case 0x11: {  // DW_OP_consts
                const int64_t v = r.sleb();
                if (r.ok) emitOp("DW_OP_consts", std::to_string(v));
                continue;
            }
            case 0x15: {  // DW_OP_pick
                const uint64_t v = r.uleb();
                if (r.ok) emitOp("DW_OP_pick", std::to_string(v));
                continue;
            }
            case 0x23: {  // DW_OP_plus_uconst
                const uint64_t v = r.uleb();
                if (r.ok) emitOp("DW_OP_plus_uconst", std::to_string(v));
                continue;
            }
            case 0x28: {  // DW_OP_skip (signed 2-byte PC offset)
                const int v = static_cast<int16_t>(r.u16());
                if (r.ok) emitOp("DW_OP_skip", std::to_string(v));
                continue;
            }
            case 0x29: {  // DW_OP_bra
                const int v = static_cast<int16_t>(r.u16());
                if (r.ok) emitOp("DW_OP_bra", std::to_string(v));
                continue;
            }
            case 0x90: {  // DW_OP_regx
                const uint64_t v = r.uleb();
                if (r.ok) emitOp("DW_OP_regx", std::to_string(v));
                continue;
            }
            case 0x91: {  // DW_OP_fbreg
                const int64_t v = r.sleb();
                if (r.ok) emitOp("DW_OP_fbreg", std::to_string(v));
                continue;
            }
            case 0x92: {  // DW_OP_bregx: uleb reg + sleb offset
                const uint64_t reg = r.uleb();
                const int64_t off = r.sleb();
                if (r.ok)
                    emitOp("DW_OP_bregx", std::to_string(reg) + ", " +
                                             std::to_string(off));
                continue;
            }
            case 0x93: {  // DW_OP_piece
                const uint64_t v = r.uleb();
                if (r.ok) emitOp("DW_OP_piece", std::to_string(v));
                continue;
            }
            case 0x94: {  // DW_OP_deref_size
                const uint64_t v = r.u8();
                if (r.ok) emitOp("DW_OP_deref_size", std::to_string(v));
                continue;
            }
            case 0x95: {  // DW_OP_xderef_size
                const uint64_t v = r.u8();
                if (r.ok) emitOp("DW_OP_xderef_size", std::to_string(v));
                continue;
            }
            case 0x98: {  // DW_OP_call2
                const uint64_t v = r.u16();
                if (r.ok) emitOp("DW_OP_call2", hex(v));
                continue;
            }
            case 0x99: {  // DW_OP_call4
                const uint64_t v = r.u32();
                if (r.ok) emitOp("DW_OP_call4", hex(v));
                continue;
            }
            case 0x9a: {  // DW_OP_call_ref (offsetSize-byte reference)
                const uint64_t v = readRawAddr(r, offsetSize);
                if (r.ok) emitOp("DW_OP_call_ref", hex(v));
                continue;
            }
            case 0x9d: {  // DW_OP_bit_piece: size + offset (both uleb)
                const uint64_t sz = r.uleb();
                const uint64_t off = r.uleb();
                if (r.ok)
                    emitOp("DW_OP_bit_piece", std::to_string(sz) + ", " +
                                               std::to_string(off));
                continue;
            }
            case 0x9e: {  // DW_OP_implicit_value: uleb len + bytes
                const uint64_t n = r.uleb();
                if (r.ok && n <= r.d.size() - r.pos) {
                    const auto bytes = r.take(static_cast<size_t>(n));
                    std::string hx;
                    for (const uint8_t by : bytes) {
                        char hb[3];
                        std::snprintf(hb, sizeof hb, "%02x", by);
                        hx += hb;
                    }
                    emitOp("DW_OP_implicit_value", hx);
                } else {
                    r.ok = false;
                }
                continue;
            }
            case 0xa0:  // DW_OP_implicit_pointer: offsetSize-byte reference
            case 0xf2: {  // DW_OP_GNU_implicit_pointer: ref + sleb offset
                const uint64_t ref = readRawAddr(r, offsetSize);
                if (op == 0xa0) {
                    if (r.ok) emitOp("DW_OP_implicit_pointer", hex(ref));
                } else {
                    const int64_t off = r.sleb();
                    if (r.ok)
                        emitOp("DW_OP_GNU_implicit_pointer",
                               hex(ref) + ", " + std::to_string(off));
                }
                continue;
            }
            case 0xa1: {  // DW_OP_addrx
                const uint64_t v = r.uleb();
                if (r.ok) emitOp("DW_OP_addrx", std::to_string(v));
                continue;
            }
            case 0xa2: {  // DW_OP_constx
                const uint64_t v = r.uleb();
                if (r.ok) emitOp("DW_OP_constx", std::to_string(v));
                continue;
            }
            case 0xa3:  // DW_OP_entry_value (DWARF5)
            case 0xf3: {  // DW_OP_GNU_entry_value
                const uint64_t n = r.uleb();
                if (r.ok && n <= r.d.size() - r.pos) {
                    const auto sub = r.take(static_cast<size_t>(n));
                    const std::string inner =
                        locExprString(sub, addrSize, offsetSize, depth + 1);
                    emit(std::string(op == 0xa3 ? "DW_OP_entry_value"
                                                 : "DW_OP_GNU_entry_value") +
                         "(" + inner + ")");
                } else {
                    r.ok = false;
                }
                continue;
            }
            case 0xa4:  // DW_OP_const_type: offsetSize-byte DIE reference
            case 0xa5:  // DW_OP_regval_type
            case 0xa6:  // DW_OP_deref_type
            case 0xf4:  // DW_OP_GNU_const_type
            case 0xf5:  // DW_OP_GNU_regval_type
            case 0xf6: {  // DW_OP_GNU_deref_type
                const uint64_t ref = readRawAddr(r, offsetSize);
                if (r.ok) {
                    const char* nm =
                        op == 0xa4 || op == 0xf4 ? "const_type"
                        : op == 0xa5 || op == 0xf5 ? "regval_type"
                                                   : "deref_type";
                    emitOp((op >= 0xf0 ? "DW_OP_GNU_" : "DW_OP_") +
                               std::string(nm),
                           hex(ref));
                }
                continue;
            }
            case 0xa7: {  // DW_OP_xderef_type: DIE ref + uleb offset
                const uint64_t ref = readRawAddr(r, offsetSize);
                const uint64_t off = r.uleb();
                if (r.ok)
                    emitOp("DW_OP_xderef_type",
                           hex(ref) + ", " + std::to_string(off));
                continue;
            }
            case 0xa8:  // DW_OP_convert
            case 0xf7: {  // DW_OP_GNU_convert
                const uint64_t v = r.uleb();
                if (r.ok)
                    emitOp(op == 0xa8 ? "DW_OP_convert"
                                      : "DW_OP_GNU_convert",
                           std::to_string(v));
                continue;
            }
            case 0xa9:  // DW_OP_reinterpret
            case 0xf8: {  // DW_OP_GNU_reinterpret
                const uint64_t v = r.uleb();
                if (r.ok)
                    emitOp(op == 0xa9 ? "DW_OP_reinterpret"
                                      : "DW_OP_GNU_reinterpret",
                           std::to_string(v));
                continue;
            }
            case 0xf1: {  // DW_OP_GNU_encoded_addr: uleb fmt + address
                // The address width follows the encoding's format bits;
                // addrSize is the best available approximation.
                const uint64_t fmtv = r.uleb();
                const uint64_t a = readRawAddr(r, addrSize);
                if (r.ok)
                    emitOp("DW_OP_GNU_encoded_addr",
                           std::to_string(fmtv) + ", " + hex(a));
                continue;
            }
            case 0xfa: {  // DW_OP_GNU_parameter_ref
                const uint64_t v = r.uleb();
                if (r.ok)
                    emitOp("DW_OP_GNU_parameter_ref", std::to_string(v));
                continue;
            }
            case 0xfb: {  // DW_OP_GNU_addr_index
                const uint64_t v = r.uleb();
                if (r.ok) emitOp("DW_OP_GNU_addr_index", std::to_string(v));
                continue;
            }
            case 0xfc: {  // DW_OP_GNU_const_index (sleb)
                const int64_t v = r.sleb();
                if (r.ok) emitOp("DW_OP_GNU_const_index", std::to_string(v));
                continue;
            }
            default: {
                // Unknown opcode: operand width is unknowable, so the
                // listing ends here.
                char nb[16];
                std::snprintf(nb, sizeof nb, "DW_OP_0x%02x", op);
                emit(nb);
                return out;
            }
        }
    }
    return out;
}

}  // namespace

std::string formatLocExpr(std::span<const uint8_t> expr, int addrSize,
                          int offsetSize) {
    return locExprString(expr, addrSize, offsetSize, 0);
}

namespace {

// ---- location-expression evaluation ---------------------------------------
//
// Stack-machine evaluation of DW_OP_* location expressions. Operand
// decoding mirrors locExprString above (same opcode table, same operand
// widths) so the two never disagree about where an expression ends.

// One operand-stack entry: `u` carries a constant/address payload or a
// register number, `s` the fbreg/breg/cfa displacement, `bytes` an
// implicit_value payload.
struct LocEvalEnt {
    enum class Kind : uint8_t {
        Unknown, Const, Addr, Reg, Fbreg, Breg, Cfa, Implicit
    } k = Kind::Unknown;
    uint64_t u = 0;
    int64_t s = 0;
    bool isValue = false;    // DW_OP_stack_value applied to this entry
    bool entryVal = false;   // produced under DW_OP_(GNU_)entry_value
    std::vector<uint8_t> bytes;
};

LocEvalEnt locMkEnt(LocEvalEnt::Kind k, uint64_t u = 0, int64_t s = 0) {
    LocEvalEnt e;
    e.k = k;
    e.u = u;
    e.s = s;
    return e;
}

bool locEntIsSlot(const LocEvalEnt& e) {
    return e.k == LocEvalEnt::Kind::Fbreg ||
           e.k == LocEvalEnt::Kind::Breg ||
           e.k == LocEvalEnt::Kind::Cfa;
}

// Folds a binary arithmetic/logical/comparison op (op is the DW_OP_*
// byte). Constants fold fully — comparisons yield 0/1 — and a slot entry
// combined with a numeric constant adjusts its displacement (the
// DW_OP_plus_uconst idiom generalised to plus/minus). Everything else
// yields Unknown; the caller has already consumed the operands.
LocEvalEnt locFoldBin(uint8_t op, const LocEvalEnt& a,
                      const LocEvalEnt& b) {
    LocEvalEnt r;
    const bool aNum = a.k == LocEvalEnt::Kind::Const ||
                      a.k == LocEvalEnt::Kind::Addr;
    const bool bNum = b.k == LocEvalEnt::Kind::Const ||
                      b.k == LocEvalEnt::Kind::Addr;
    if (aNum && bNum) {
        const uint64_t ux = a.u, uy = b.u;
        const int64_t x = static_cast<int64_t>(ux);
        const int64_t y = static_cast<int64_t>(uy);
        switch (op) {
            case 0x22: r.u = ux + uy; break;                  // plus
            case 0x1c: r.u = ux - uy; break;                  // minus
            case 0x1e: r.u = ux * uy; break;                  // mul
            case 0x1b:                                        // div
                if (uy == 0 || (x == INT64_MIN && y == -1))
                    return r;
                r.u = static_cast<uint64_t>(x / y);
                break;
            case 0x1d:                                        // mod
                if (uy == 0 || (x == INT64_MIN && y == -1))
                    return r;
                r.u = static_cast<uint64_t>(x % y);
                break;
            case 0x1a: r.u = ux & uy; break;                  // and
            case 0x21: r.u = ux | uy; break;                  // or
            case 0x27: r.u = ux ^ uy; break;                  // xor
            case 0x24: r.u = ux << (uy & 63); break;          // shl
            case 0x25: r.u = ux >> (uy & 63); break;          // shr
            case 0x26:                                        // shra
                r.u = static_cast<uint64_t>(x >> (uy & 63));
                break;
            case 0x2a: r.u = (x == y); break;                 // eq
            case 0x2b: r.u = (x >= y); break;                 // ge
            case 0x2c: r.u = (x > y); break;                  // gt
            case 0x2d: r.u = (x <= y); break;                 // le
            case 0x2e: r.u = (x < y); break;                  // lt
            case 0x2f: r.u = (x != y); break;                 // ne
            default: return r;
        }
        // Comparisons always yield a plain constant; arithmetic keeps
        // the address-ness of its operands.
        r.k = (op >= 0x2a && op <= 0x2f)
                  ? LocEvalEnt::Kind::Const
                  : (a.k == LocEvalEnt::Kind::Addr ||
                             b.k == LocEvalEnt::Kind::Addr
                         ? LocEvalEnt::Kind::Addr
                         : LocEvalEnt::Kind::Const);
        return r;
    }
    // Slot +/- numeric constant: adjust the displacement.
    if (op == 0x22 || op == 0x1c) {
        const int64_t delta =
            op == 0x22 ? static_cast<int64_t>(b.u)
                       : -static_cast<int64_t>(b.u);
        if (locEntIsSlot(a) && bNum) {
            r = a;
            r.s += delta;
            return r;
        }
        if (op == 0x22 && locEntIsSlot(b) && aNum) {
            r = b;
            r.s += static_cast<int64_t>(a.u);
            return r;
        }
    }
    return r;  // stays Unknown
}

// Folds a unary op (abs/neg/not) on a constant/address entry.
LocEvalEnt locFoldUn(uint8_t op, const LocEvalEnt& a) {
    LocEvalEnt r;
    if (a.k == LocEvalEnt::Kind::Const || a.k == LocEvalEnt::Kind::Addr) {
        const uint64_t x = a.u;
        switch (op) {
            case 0x19:  // abs: negate when the sign bit is set (wraps for
                        // INT64_MIN, matching two's-complement abs)
                r.u = x <= 0x7fffffffffffffffull ? x : uint64_t{0} - x;
                break;
            case 0x1f: r.u = uint64_t{0} - x; break;   // neg
            case 0x20: r.u = ~x; break;                 // not
            default: return r;
        }
        r.k = a.k;
        return r;
    }
    return r;
}

// Converts an evaluated DwarfLocValue back to a stack entry — used for
// DW_OP_(GNU_)entry_value, whose length-prefixed sub-expression yields a
// finished value rather than live stack entries. Composite (Pieces) and
// Unknown results degrade to an Unknown entry; the entryVal flag still
// propagates so the outer result stays marked.
LocEvalEnt locEntFromValue(const DwarfLocValue& v) {
    LocEvalEnt e;
    e.isValue = v.stackValue;
    e.entryVal = v.entryValue;
    switch (v.kind) {
        case DwarfLocKind::Constant:
            e.k = LocEvalEnt::Kind::Const;
            e.u = v.value;
            break;
        case DwarfLocKind::Address:
            e.k = LocEvalEnt::Kind::Addr;
            e.u = v.value;
            break;
        case DwarfLocKind::Register:
            if (v.reg >= 0) {
                e.k = LocEvalEnt::Kind::Reg;
                e.u = static_cast<uint64_t>(v.reg);
            }
            break;
        case DwarfLocKind::FrameSlot:
            e.k = LocEvalEnt::Kind::Fbreg;
            e.s = v.offset;
            break;
        case DwarfLocKind::CfaSlot:
            e.k = LocEvalEnt::Kind::Cfa;
            e.s = v.offset;
            break;
        case DwarfLocKind::RegSlot:
            if (v.reg >= 0) {
                e.k = LocEvalEnt::Kind::Breg;
                e.u = static_cast<uint64_t>(v.reg);
                e.s = v.offset;
            }
            break;
        case DwarfLocKind::Implicit:
            e.k = LocEvalEnt::Kind::Implicit;
            e.bytes = v.bytes;
            break;
        default:
            break;
    }
    return e;
}

// Stack entry -> finished DwarfLocValue (non-composite path).
DwarfLocValue locValueFromEnt(const LocEvalEnt& e) {
    DwarfLocValue v;
    v.stackValue = e.isValue;
    v.entryValue = e.entryVal;
    switch (e.k) {
        case LocEvalEnt::Kind::Const:
            v.kind = DwarfLocKind::Constant;
            v.value = e.u;
            break;
        case LocEvalEnt::Kind::Addr:
            v.kind = DwarfLocKind::Address;
            v.value = e.u;
            break;
        case LocEvalEnt::Kind::Reg:
            if (e.u <= 0x7fffffffull) {
                v.kind = DwarfLocKind::Register;
                v.reg = static_cast<int>(e.u);
            }
            break;
        case LocEvalEnt::Kind::Fbreg:
            v.kind = DwarfLocKind::FrameSlot;
            v.offset = e.s;
            break;
        case LocEvalEnt::Kind::Breg:
            if (e.u <= 0x7fffffffull) {
                v.kind = DwarfLocKind::RegSlot;
                v.reg = static_cast<int>(e.u);
                v.offset = e.s;
            }
            break;
        case LocEvalEnt::Kind::Cfa:
            v.kind = DwarfLocKind::CfaSlot;
            v.offset = e.s;
            break;
        case LocEvalEnt::Kind::Implicit:
            v.kind = DwarfLocKind::Implicit;
            v.bytes = e.bytes;
            break;
        default:
            break;
    }
    return v;
}

// Stack entry -> DwarfLocPiece (composite path).
DwarfLocPiece locPieceFromEnt(const LocEvalEnt& e, uint64_t sizeBits,
                              uint64_t bitOffset) {
    DwarfLocPiece p;
    p.sizeBits = sizeBits;
    p.bitOffset = bitOffset;
    switch (e.k) {
        case LocEvalEnt::Kind::Const:
            p.kind = DwarfLocKind::Constant;
            p.value = e.u;
            break;
        case LocEvalEnt::Kind::Addr:
            p.kind = DwarfLocKind::Address;
            p.value = e.u;
            break;
        case LocEvalEnt::Kind::Reg:
            if (e.u <= 0x7fffffffull) {
                p.kind = DwarfLocKind::Register;
                p.reg = static_cast<int>(e.u);
            }
            break;
        case LocEvalEnt::Kind::Fbreg:
            p.kind = DwarfLocKind::FrameSlot;
            p.offset = e.s;
            break;
        case LocEvalEnt::Kind::Breg:
            if (e.u <= 0x7fffffffull) {
                p.kind = DwarfLocKind::RegSlot;
                p.reg = static_cast<int>(e.u);
                p.offset = e.s;
            }
            break;
        case LocEvalEnt::Kind::Cfa:
            p.kind = DwarfLocKind::CfaSlot;
            p.offset = e.s;
            break;
        case LocEvalEnt::Kind::Implicit:
            p.kind = DwarfLocKind::Implicit;
            p.bytes = e.bytes;
            break;
        default:
            break;
    }
    return p;
}

// DW_OP_addrx/constx/GNU_addr_index share one operand: a ULEB index into
// the CU's .debug_addr contribution. Out-of-range or absent tables yield
// an Unknown entry rather than a fabricated address 0.
LocEvalEnt locAddrIndexEnt(std::span<const uint8_t> debugAddr,
                           int addrSize, uint64_t index, bool isConst) {
    if (addrSize <= 0 || debugAddr.empty() ||
        index >= static_cast<uint64_t>(debugAddr.size() / addrSize))
        return locMkEnt(LocEvalEnt::Kind::Unknown);
    const uint64_t a = addrTableAt(debugAddr, index, addrSize);
    return locMkEnt(isConst ? LocEvalEnt::Kind::Const
                            : LocEvalEnt::Kind::Addr,
                    a);
}

// Recursive worker: `depth` bounds DW_OP_(GNU_)entry_value nesting
// (4, matching locExprString's display cap).
DwarfLocValue evalLocExprImpl(std::span<const uint8_t> expr,
                              const DwarfLocEvalCtx& ctx, unsigned depth) {
    DwarfLocValue out;
    if (expr.empty() || depth > 4) return out;
    Reader r{expr};
    std::vector<LocEvalEnt> st;
    struct PieceAcc {
        LocEvalEnt loc;
        uint64_t sizeBits = 0;
        uint64_t bitOffset = 0;
    };
    std::vector<PieceAcc> pcs;
    const auto push = [&](LocEvalEnt e) { st.push_back(std::move(e)); };
    const auto pushConst = [&](uint64_t v) {
        push(locMkEnt(LocEvalEnt::Kind::Const, v));
    };
    while (r.ok && r.pos < r.d.size()) {
        const uint8_t op = r.u8();
        if (!r.ok) break;
        // Register/literal families: fixed mnemonic, no operands (breg
        // carries a sleb and is handled in the switch below).
        if (op >= 0x30 && op <= 0x4f) {  // DW_OP_lit0-31
            pushConst(static_cast<uint64_t>(op - 0x30));
            continue;
        }
        if (op >= 0x50 && op <= 0x6f) {  // DW_OP_reg0-31
            push(locMkEnt(LocEvalEnt::Kind::Reg,
                          static_cast<uint64_t>(op - 0x50)));
            continue;
        }
        if (op >= 0x70 && op <= 0x8f) {  // DW_OP_breg0-31 + sleb
            const int64_t off = r.sleb();
            if (r.ok)
                push(locMkEnt(LocEvalEnt::Kind::Breg,
                              static_cast<uint64_t>(op - 0x70), off));
            continue;
        }
        switch (op) {
            // ---- stack manipulation ----
            case 0x12:  // DW_OP_dup
                if (st.empty()) return out;
                push(st.back());
                continue;
            case 0x13:  // DW_OP_drop
                if (st.empty()) return out;
                st.pop_back();
                continue;
            case 0x14:  // DW_OP_over
                if (st.size() < 2) return out;
                push(st[st.size() - 2]);
                continue;
            case 0x15: {  // DW_OP_pick: uleb depth from top (0 = top)
                const uint64_t n = r.uleb();
                if (!r.ok) continue;
                if (n >= st.size()) return out;
                push(st[st.size() - 1 - static_cast<size_t>(n)]);
                continue;
            }
            case 0x16:  // DW_OP_swap
                if (st.size() < 2) return out;
                std::swap(st[st.size() - 1], st[st.size() - 2]);
                continue;
            case 0x17:  // DW_OP_rot: third-from-top becomes top
                if (st.size() < 3) return out;
                {
                    const size_t n = st.size();
                    const LocEvalEnt t = st[n - 3];
                    st[n - 3] = st[n - 2];
                    st[n - 2] = st[n - 1];
                    st[n - 1] = t;
                }
                continue;
            case 0x96:  // DW_OP_nop
                continue;
            case 0x9f:  // DW_OP_stack_value: top entry describes a value
                if (st.empty()) return out;
                st.back().isValue = true;
                continue;
            case 0xf0:  // DW_OP_GNU_uninit: optimized-out value
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;

            // ---- constants / addresses ----
            case 0x03: {  // DW_OP_addr
                const uint64_t a = readRawAddr(r, ctx.addrSize);
                push(locMkEnt(LocEvalEnt::Kind::Addr, a));
                continue;
            }
            case 0x08: pushConst(r.u8()); continue;                    // const1u
            case 0x09:  // const1s
                pushConst(static_cast<uint64_t>(
                    static_cast<int64_t>(static_cast<int8_t>(r.u8()))));
                continue;
            case 0x0a: pushConst(r.u16()); continue;                   // const2u
            case 0x0b:  // const2s
                pushConst(static_cast<uint64_t>(
                    static_cast<int64_t>(static_cast<int16_t>(r.u16()))));
                continue;
            case 0x0c: pushConst(r.u32()); continue;                   // const4u
            case 0x0d:  // const4s
                pushConst(static_cast<uint64_t>(
                    static_cast<int64_t>(static_cast<int32_t>(r.u32()))));
                continue;
            case 0x0e: pushConst(r.u64()); continue;                   // const8u
            case 0x0f: pushConst(r.u64()); continue;                   // const8s
            case 0x10: pushConst(r.uleb()); continue;                  // constu
            case 0x11: pushConst(static_cast<uint64_t>(r.sleb())); continue;  // consts
            case 0xa1: {  // DW_OP_addrx
                const uint64_t idx = r.uleb();
                if (r.ok)
                    push(locAddrIndexEnt(ctx.debugAddr, ctx.addrSize,
                                         idx, false));
                continue;
            }
            case 0xa2: {  // DW_OP_constx (indexes .debug_addr too)
                const uint64_t idx = r.uleb();
                if (r.ok)
                    push(locAddrIndexEnt(ctx.debugAddr, ctx.addrSize,
                                         idx, true));
                continue;
            }
            case 0xfb: {  // DW_OP_GNU_addr_index
                const uint64_t idx = r.uleb();
                if (r.ok)
                    push(locAddrIndexEnt(ctx.debugAddr, ctx.addrSize,
                                         idx, false));
                continue;
            }
            case 0xfc:  // DW_OP_GNU_const_index: constant table unsupported
                (void)r.sleb();
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;
            case 0xf1: {  // DW_OP_GNU_encoded_addr: fmt + address
                const uint64_t fmtv = r.uleb();
                const uint64_t a = readRawAddr(r, ctx.addrSize);
                (void)fmtv;  // width approximated by addrSize, as in
                             // formatLocExpr
                push(locMkEnt(LocEvalEnt::Kind::Addr, a));
                continue;
            }

            // ---- registers / slots ----
            case 0x90: {  // DW_OP_regx
                const uint64_t n = r.uleb();
                if (r.ok) push(locMkEnt(LocEvalEnt::Kind::Reg, n));
                continue;
            }
            case 0x91: {  // DW_OP_fbreg + sleb
                const int64_t off = r.sleb();
                if (r.ok)
                    push(locMkEnt(LocEvalEnt::Kind::Fbreg, 0, off));
                continue;
            }
            case 0x92: {  // DW_OP_bregx: uleb reg + sleb offset
                const uint64_t reg = r.uleb();
                const int64_t off = r.sleb();
                if (r.ok)
                    push(locMkEnt(LocEvalEnt::Kind::Breg, reg, off));
                continue;
            }
            case 0x9c:  // DW_OP_call_frame_cfa
                push(locMkEnt(LocEvalEnt::Kind::Cfa));
                continue;

            // ---- composite pieces ----
            case 0x93: {  // DW_OP_piece: uleb size in bytes
                const uint64_t n = r.uleb();
                if (!r.ok || st.empty()) return out;
                LocEvalEnt e = st.back();
                st.pop_back();
                pcs.push_back({std::move(e),
                               n > ~uint64_t{0} / 8 ? ~uint64_t{0} : n * 8,
                               0});
                continue;
            }
            case 0x9d: {  // DW_OP_bit_piece: uleb size + uleb offset (bits)
                const uint64_t sz = r.uleb();
                const uint64_t off = r.uleb();
                if (!r.ok || st.empty()) return out;
                LocEvalEnt e = st.back();
                st.pop_back();
                pcs.push_back({std::move(e), sz, off});
                continue;
            }

            // ---- implicit / entry values ----
            case 0x9e: {  // DW_OP_implicit_value: uleb len + bytes
                const uint64_t n = r.uleb();
                if (!r.ok || n > r.d.size() - r.pos) return out;
                LocEvalEnt e = locMkEnt(LocEvalEnt::Kind::Implicit);
                e.bytes.assign(r.d.begin() + static_cast<ptrdiff_t>(r.pos),
                               r.d.begin() +
                                   static_cast<ptrdiff_t>(r.pos + n));
                r.pos += n;
                push(std::move(e));
                continue;
            }
            case 0xa3:   // DW_OP_entry_value (DWARF5)
            case 0xf3: {  // DW_OP_GNU_entry_value
                const uint64_t n = r.uleb();
                if (!r.ok || n > r.d.size() - r.pos) return out;
                const auto sub = r.take(static_cast<size_t>(n));
                const DwarfLocValue inner =
                    evalLocExprImpl(sub, ctx, depth + 1);
                LocEvalEnt e = locEntFromValue(inner);
                e.entryVal = true;
                push(std::move(e));
                continue;
            }

            // ---- type-qualified ops: operands consumed, result Unknown ----
            case 0xa0:  // DW_OP_implicit_pointer: offsetSize-byte ref
                (void)readRawAddr(r, ctx.offsetSize);
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;
            case 0xf2:  // DW_OP_GNU_implicit_pointer: ref + sleb offset
                (void)readRawAddr(r, ctx.offsetSize);
                (void)r.sleb();
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;
            case 0xa4:  // DW_OP_const_type: DIE ref; constant unchanged
            case 0xf4:  // DW_OP_GNU_const_type
                (void)readRawAddr(r, ctx.offsetSize);
                continue;
            case 0xa5:  // DW_OP_regval_type: DIE ref; reg holds a value
            case 0xf5: {  // DW_OP_GNU_regval_type
                (void)readRawAddr(r, ctx.offsetSize);
                if (st.empty()) return out;
                st.back().isValue = true;
                continue;
            }
            case 0xa6:  // DW_OP_deref_type: DIE ref; memory read -> Unknown
            case 0xf6: {  // DW_OP_GNU_deref_type
                (void)readRawAddr(r, ctx.offsetSize);
                if (st.size() < 1) return out;
                st.pop_back();
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;
            }
            case 0xa7: {  // DW_OP_xderef_type: DIE ref + uleb offset
                (void)readRawAddr(r, ctx.offsetSize);
                (void)r.uleb();
                if (st.size() < 2) return out;
                st.pop_back();
                st.pop_back();
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;
            }
            case 0xa8:  // DW_OP_convert
            case 0xf7:  // DW_OP_GNU_convert
            case 0xa9:  // DW_OP_reinterpret
            case 0xf8:  // DW_OP_GNU_reinterpret
                (void)r.uleb();
                continue;
            case 0xfa:  // DW_OP_GNU_parameter_ref
                (void)r.uleb();
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;

            // ---- arithmetic / comparisons (constant-folded) ----
            case 0x19:   // DW_OP_abs
            case 0x1f:   // DW_OP_neg
            case 0x20: {  // DW_OP_not
                if (st.empty()) return out;
                const LocEvalEnt a = st.back();
                st.pop_back();
                push(locFoldUn(op, a));
                continue;
            }
            case 0x1a:   // DW_OP_and
            case 0x1b:   // DW_OP_div
            case 0x1c:   // DW_OP_minus
            case 0x1d:   // DW_OP_mod
            case 0x1e:   // DW_OP_mul
            case 0x21:   // DW_OP_or
            case 0x22:   // DW_OP_plus
            case 0x24:   // DW_OP_shl
            case 0x25:   // DW_OP_shr
            case 0x26:   // DW_OP_shra
            case 0x27:   // DW_OP_xor
            case 0x2a:   // DW_OP_eq
            case 0x2b:   // DW_OP_ge
            case 0x2c:   // DW_OP_gt
            case 0x2d:   // DW_OP_le
            case 0x2e:   // DW_OP_lt
            case 0x2f: {  // DW_OP_ne
                if (st.size() < 2) return out;
                const LocEvalEnt b = st.back();
                st.pop_back();
                const LocEvalEnt a = st.back();
                st.pop_back();
                push(locFoldBin(op, a, b));
                continue;
            }
            case 0x23: {  // DW_OP_plus_uconst: uleb added to top entry
                const uint64_t n = r.uleb();
                if (!r.ok) continue;
                if (st.empty()) return out;
                LocEvalEnt& e = st.back();
                if (e.k == LocEvalEnt::Kind::Const ||
                    e.k == LocEvalEnt::Kind::Addr) {
                    e.u += n;
                } else if (locEntIsSlot(e)) {
                    e.s += static_cast<int64_t>(n);
                }
                continue;
            }
            case 0x28:   // DW_OP_skip / 0x29 DW_OP_bra: PC-relative
            case 0x29:   // control flow has no meaning here -> Unknown
                return out;

            // ---- dereferences: memory reads stay Unknown ----
            case 0x06: {  // DW_OP_deref
                if (st.empty()) return out;
                st.pop_back();
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;
            }
            case 0x18: {  // DW_OP_xderef: two operands
                if (st.size() < 2) return out;
                st.pop_back();
                st.pop_back();
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;
            }
            case 0x94: {  // DW_OP_deref_size: u8 size
                (void)r.u8();
                if (st.empty()) return out;
                st.pop_back();
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;
            }
            case 0x95: {  // DW_OP_xderef_size: u8 size, two operands
                (void)r.u8();
                if (st.size() < 2) return out;
                st.pop_back();
                st.pop_back();
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;
            }

            // ---- TLS / object addresses / calls: runtime-dependent ----
            case 0x97:  // DW_OP_push_object_address
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;
            case 0x9b:   // DW_OP_form_tls_address: pops an address
            case 0xe0: {  // DW_OP_GNU_push_tls_address
                if (op == 0x9b) {
                    if (st.empty()) return out;
                    st.pop_back();
                }
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;
            }
            case 0x98:  // DW_OP_call2
                (void)r.u16();
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;
            case 0x99:  // DW_OP_call4
                (void)r.u32();
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;
            case 0x9a:  // DW_OP_call_ref: offsetSize-byte reference
                (void)readRawAddr(r, ctx.offsetSize);
                push(locMkEnt(LocEvalEnt::Kind::Unknown));
                continue;

            default:
                break;
        }
        // The switch above handles every op via `continue`; reaching here
        // means the default case ran — an unknown opcode ends evaluation.
        return out;
    }
    if (!r.ok) return out;
    if (!pcs.empty()) {
        // Composite: every pushed location must have been consumed by a
        // piece op — a trailing bare location is malformed.
        if (!st.empty()) return out;
        out.kind = DwarfLocKind::Pieces;
        out.pieces.reserve(pcs.size());
        for (const PieceAcc& p : pcs)
            out.pieces.push_back(
                locPieceFromEnt(p.loc, p.sizeBits, p.bitOffset));
        out.stackValue = pcs.back().loc.isValue;
        out.entryValue = pcs.back().loc.entryVal;
        return out;
    }
    if (st.size() != 1) return out;
    return locValueFromEnt(st.back());
}

}  // namespace

DwarfLocValue evalLocExpr(std::span<const uint8_t> expr,
                          const DwarfLocEvalCtx& ctx) {
    return evalLocExprImpl(expr, ctx, 0);
}

const DwarfLocEntry* locEntryForAddr(const DwarfLocList& list,
                                     uint64_t addr) {
    const DwarfLocEntry* fallback = nullptr;
    for (const DwarfLocEntry& e : list.entries) {
        if (e.end == ~uint64_t{0}) {  // DW_LLE_default_location
            if (!fallback) fallback = &e;
            continue;
        }
        if (e.begin >= e.end) continue;  // empty/inverted range
        if (addr >= e.begin && addr < e.end) return &e;
    }
    return fallback;
}

const DwarfLocEntry* locEntryForRange(const DwarfLocList& list,
                                      uint64_t lo, uint64_t hi) {
    // Whole-window containment first: a variable live across [lo,hi) needs
    // the entry spanning all of it, not merely one covering `lo`.
    if (hi > lo) {
        for (const DwarfLocEntry& e : list.entries) {
            if (e.end == ~uint64_t{0} || e.begin >= e.end) continue;
            if (e.begin <= lo && hi <= e.end) return &e;
        }
    }
    return locEntryForAddr(list, lo);
}

DwarfLocValue evalLocListAt(const DwarfLocList& list, uint64_t addr,
                            const DwarfLocEvalCtx& ctx) {
    const DwarfLocEntry* e = locEntryForAddr(list, addr);
    if (!e) return DwarfLocValue{};
    return evalLocExpr(e->expr, ctx);
}

DwarfLocValue DwarfInfo::locValueAt(uint64_t offset, uint64_t addr,
                                    const DwarfLocEvalCtx& ctx,
                                    uint64_t stream) const {
    const DwarfLocList* l = locListAt(offset, stream);
    if (!l) return DwarfLocValue{};
    return evalLocListAt(*l, addr, ctx);
}

DwarfLocValue DwarfInfo::locValueForFunc(const DwarfFunc& f,
                                         uint64_t offset, uint64_t addr,
                                         const DwarfLocEvalCtx& ctx) const {
    return locValueAt(offset, addr, ctx, f.streamId);
}

namespace {

// ---- cross-file split-DWARF (.dwo) resolution -----------------------------
//
// Path handling is lexical (no filesystem access): candidates are
// normalized, then existence is proven by loadDwarfAuxFile's ifstream.
// Both '/' and '\\' are accepted as separators so producer paths and
// Windows image paths compose.

constexpr uint64_t kMaxAuxFileBytes = uint64_t{256} << 20;
constexpr uint64_t kMaxAuxSectionBytes = uint64_t{128} << 20;
constexpr size_t kMaxDwoFiles = 32;

bool dwoPathIsAbsolute(const std::string& p) {
    if (p.empty()) return false;
    if (p[0] == '/' || p[0] == '\\') return true;
    return p.size() > 2 && std::isalpha(static_cast<unsigned char>(p[0])) &&
           p[1] == ':' && (p[2] == '/' || p[2] == '\\');
}

// Lexically normalizes a path: collapses duplicate separators, "." and
// "a/.." components, preserves a leading ".." chain on relative paths,
// and drops ".." that would escape an absolute root. Drive-letter
// ("F:/x"), UNC ("//srv/x") and POSIX ("/x") absolutes are recognized.
std::string normalizeDwoPath(const std::string& in) {
    if (in.empty()) return in;
    std::string prefix;
    size_t i = 0;
    if (in.size() >= 2 && in[0] == '/' && in[1] == '/') {
        prefix = "//";
        i = 2;
    } else if (in.size() >= 3 &&
               std::isalpha(static_cast<unsigned char>(in[0])) &&
               in[1] == ':' && (in[2] == '/' || in[2] == '\\')) {
        prefix = std::string(
                     1, static_cast<char>(
                            std::toupper(static_cast<unsigned char>(in[0])))) +
                 ":/";
        i = 3;
    } else if (in[0] == '/' || in[0] == '\\') {
        prefix = "/";
        i = 1;
    }
    const bool abs = !prefix.empty();
    std::vector<std::string> parts;
    std::string cur;
    const auto flush = [&]() {
        if (cur.empty()) return;
        if (cur == ".") {
            cur.clear();
            return;
        }
        if (cur == "..") {
            if (!parts.empty() && parts.back() != "..") parts.pop_back();
            else if (!abs) parts.push_back("..");
            cur.clear();
            return;
        }
        parts.push_back(cur);
        cur.clear();
    };
    for (; i < in.size(); ++i) {
        const char c = in[i];
        if (c == '/' || c == '\\') flush();
        else cur.push_back(c);
    }
    flush();
    std::string out = prefix;
    for (size_t k = 0; k < parts.size(); ++k) {
        if (k) out += '/';
        out += parts[k];
    }
    if (out.empty()) return abs ? prefix : ".";
    return out;
}

std::string joinDwoPath(const std::string& dir, const std::string& name) {
    if (name.empty()) return normalizeDwoPath(dir);
    if (dwoPathIsAbsolute(name)) return normalizeDwoPath(name);
    if (dir.empty()) return normalizeDwoPath(name);
    return normalizeDwoPath(dir + "/" + name);
}

// Parent directory of a path ("" when there is none). Accepts both
// separator styles; the result is not normalized.
std::string dwoPathDir(const std::string& p) {
    const size_t pos = p.find_last_of("/\\");
    if (pos == std::string::npos) return "";
    if (pos == 0) return p.substr(0, 1);
    if (pos == 2 && p.size() > 2 && p[1] == ':') return p.substr(0, 3);
    return p.substr(0, pos);
}

// True when normalized `p` equals `root` or lies beneath it. Used to
// keep ".." escapes inside implied roots (debug-file directories)
// from wandering the filesystem; producer-supplied comp_dir/image-dir
// joins are NOT root-implied and keep their "..".
bool dwoPathWithin(const std::string& rootIn, const std::string& pathIn) {
    std::string root = normalizeDwoPath(rootIn);
    const std::string p = normalizeDwoPath(pathIn);
    if (root.empty() || root == ".") return true;  // no implied root
    while (root.size() > 1 && root.back() == '/') {
        if (root.size() == 3 && root[1] == ':') break;  // keep "F:/"
        root.pop_back();
    }
    if (root == "/" || root == "//")
        return p.size() > root.size() &&
               p.compare(0, root.size(), root) == 0;
    if (root.size() == 3 && root[1] == ':' && root[2] == '/')
        return p.size() > 3 && p.compare(0, 3, root) == 0;
    if (p == root) return true;
    return p.size() > root.size() &&
           p.compare(0, root.size(), root) == 0 && p[root.size()] == '/';
}

// Extra debug-file directories implied by the environment:
// $DC_DEBUG_FILE_DIRECTORY (';' separated; ':' too on non-Windows).
std::vector<std::string> dwoEnvDebugDirs() {
    std::vector<std::string> dirs;
    std::string envStr;
#ifdef _MSC_VER
    {
        char* buf = nullptr;
        size_t len = 0;
        if (_dupenv_s(&buf, &len, "DC_DEBUG_FILE_DIRECTORY") == 0 && buf) {
            envStr.assign(buf);
        }
        std::free(buf);
    }
    if (envStr.empty()) return dirs;
#else
    const char* env = std::getenv("DC_DEBUG_FILE_DIRECTORY");
    if (!env) return dirs;
    envStr.assign(env);
#endif
    std::string cur;
    const auto flush = [&]() {
        if (!cur.empty()) {
            dirs.push_back(cur);
            cur.clear();
        }
    };
    for (const char c : envStr) {
#ifdef _WIN32
        const bool isSep = c == ';';
#else
        const bool isSep = c == ';' || c == ':';
#endif
        if (isSep) flush();
        else cur.push_back(c);
    }
    flush();
    return dirs;
}

// zlib CRC-32 — the .gnu_debuglink trailer checksum.
uint32_t dwoCrc32(std::span<const uint8_t> data) {
    static const auto tbl = [] {
        std::vector<uint32_t> t(256);
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k)
                c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            t[i] = c;
        }
        return t;
    }();
    uint32_t crc = 0xFFFFFFFFu;
    for (const uint8_t b : data) crc = tbl[(crc ^ b) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

// First NT_GNU_BUILD_ID (type 3, name "GNU") payload inside a
// .note.gnu.build-id section, hex-encoded lowercase; "" when absent.
std::string dwoBuildIdHex(std::span<const uint8_t> sec) {
    size_t pos = 0;
    const auto rd32 = [&](size_t o) {
        return static_cast<uint32_t>(sec[o]) |
               (static_cast<uint32_t>(sec[o + 1]) << 8) |
               (static_cast<uint32_t>(sec[o + 2]) << 16) |
               (static_cast<uint32_t>(sec[o + 3]) << 24);
    };
    while (pos + 12 <= sec.size()) {
        const uint32_t namesz = rd32(pos);
        const uint32_t descsz = rd32(pos + 4);
        const uint32_t type = rd32(pos + 8);
        pos += 12;
        if (namesz > sec.size() - pos) break;
        const bool isGnu = namesz >= 4 && sec[pos] == 'G' &&
                           sec[pos + 1] == 'N' && sec[pos + 2] == 'U' &&
                           sec[pos + 3] == 0;
        pos += (static_cast<size_t>(namesz) + 3) & ~size_t{3};
        if (pos > sec.size()) break;
        const uint64_t descLen = descsz;
        if (descLen > sec.size() - pos) break;
        if (isGnu && type == 3 && descLen > 0 && descLen <= 64) {
            static const char* hex = "0123456789abcdef";
            std::string out;
            out.reserve(descLen * 2);
            for (size_t k = 0; k < descLen; ++k) {
                const uint8_t b = sec[pos + k];
                out += hex[b >> 4];
                out += hex[b & 15];
            }
            return out;
        }
        pos += (static_cast<size_t>(descLen) + 3) & ~size_t{3};
    }
    return "";
}

// A loaded aux file can serve as a .dwo unit stream only when it carries
// both the unit DIE sections (plain or ".dwo"-suffixed names).
bool dwoFileUsable(const DwarfAuxFile& f) {
    const auto has = [&](const char* n) {
        if (f.sections.find(n) != f.sections.end()) return true;
        return f.sections.find(std::string(n) + ".dwo") !=
               f.sections.end();
    };
    return has(".debug_info") && has(".debug_abbrev");
}

// Maps an aux file's section table onto a DwarfDwoSections stream,
// preferring plain names and falling back to ".dwo"-suffixed ones.
DwarfDwoSections dwoStreamFromSections(
    const std::unordered_map<std::string, std::span<const uint8_t>>& secs) {
    DwarfDwoSections s;
    const auto get = [&](const char* n) -> std::span<const uint8_t> {
        const auto it = secs.find(n);
        if (it != secs.end()) return it->second;
        const auto jt = secs.find(std::string(n) + ".dwo");
        return jt != secs.end() ? jt->second
                                : std::span<const uint8_t>{};
    };
    s.info = get(".debug_info");
    s.types = get(".debug_types");
    s.abbrev = get(".debug_abbrev");
    s.str = get(".debug_str");
    s.lineStr = get(".debug_line_str");
    s.line = get(".debug_line");
    s.loclists = get(".debug_loclists");
    s.addr = get(".debug_addr");
    s.loc = get(".debug_loc");
    s.strOffsets = get(".debug_str_offsets");
    s.rnglists = get(".debug_rnglists");
    s.names = get(".debug_names");
    s.aranges = get(".debug_aranges");
    return s;
}

// Locates the separate debug file a stripped/split image points at:
// first the .gnu_debuglink target (CRC-verified when the trailer is
// present), then .build-id/xx/yyyy.debug under the debug directories.
// Returns the first candidate that loads and carries a usable unit
// stream; nullopt when neither mechanism resolves.
std::optional<DwarfAuxFile> findLinkedDebugFile(
    const ElfFile& elf, const std::string& imagePath,
    const std::vector<std::string>& debugDirs) {
    const std::string imgDir = dwoPathDir(imagePath);
    std::vector<std::string> dirs = debugDirs;
    {
        auto envDirs = dwoEnvDebugDirs();
        dirs.insert(dirs.end(), envDirs.begin(), envDirs.end());
    }
    if (!imgDir.empty()) dirs.push_back(joinDwoPath(imgDir, ".debug"));
    dirs.push_back("/usr/lib/debug");
    // dedupe, order-preserving
    {
        std::vector<std::string> dd;
        for (const auto& d : dirs)
            if (std::find(dd.begin(), dd.end(), d) == dd.end())
                dd.push_back(d);
        dirs = std::move(dd);
    }

    std::vector<std::string> candidates;
    const auto addCand = [&](const std::string& raw) {
        const std::string p = normalizeDwoPath(raw);
        if (!p.empty() && p != "." &&
            std::find(candidates.begin(), candidates.end(), p) ==
                candidates.end())
            candidates.push_back(p);
    };

    // .gnu_debuglink: NUL-terminated filename, zero padding to a 4-byte
    // boundary, then a 4-byte little-endian CRC-32 of the debug file.
    if (const auto dl = elf.sectionBytes(".gnu_debuglink")) {
        const auto& b = *dl;
        size_t nameEnd = 0;
        while (nameEnd < b.size() && b[nameEnd] != 0) ++nameEnd;
        if (nameEnd > 0 && nameEnd < b.size()) {
            const std::string nm(reinterpret_cast<const char*>(b.data()),
                                 nameEnd);
            // CRC sits after the name+NUL padded to a 4-byte boundary.
            const size_t crcOff = (nameEnd + 1 + 3) & ~size_t{3};
            uint32_t wantCrc = 0;
            bool haveCrc = crcOff + 4 <= b.size();
            if (haveCrc) {
                const size_t at = crcOff;
                wantCrc = static_cast<uint32_t>(b[at]) |
                          (static_cast<uint32_t>(b[at + 1]) << 8) |
                          (static_cast<uint32_t>(b[at + 2]) << 16) |
                          (static_cast<uint32_t>(b[at + 3]) << 24);
            }
            if (dwoPathIsAbsolute(nm)) {
                addCand(nm);
            } else {
                if (!imgDir.empty()) {
                    addCand(joinDwoPath(imgDir, nm));
                    addCand(joinDwoPath(joinDwoPath(imgDir, ".debug"), nm));
                }
                for (const auto& dir : dirs) {
                    const std::string cand = joinDwoPath(dir, nm);
                    if (dwoPathWithin(dir, cand)) addCand(cand);
                }
            }
            for (const auto& cand : candidates) {
                auto f = loadDwarfAuxFile(cand);
                if (!f || !dwoFileUsable(*f)) continue;
                if (haveCrc && dwoCrc32(f->bytes) != wantCrc) continue;
                return f;
            }
        }
    }

    // .note.gnu.build-id -> <dir>/.build-id/xx/rest.debug
    if (const auto note = elf.sectionBytes(".note.gnu.build-id")) {
        const std::string hex = dwoBuildIdHex(*note);
        if (hex.size() >= 4) {
            for (const auto& dir : dirs) {
                const std::string cand = normalizeDwoPath(
                    dir + "/.build-id/" + hex.substr(0, 2) + "/" +
                    hex.substr(2) + ".debug");
                auto f = loadDwarfAuxFile(cand);
                if (f && dwoFileUsable(*f)) return f;
            }
        }
    }
    return std::nullopt;
}

}  // namespace

std::optional<DwarfAuxFile> loadDwarfAuxFile(const std::string& path) {
    std::error_code ec;
    const auto fsize = std::filesystem::file_size(path, ec);
    if (ec || fsize == 0 || fsize > kMaxAuxFileBytes) return std::nullopt;
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    DwarfAuxFile out;
    out.path = path;
    out.bytes.resize(static_cast<size_t>(fsize));
    if (!in.read(reinterpret_cast<char*>(out.bytes.data()),
                 static_cast<std::streamsize>(fsize)))
        return std::nullopt;
    const auto& d = out.bytes;
    if (d.size() < 52) return std::nullopt;
    if (d[0] != 0x7f || d[1] != 'E' || d[2] != 'L' || d[3] != 'F')
        return std::nullopt;
    const bool is64 = d[4] == 2;
    if (d[4] != 1 && !is64) return std::nullopt;
    if (d[5] != 1) return std::nullopt;  // little-endian only
    const auto rd16 = [&](size_t o) {
        return static_cast<uint64_t>(d[o]) |
               (static_cast<uint64_t>(d[o + 1]) << 8);
    };
    const auto rd32 = [&](size_t o) {
        uint64_t v = 0;
        for (int k = 0; k < 4; ++k) v |= uint64_t{d[o + k]} << (8 * k);
        return v;
    };
    const auto rd64 = [&](size_t o) {
        uint64_t v = 0;
        for (int k = 0; k < 8; ++k) v |= uint64_t{d[o + k]} << (8 * k);
        return v;
    };
    uint64_t shoff = 0, shentsize = 0, shnum = 0, shstrndx = 0;
    if (is64) {
        if (d.size() < 64) return std::nullopt;
        shoff = rd64(40);
        shentsize = rd16(58);
        shnum = rd16(60);
        shstrndx = rd16(62);
    } else {
        shoff = rd32(32);
        shentsize = rd16(46);
        shnum = rd16(48);
        shstrndx = rd16(50);
    }
    const uint64_t shent = is64 ? 64 : 40;
    if (shnum == 0 || shentsize < shent) return std::nullopt;
    // Overflow-safe section-table bound.
    if (shoff > d.size() || shnum > (d.size() - shoff) / shentsize)
        return std::nullopt;
    // Shdr field accessors: ELF32/ELF64 layouts differ; field ids are
    // 0=name(u32), 1=type(u32), 2=offset, 3=size.
    const auto shdrField = [&](uint64_t idx, int field) -> uint64_t {
        const size_t base = static_cast<size_t>(shoff + idx * shentsize);
        if (is64) {
            switch (field) {
                case 0: return rd32(base);
                case 1: return rd32(base + 4);
                case 2: return rd64(base + 24);
                default: return rd64(base + 32);
            }
        }
        switch (field) {
            case 0: return rd32(base);
            case 1: return rd32(base + 4);
            case 2: return rd32(base + 16);
            default: return rd32(base + 20);
        }
    };
    std::vector<uint8_t> shstr;
    if (shstrndx < shnum && shdrField(shstrndx, 1) != 8) {  // SHT_NOBITS
        const uint64_t so = shdrField(shstrndx, 2);
        const uint64_t ss = shdrField(shstrndx, 3);
        if (so <= d.size() && ss <= d.size() - so)
            shstr.assign(d.begin() + static_cast<size_t>(so),
                         d.begin() + static_cast<size_t>(so + ss));
    }
    const auto secName = [&](uint64_t idx) -> std::string {
        const uint64_t no = shdrField(idx, 0);
        if (no >= shstr.size()) return {};
        size_t e = static_cast<size_t>(no);
        while (e < shstr.size() && shstr[e]) ++e;
        return std::string(
            reinterpret_cast<const char*>(shstr.data() + no), e - no);
    };
    size_t debugSecs = 0;
    for (uint64_t i = 0; i < shnum; ++i) {
        const std::string nm = secName(i);
        if (nm.rfind(".debug", 0) != 0) continue;
        if (shdrField(i, 1) == 8) continue;  // SHT_NOBITS
        const uint64_t off = shdrField(i, 2);
        const uint64_t sz = shdrField(i, 3);
        if (sz == 0 || sz > kMaxAuxSectionBytes) continue;
        if (off > d.size() || sz > d.size() - off) continue;
        out.sections[nm] = std::span<const uint8_t>(
            d.data() + static_cast<size_t>(off), static_cast<size_t>(sz));
        ++debugSecs;
    }
    if (debugSecs == 0) return std::nullopt;
    return out;
}

std::vector<std::string> resolveDwoPaths(
    const std::string& dwoName, const std::string& compDir,
    const std::string& imagePath,
    const std::vector<std::string>& debugDirs) {
    std::vector<std::string> out;
    const auto add = [&](const std::string& raw) {
        const std::string p = normalizeDwoPath(raw);
        if (p.empty() || p == ".") return;
        if (std::find(out.begin(), out.end(), p) == out.end())
            out.push_back(p);
    };
    if (dwoName.empty()) return out;
    const std::string imgDir = dwoPathDir(imagePath);
    // Absolute dwo_name spellings collapse onto themselves through
    // joinDwoPath, so no special case is needed — the first candidate
    // slot already yields the verbatim absolute path.
    // 1. comp_dir/dwo_name (relative comp_dir anchors under image dir).
    if (!compDir.empty()) {
        if (dwoPathIsAbsolute(compDir))
            add(joinDwoPath(compDir, dwoName));
        else if (!imgDir.empty())
            add(joinDwoPath(joinDwoPath(imgDir, compDir), dwoName));
        else
            add(joinDwoPath(compDir, dwoName));
    }
    // 2. image directory, then its .debug/ subdirectory.
    if (!imgDir.empty()) {
        add(joinDwoPath(imgDir, dwoName));
        add(joinDwoPath(joinDwoPath(imgDir, ".debug"), dwoName));
    }
    // 3. debug-file directories — root-implied, so ".." escapes drop.
    for (const auto& dir : debugDirs) {
        if (dir.empty()) continue;
        const std::string cand = joinDwoPath(dir, dwoName);
        if (dwoPathWithin(dir, cand)) add(cand);
    }
    return out;
}

void loadDwoFiles(const DwarfInfo& info, const std::string& imagePath,
                  const std::vector<std::string>& debugDirs,
                  DwarfDwoFileSet& out) {
    std::vector<std::string> dirs = debugDirs;
    {
        auto envDirs = dwoEnvDebugDirs();
        dirs.insert(dirs.end(), envDirs.begin(), envDirs.end());
    }
    {
        std::vector<std::string> dd;
        for (const auto& d : dirs)
            if (std::find(dd.begin(), dd.end(), d) == dd.end())
                dd.push_back(d);
        dirs = std::move(dd);
    }
    std::unordered_set<std::string> seenNames;
    for (const auto& ref : info.dwoRefs) {
        if (ref.name.empty() || !seenNames.insert(ref.name).second)
            continue;
        if (out.files.size() >= kMaxDwoFiles) break;
        for (const auto& cand : resolveDwoPaths(ref.name, ref.compDir,
                                                imagePath, dirs)) {
            auto f = loadDwarfAuxFile(cand);
            if (!f || !dwoFileUsable(*f)) continue;
            out.files.push_back(std::move(*f));
            // NB: streams' spans point into files.back().bytes; vector
            // reallocation moves DwarfAuxFile but preserves the bytes
            // heap buffer, so earlier streams stay valid.
            out.streams.push_back(
                dwoStreamFromSections(out.files.back().sections));
            out.links.push_back({ref.name, cand});
            break;  // first existing candidate wins
        }
    }
}

DwarfInfo parseDwarf(const ElfFile& elf) {
    // Section lookup with split-DWARF fallback: when a producer emitted
    // .debug_*.dwo sections into the image (or the image IS a .dwo), the
    // suffixed names carry the real DIEs while the plain skeleton units
    // reference them by name. Prefer the plain sections; fall back per
    // section so a mixed image still yields what it can.
    const auto pick = [&](const char* name) -> std::span<const uint8_t> {
        if (const auto s = elf.sectionBytes(name)) return *s;
        const std::string dwo = std::string(name) + ".dwo";
        if (const auto s = elf.sectionBytes(dwo)) return *s;
        return {};
    };
    const auto infoSec = pick(".debug_info");
    const auto abbrevSec = pick(".debug_abbrev");
    const auto strSec = pick(".debug_str");
    const auto lineStrSec = pick(".debug_line_str");
    const auto lineSec = pick(".debug_line");
    const auto loclistsSec = pick(".debug_loclists");
    const auto locSec = pick(".debug_loc");
    const auto addrSec = pick(".debug_addr");
    const auto strOffsetsSec = pick(".debug_str_offsets");
    const auto rnglistsSec = pick(".debug_rnglists");
    const auto arangesSec = pick(".debug_aranges");
    // pick() already falls back to the ".dwo"-suffixed name, covering
    // .debug_names.dwo for split-DWARF images.
    const auto namesSec = pick(".debug_names");
    // DWARF4 type units: .debug_types is a separate section (DWARF5
    // moved them into .debug_info as DW_UT_type units). pick()'s
    // ".dwo" fallback also covers .debug_types.dwo for split images.
    const auto typesSec = pick(".debug_types");
    // .dwp package index sections are never ".dwo"-suffixed; parse them
    // whenever present so DwarfInfo::cuIndex/tuIndex expose the tables
    // even when no .dwo DIE sections accompany them.
    std::span<const uint8_t> cuIndexSec;
    std::span<const uint8_t> tuIndexSec;
    if (const auto s = elf.sectionBytes(".debug_cu_index")) cuIndexSec = *s;
    if (const auto s = elf.sectionBytes(".debug_tu_index")) tuIndexSec = *s;
    // Split-DWARF second stream: only when a plain skeleton .debug_info
    // coexists with .debug_info.dwo in the same image. When the image IS
    // a .dwp (or a lone .dwo), pick() already routed the .dwo sections
    // into the primary spans — parsing them again as `dwo` would
    // double-harvest every unit.
    const bool haveInImageDwo =
        static_cast<bool>(elf.sectionBytes(".debug_info")) &&
        static_cast<bool>(elf.sectionBytes(".debug_info.dwo"));
    DwarfDwoSections dwo;
    if (haveInImageDwo) {
        const auto dpick = [&](const char* name) -> std::span<const uint8_t> {
            const auto s = elf.sectionBytes(std::string(name) + ".dwo");
            return s ? *s : std::span<const uint8_t>{};
        };
        dwo.info = dpick(".debug_info");
        dwo.types = dpick(".debug_types");
        dwo.abbrev = dpick(".debug_abbrev");
        dwo.str = dpick(".debug_str");
        dwo.lineStr = dpick(".debug_line_str");
        dwo.line = dpick(".debug_line");
        dwo.loclists = dpick(".debug_loclists");
        dwo.addr = dpick(".debug_addr");
        dwo.loc = dpick(".debug_loc");
        dwo.strOffsets = dpick(".debug_str_offsets");
        dwo.rnglists = dpick(".debug_rnglists");
        dwo.names = dpick(".debug_names");
        dwo.aranges = dpick(".debug_aranges");
    }
    const auto runParse = [&](std::span<const DwarfDwoSections> extra) {
        return parseDwarfSections(
            infoSec, abbrevSec, strSec, lineStrSec, lineSec, loclistsSec,
            addrSec, locSec, strOffsetsSec, rnglistsSec, namesSec,
            arangesSec, cuIndexSec, tuIndexSec, dwo, extra, typesSec);
    };
    DwarfInfo info = runParse({});
    // Cross-file resolution: skeleton DW_AT_dwo_name references become
    // real files on disk. Only attempted when the image knows its own
    // path (ElfFile::load/loadRaw record it) and no in-image .dwo stream
    // already supplied the second unit stream — in-image sections win
    // because mixing them with file streams could double-harvest units.
    const std::string& imagePath = elf.sourcePath();
    if (!imagePath.empty() && !haveInImageDwo) {
        const bool havePrimary = !infoSec.empty() && !abbrevSec.empty();
        DwarfDwoFileSet files;
        if (!info.dwoRefs.empty())
            loadDwoFiles(info, imagePath, {}, files);
        // Last resort when no named .dwo resolved — or when the image
        // carries no .debug_info at all (stripped binary + separate
        // debug file via .gnu_debuglink/.build-id): adopt the linked
        // file's unit stream.
        if (files.streams.empty() &&
            (!info.dwoRefs.empty() || !havePrimary)) {
            if (auto aux = findLinkedDebugFile(elf, imagePath, {})) {
                files.files.push_back(std::move(*aux));
                files.streams.push_back(
                    dwoStreamFromSections(files.files.back().sections));
                files.links.push_back({"", files.files.back().path});
            }
        }
        if (!files.streams.empty()) {
            info = runParse(files.streams);
            info.dwoFiles = std::move(files.links);
        }
    }
    return info;
}

}  // namespace dc
