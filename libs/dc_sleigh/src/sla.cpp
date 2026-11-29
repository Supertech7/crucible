// dc_sleigh — compiled .sla spec reader. See include/dc/sla.hpp for the
// format documentation this implements (sources: Ghidra SlaFormat.java,
// PackedDecode.java/PackedEncode.java, decompile/cpp/slaformat.cc,
// compression.hh). Reader/inspection only — no p-code decode yet.
//
// zlib inflate is provided by the vendored miniz copy under
// libs/dc_sleigh/third_party/miniz (public domain; see its LICENSE).
// Ghidra's .sla v4 payload is a plain zlib stream (java.util.zip
// InflaterInputStream == zlib format, not raw deflate), which is exactly
// what mz_inflateInit()/mz_inflate() decode.

#include "dc/sla.hpp"

#include "miniz.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>

namespace dc::sleigh {
namespace {

// ---------------------------------------------------------------------------
// Element / attribute id -> name tables
// ---------------------------------------------------------------------------
//
// Transcribed verbatim from Ghidra's slaformat.cc (scope FORMAT_SCOPE=1).
// Ids are positional; keep sorted by id for readability. Unknown ids are
// legal (newer Ghidra) — lookups return "".

struct IdName {
    uint32_t id;
    const char* name;
};

// slaformat.cc: ElementId ELEM_* = ElementId("...", N, FORMAT_SCOPE)
constexpr IdName kElementNames[] = {
    {1, "const_real"},          {2, "varnode_tpl"},
    {3, "const_spaceid"},       {4, "const_handle"},
    {5, "op_tpl"},              {6, "mask_word"},
    {7, "pat_block"},           {8, "print"},
    {9, "pair"},                {10, "context_pat"},
    {11, "null"},               {12, "operand_exp"},
    {13, "operand_sym"},        {14, "operand_sym_head"},
    {15, "oper"},               {16, "decision"},
    {17, "opprint"},            {18, "instruct_pat"},
    {19, "combine_pat"},        {20, "constructor"},
    {21, "construct_tpl"},      {22, "scope"},
    {23, "varnode_sym"},        {24, "varnode_sym_head"},
    {25, "userop"},             {26, "userop_head"},
    {27, "tokenfield"},         {28, "var"},
    {29, "contextfield"},       {30, "handle_tpl"},
    {31, "const_relative"},     {32, "context_op"},
    {33, "sleigh"},             {34, "spaces"},
    {35, "sourcefiles"},        {36, "sourcefile"},
    {37, "space"},              {38, "symbol_table"},
    {39, "value_sym"},          {40, "value_sym_head"},
    {41, "context_sym"},        {42, "context_sym_head"},
    {43, "end_sym"},            {44, "end_sym_head"},
    {45, "space_other"},        {46, "space_unique"},
    {47, "and_exp"},            {48, "div_exp"},
    {49, "lshift_exp"},         {50, "minus_exp"},
    {51, "mult_exp"},           {52, "not_exp"},
    {53, "or_exp"},             {54, "plus_exp"},
    {55, "rshift_exp"},         {56, "sub_exp"},
    {57, "xor_exp"},            {58, "intb"},
    {59, "end_exp"},            {60, "next2_exp"},
    {61, "start_exp"},          {62, "epsilon_sym"},
    {63, "epsilon_sym_head"},   {64, "name_sym"},
    {65, "name_sym_head"},      {66, "nametab"},
    {67, "next2_sym"},          {68, "next2_sym_head"},
    {69, "start_sym"},          {70, "start_sym_head"},
    {71, "subtable_sym"},       {72, "subtable_sym_head"},
    {73, "valuemap_sym"},       {74, "valuemap_sym_head"},
    {75, "valuetab"},           {76, "varlist_sym"},
    {77, "varlist_sym_head"},   {78, "or_pat"},
    {79, "commit"},             {80, "const_start"},
    {81, "const_next"},         {82, "const_next2"},
    {83, "const_curspace"},     {84, "const_curspace_size"},
    {85, "const_flowref"},      {86, "const_flowref_size"},
    {87, "const_flowdest"},     {88, "const_flowdest_size"},
};

// slaformat.cc: AttributeId ATTRIB_* = AttributeId("...", N, FORMAT_SCOPE)
// (id 1 "content" is reserved and never emitted).
constexpr IdName kAttrNames[] = {
    {2, "val"},        {3, "id"},        {4, "space"},
    {5, "s"},          {6, "off"},       {7, "code"},
    {8, "mask"},       {9, "index"},     {10, "nonzero"},
    {11, "piece"},     {12, "name"},     {13, "scope"},
    {14, "startbit"},  {15, "size"},     {16, "table"},
    {17, "ct"},        {18, "minlen"},   {19, "base"},
    {20, "number"},    {21, "context"},  {22, "parent"},
    {23, "subsym"},    {24, "line"},     {25, "source"},
    {26, "length"},    {27, "first"},    {28, "plus"},
    {29, "shift"},     {30, "endbit"},   {31, "signbit"},
    {32, "endbyte"},   {33, "startbyte"},
    {34, "version"},   {35, "bigendian"},{36, "align"},
    {37, "uniqbase"},  {38, "maxdelay"}, {39, "uniqmask"},
    {40, "numsections"}, {41, "defaultspace"}, {42, "delay"},
    {43, "wordsize"},  {44, "physical"}, {45, "scopesize"},
    {46, "symbolsize"},{47, "varnode"},  {48, "low"},
    {49, "high"},      {50, "flow"},     {51, "contain"},
    {52, "i"},         {53, "numct"},    {54, "section"},
    {55, "labels"},
};

const char* lookupName(const IdName* table, size_t count, uint32_t id) {
    // Tables are small and sorted; linear scan keeps this dependency-free.
    for (size_t i = 0; i < count; ++i)
        if (table[i].id == id) return table[i].name;
    return "";
}

// ---------------------------------------------------------------------------
// Small reader over the decompressed packed stream
// ---------------------------------------------------------------------------

struct PackedCursor {
    std::string_view data;
    size_t pos = 0;

    bool eof() const { return pos >= data.size(); }
    uint8_t peek() const { return eof() ? 0 : static_cast<uint8_t>(data[pos]); }
    uint8_t get() {
        if (eof()) throw std::string("unexpected end of packed stream");
        return static_cast<uint8_t>(data[pos++]);
    }

    // PackedDecode::readInteger — `len` bytes of 7 bits each,
    // most-significant group first. len==0 yields 0 with no payload.
    uint64_t readInteger(unsigned len) {
        uint64_t res = 0;
        for (unsigned i = 0; i < len; ++i) {
            if (eof()) throw std::string("truncated integer payload");
            res = (res << 7) | (static_cast<uint64_t>(get()) & 0x7f);
        }
        return res;
    }

    // Read an element/attribute id following a header byte whose low 5
    // bits and extend flag are already consumed conceptually — i.e. pass
    // the header byte; returns the full id and advances past the
    // optional extension byte.
    uint32_t readId(uint8_t header) {
        uint32_t id = header & kSlaIdMask;
        if (header & kSlaTagExtend) {
            if (eof()) throw std::string("truncated extended element id");
            id = (id << 7) | (static_cast<uint32_t>(get()) & 0x7f);
        }
        return id;
    }
};

std::string offStr(uint64_t off) {
    char buf[48];
    std::snprintf(buf, sizeof(buf), "packed offset %llu",
                  static_cast<unsigned long long>(off));
    return buf;
}

// Parse one attribute (cursor positioned at its header byte).
SlaAttr parseAttr(PackedCursor& cur, uint64_t headerOff) {
    const uint8_t header = cur.get();
    SlaAttr a;
    a.id = cur.readId(header);
    if (cur.eof()) throw std::string("truncated attribute type byte");
    const uint8_t typeByte = cur.get();
    const unsigned typeCode = typeByte >> 4;
    const unsigned lenCode = typeByte & 0x0f;

    switch (typeCode) {
        case 1:  // boolean — lenCode is the value, no payload
            a.type = SlaAttrType::Bool;
            a.boolValue = (lenCode != 0);
            return a;
        case 2:  // signed integer, non-negative
        case 3:  // signed integer, stored negated
        case 4:  // unsigned integer
        case 5: {  // address-space index (integer payload)
            if (lenCode > 10)
                throw std::string("attribute integer length code ") +
                    std::to_string(lenCode) + " at " + offStr(headerOff) +
                    " is not encodable";
            const uint64_t mag = cur.readInteger(lenCode);
            if (typeCode == 2) {
                a.type = SlaAttrType::SIntPositive;
                if (mag > static_cast<uint64_t>(INT64_MAX))
                    throw std::string("signed attribute overflows int64 at ") +
                        offStr(headerOff);
                a.sintValue = static_cast<int64_t>(mag);
            } else if (typeCode == 3) {
                a.type = SlaAttrType::SIntNegative;
                // -mag in two's complement; mag == 2^63 -> INT64_MIN.
                const uint64_t neg = 0ull - mag;
                std::memcpy(&a.sintValue, &neg, sizeof(neg));
            } else if (typeCode == 4) {
                a.type = SlaAttrType::UInt;
                a.uintValue = mag;
            } else {
                a.type = SlaAttrType::AddressSpace;
                a.uintValue = mag;
            }
            return a;
        }
        case 6:  // special address space — lenCode IS the code
            a.type = SlaAttrType::SpecialSpace;
            a.specialSpace = lenCode;
            return a;
        case 7: {  // string: lenCode bytes encode the length, then bytes
            a.type = SlaAttrType::String;
            if (lenCode > 10)
                throw std::string("string length field too long at ") +
                    offStr(headerOff);
            const uint64_t slen = cur.readInteger(lenCode);
            if (slen > cur.data.size() - cur.pos)
                throw std::string("string attribute overruns packed stream at ") +
                    offStr(headerOff);
            a.str.assign(cur.data.substr(cur.pos,
                                         static_cast<size_t>(slen)));
            cur.pos += static_cast<size_t>(slen);
            return a;
        }
        default:
            throw std::string("unknown attribute type code ") +
                std::to_string(typeCode) + " for attribute id " +
                std::to_string(a.id) + " at " + offStr(headerOff);
    }
}

// Parse the whole packed stream into `roots`. Throws std::string with an
// offset-annotated diagnostic on malformed input.
std::vector<std::unique_ptr<SlaElement>> parsePacked(
    std::string_view packed, uint64_t& elementTotal,
    uint64_t& attrTotal, uint64_t& maxDepth,
    std::unordered_map<uint32_t, uint64_t>& elementCounts,
    std::unordered_map<uint32_t, uint64_t>& attrCounts) {
    PackedCursor cur{packed, 0};
    std::vector<std::unique_ptr<SlaElement>> roots;
    std::vector<SlaElement*> stack;
    constexpr size_t kMaxDepth = 1u << 20;   // ~1M; input-bounded anyway
    constexpr uint64_t kMaxElements = 8ull << 20;  // 8M nodes hard cap

    while (!cur.eof()) {
        const uint64_t tokOff = cur.pos;
        const uint8_t b = cur.peek();
        const uint8_t tag = b & kSlaTagMask;
        if (tag == kSlaTagElementStart) {
            const uint8_t header = cur.get();
            auto el = std::make_unique<SlaElement>();
            el->id = cur.readId(header);
            el->offset = tokOff;
            SlaElement* raw = el.get();
            if (stack.empty()) {
                roots.push_back(std::move(el));
            } else {
                stack.back()->children.push_back(std::move(el));
            }
            stack.push_back(raw);
            ++elementTotal;
            ++elementCounts[raw->id];
            if (elementTotal > kMaxElements)
                throw std::string("element count exceeds sanity cap");
            if (stack.size() > kMaxDepth)
                throw std::string("element nesting depth exceeds cap at ") +
                    offStr(tokOff);
            maxDepth = std::max<uint64_t>(maxDepth, stack.size());
            // Attributes follow the START header, before any child.
            while (!cur.eof() &&
                   (cur.peek() & kSlaTagMask) == kSlaTagAttribute) {
                const uint64_t aOff = cur.pos;
                SlaAttr a = parseAttr(cur, aOff);
                ++attrTotal;
                ++attrCounts[a.id];
                raw->attrs.push_back(std::move(a));
            }
        } else if (tag == kSlaTagElementEnd) {
            const uint8_t header = cur.get();
            const uint32_t id = cur.readId(header);
            if (stack.empty())
                throw std::string("element end without matching start at ") +
                    offStr(tokOff);
            if (stack.back()->id != id)
                throw std::string("element end id ") + std::to_string(id) +
                    " does not match open element " +
                    std::to_string(stack.back()->id) + " at " +
                    offStr(tokOff);
            stack.pop_back();
        } else if (tag == kSlaTagAttribute) {
            throw std::string("attribute outside element body at ") +
                offStr(tokOff);
        } else {
            throw std::string("invalid token byte 0x") +
                [&] {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "%02x", b);
                    return std::string(buf);
                }() +
                " at " + offStr(tokOff);
        }
    }
    if (!stack.empty())
        throw std::string("unterminated element id ") +
            std::to_string(stack.back()->id) + " (opened at offset " +
            std::to_string(stack.back()->offset) + ")";
    return roots;
}

// zlib-inflate `src` (the bytes after the 4-byte .sla header) into a
// std::string, enforcing SlaFormat.MAX_FILE_SIZE on the OUTPUT.
Result<std::string> inflatePacked(std::string_view src) {
    mz_stream strm{};
    if (mz_inflateInit(&strm) != MZ_OK)
        return Result<std::string>::failure("miniz inflateInit failed");
    strm.next_in = reinterpret_cast<const unsigned char*>(src.data());
    strm.avail_in = static_cast<mz_uint>(src.size());

    std::string out;
    out.reserve(1u << 20);
    std::vector<uint8_t> chunk(256u * 1024u);
    int status = MZ_OK;
    for (;;) {
        strm.next_out = chunk.data();
        strm.avail_out = static_cast<mz_uint>(chunk.size());
        status = mz_inflate(&strm, MZ_NO_FLUSH);
        const size_t produced = chunk.size() - strm.avail_out;
        if (produced) {
            if (out.size() + produced > kSlaMaxPackedBytes) {
                mz_inflateEnd(&strm);
                return Result<std::string>::failure(
                    "uncompressed .sla payload exceeds 16 MiB "
                    "(SlaFormat.MAX_FILE_SIZE)");
            }
            out.append(reinterpret_cast<const char*>(chunk.data()), produced);
        }
        if (status == MZ_STREAM_END) break;
        if (status != MZ_OK) {
            mz_inflateEnd(&strm);
            return Result<std::string>::failure(
                "zlib inflate failed (status " + std::to_string(status) +
                ") — corrupt .sla payload");
        }
        if (produced == 0 && strm.avail_in == 0) {
            mz_inflateEnd(&strm);
            return Result<std::string>::failure(
                "truncated zlib stream in .sla payload");
        }
    }
    mz_inflateEnd(&strm);
    return Result<std::string>::success(std::move(out));
}

// Walk an element subtree collecting every element that carries a string
// ATTRIB_NAME into `symbols` (kind = element name).
void collectSymbols(const SlaElement& el, std::vector<SlaSymbol>& out) {
    for (const auto& c : el.children) {
        if (const SlaAttr* name = c->attr(kSlaAttrName);
            name && name->type == SlaAttrType::String) {
            SlaSymbol s;
            s.ordinal = out.size();
            s.elemId = c->id;
            s.kind = slaElementName(c->id);
            if (s.kind.empty()) {
                char buf[24];
                std::snprintf(buf, sizeof(buf), "elem_%u", c->id);
                s.kind = buf;
            }
            s.name = name->str;
            s.offset = c->offset;
            out.push_back(std::move(s));
        }
        collectSymbols(*c, out);
    }
}

// Extract the ELEM_SPACES children (id 37/46) into file.spaces.
void collectSpaces(const SlaElement& spacesEl, SlaFile& file) {
    for (const auto& c : spacesEl.children) {
        if (c->id != kSlaElemSpace && c->id != kSlaElemSpaceUnique)
            continue;  // space_other and unknown tags: counted in histogram
        SlaSpace sp;
        sp.kind = slaElementName(c->id);
        if (const SlaAttr* a = c->attr(kSlaAttrName);
            a && a->type == SlaAttrType::String)
            sp.name = a->str;
        if (const SlaAttr* a = c->attr(kSlaAttrIndex);
            a && (a->type == SlaAttrType::SIntPositive ||
                  a->type == SlaAttrType::SIntNegative ||
                  a->type == SlaAttrType::UInt))
            sp.index = a->type == SlaAttrType::UInt ? (int64_t)a->uintValue
                                                  : a->sintValue;
        if (const SlaAttr* a = c->attr(kSlaAttrDelay);
            a && (a->type == SlaAttrType::SIntPositive ||
                  a->type == SlaAttrType::SIntNegative))
            sp.delay = a->sintValue;
        if (const SlaAttr* a = c->attr(kSlaAttrSize);
            a && (a->type == SlaAttrType::SIntPositive ||
                  a->type == SlaAttrType::SIntNegative))
            sp.sizeBytes = a->sintValue;
        if (const SlaAttr* a = c->attr(kSlaAttrWordSize);
            a && (a->type == SlaAttrType::SIntPositive ||
                  a->type == SlaAttrType::SIntNegative ||
                  a->type == SlaAttrType::UInt))
            sp.wordSize = a->type == SlaAttrType::UInt
                              ? (int64_t)a->uintValue
                              : a->sintValue;
        file.spaces.push_back(std::move(sp));
    }
}

}  // namespace

const char* slaElementName(uint32_t id) {
    return lookupName(kElementNames, std::size(kElementNames), id);
}
const char* slaAttrName(uint32_t id) {
    return lookupName(kAttrNames, std::size(kAttrNames), id);
}

const SlaAttr* SlaElement::attr(uint32_t attrId) const {
    for (const auto& a : attrs)
        if (a.id == attrId) return &a;
    return nullptr;
}
const SlaElement* SlaElement::child(uint32_t elemId) const {
    for (const auto& c : children)
        if (c->id == elemId) return c.get();
    return nullptr;
}

std::string SlaFile::describe() const {
    char buf[512];
    std::snprintf(
        buf, sizeof(buf),
        "sla v%u (%s, %llu packed bytes): %llu elements in %zu kinds, "
        "%llu attributes, %zu symbols, %zu spaces, %llu sourcefiles",
        version, zlibCompressed ? "zlib" : "raw-packed",
        static_cast<unsigned long long>(packedBytes),
        static_cast<unsigned long long>(elementTotal),
        elementCounts.size(),
        static_cast<unsigned long long>(attrTotal),
        symbols.size(), spaces.size(),
        static_cast<unsigned long long>(sourceFileCount));
    return buf;
}

Result<SlaFile> parseSla(std::string_view bytes) {
    SlaFile file;
    file.sourceBytes = bytes.size();

    if (bytes.size() < 4)
        return Result<SlaFile>::failure(
            ".sla file too short for header (need 'sla'+version, "
            "got " +
            std::to_string(bytes.size()) + " bytes)");
    if (bytes[0] != kSlaMagic0 || bytes[1] != kSlaMagic1 ||
        bytes[2] != kSlaMagic2)
        return Result<SlaFile>::failure(
            "missing .sla magic ('sla') — not a compiled SLEIGH spec");
    const uint32_t version =
        static_cast<uint8_t>(bytes[3]);
    if (version < 1 || version > kSlaFormatVersionCurrent) {
        return Result<SlaFile>::failure(
            "unsupported .sla format version " + std::to_string(version) +
            " (reader knows v1-v" +
            std::to_string(kSlaFormatVersionCurrent) +
            "; newer Ghidra .sla files are not yet supported)");
    }
    file.version = version;
    file.zlibCompressed = (version == kSlaFormatVersionCurrent);

    // Payload: v4 is a zlib stream; v1-3 are the raw packed stream
    // (inferred — see header docs; Ghidra itself only accepts v4).
    std::string inflated;
    std::string_view packed;
    if (file.zlibCompressed) {
        auto inf = inflatePacked(bytes.substr(4));
        if (!inf) return Result<SlaFile>::failure(inf.error);
        inflated = std::move(inf.value);
        packed = inflated;
    } else {
        packed = bytes.substr(4);
    }
    file.packedBytes = packed.size();
    if (packed.empty())
        return Result<SlaFile>::failure("empty packed payload in .sla file");

    try {
        auto roots = parsePacked(packed, file.elementTotal, file.attrTotal,
                                 file.maxDepth, file.elementCounts,
                                 file.attrCounts);
        if (roots.empty() || roots.front()->id != kSlaElemSleigh)
            return Result<SlaFile>::failure(
                "packed stream does not begin with the <sleigh> root "
                "element (id 33) — corrupt or foreign .sla payload");

        file.sleigh = std::move(*roots.front());

        // ELEM_SLEIGH attributes (SleighLanguage.decode order/names).
        for (const SlaAttr& a : file.sleigh.attrs) {
            switch (a.id) {
                case kSlaAttrVersion:
                    file.specVersion = a.type == SlaAttrType::SIntPositive ||
                                               a.type == SlaAttrType::SIntNegative
                                           ? a.sintValue
                                           : static_cast<int64_t>(a.uintValue);
                    break;
                case kSlaAttrBigEndian:
                    file.bigEndian = a.boolValue;
                    break;
                case kSlaAttrAlign:
                    file.align = a.type == SlaAttrType::UInt ? a.uintValue
                                                            : (uint64_t)a.sintValue;
                    break;
                case kSlaAttrUniqBase:
                    file.uniqBase = a.uintValue;
                    break;
                case kSlaAttrUniqMask:
                    file.uniqMask = a.uintValue;
                    break;
                case kSlaAttrNumSections:
                    file.numSections = a.uintValue;
                    break;
                default:
                    break;  // unknown sleigh attrs: histogram only
            }
        }

        // Children of <sleigh>: sourcefiles, spaces, symbol_table.
        for (const auto& c : file.sleigh.children) {
            if (c->id == kSlaElemSpaces) {
                if (const SlaAttr* a = c->attr(kSlaAttrDefaultSpace);
                    a && a->type == SlaAttrType::String)
                    file.defaultSpace = a->str;
                collectSpaces(*c, file);
            } else if (c->id == kSlaElemSourceFiles) {
                for (const auto& sf : c->children)
                    if (sf->id == kSlaElemSourceFile) ++file.sourceFileCount;
            } else if (c->id == kSlaElemSymbolTable) {
                collectSymbols(*c, file.symbols);
            }
            // Any other top-level child (e.g. future elements) is left
            // in file.sleigh.children and counted in elementCounts —
            // skipped-with-count, never misinterpreted.
        }
    } catch (const std::string& e) {
        return Result<SlaFile>::failure(e);
    }
    return Result<SlaFile>::success(std::move(file));
}

Result<SlaFile> parseSlaFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f)
        return Result<SlaFile>::failure("cannot open '" + path + "'");
    const std::streamoff sz = f.tellg();
    if (sz < 0)
        return Result<SlaFile>::failure("cannot size '" + path + "'");
    // Sanity cap: .sla payloads are <= ~16 MiB unpacked; compressed input
    // should be far smaller. 256 MiB is generous headroom.
    if (static_cast<uint64_t>(sz) > (256ull << 20))
        return Result<SlaFile>::failure("'" + path +
                                        "' exceeds 256 MiB size cap");
    std::string bytes(static_cast<size_t>(sz), '\0');
    f.seekg(0);
    f.read(bytes.data(), sz);
    if (!f)
        return Result<SlaFile>::failure("failed reading '" + path + "'");
    return parseSla(bytes);
}

}  // namespace dc::sleigh
