#pragma once

// dc_sleigh — compiled .sla spec READER (inspection only, first increment).
//
// WHAT THIS IS
// ------------
// A reader for Ghidra's compiled SLEIGH spec format (".sla" files — what
// the `sleigh` compiler emits when it compiles a .slaspec/.sinc/.pspec
// into the binary spec Ghidra loads at runtime). This increment parses
// the container and the "packed element/attribute" payload into an
// inspectable tree and extracts the symbol/space inventory. It does NOT
// decode p-code or produce a SleighSpec — that is the follow-on lane.
//
// FILE LAYOUT (verified against Ghidra source)
// --------------------------------------------
// References:
//   * Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/pcode/utils/
//     SlaFormat.java — FORMAT_VERSION=4, MAX_FILE_SIZE=1<<24,
//     writeSlaHeader()/isSlaFormat()/buildDecoder().
//   * Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/
//     pcode/PackedDecode.java + PackedEncode.java — the packed wire format.
//   * Ghidra/Features/Decompiler/src/decompile/cpp/slaformat.{hh,cc},
//     compression.{hh,cc} — same constants/format on the C++ runtime side.
//
//   bytes 0..2   : 's' 'l' 'a'
//   byte  3      : format version (current Ghidra = 4)
//   bytes 4..end : version 4 -> a single zlib/deflate stream (RFC 1950;
//                  java.util.zip.InflaterInputStream on the Java side,
//                  zlib inflate() on the C++ side). Decompressed payload
//                  is the "packed" element stream, capped at 16 MiB
//                  (SlaFormat.MAX_FILE_SIZE — enforced here too).
//                  versions 1..3 -> the packed element stream stored
//                  RAW (no compression). This is inferred from the
//                  version history note ("Version 4: Compressed and
//                  packed file format" — i.e. 1-3 were packed-only);
//                  current Ghidra only accepts v4 (.sla files with other
//                  versions are recompiled from source), so the 1-3 path
//                  is implemented but UNVERIFIED against real files.
//   versions >4  : rejected — newer than anything this reader knows.
//
// PACKED ELEMENT STREAM (PackedDecode/PackedEncode)
// --------------------------------------------------
// Every token starts with a header byte: bits 7-6 select the token kind,
// bit 5 extends the id, bits 4-0 hold the low id bits:
//   01xxxxxx (0x40)  element START ; 10xxxxxx (0x80) element END ;
//   11xxxxxx (0xC0)  attribute. 0xxxxxxx is invalid (format guarantees
//   nonzero bytes at token boundaries).
//   id: if bit5 set, a second byte follows carrying the low 7 bits
//   (id = (first5 << 7) | (second & 0x7f)); else id = first5.
// Element body order: START id, then zero or more attributes, then
// child elements, then END id (same id).
//
// Attribute: header byte (same id encoding, kind bits = 0xC0), then a
// "type byte" ttttllll: tttt = type code, llll = length code.
//   type 1 bool        : llll is the value (0=false, nonzero=true); no payload
//   type 2 sint >= 0   : llll = count of 7-bit big-endian bytes follow
//   type 3 sint < 0    : same, value stored negated (magnitude)
//   type 4 uint        : same integer encoding, unsigned
//   type 5 addrspace   : integer payload = address-space index
//   type 6 specialspace: llll IS the code (0=stack 1=join 2=fspec
//                        3=iop 4=spacebase); no payload
//   type 7 string      : llll bytes encode the UTF-8 string LENGTH as a
//                        7-bit integer, then that many raw bytes follow
// Integer payload bytes are 7 bits each, big-endian significance,
// high bit set as a marker (encoder always sets it; decoder masks it
// off — we mask too, matching PackedDecode::readInteger).
//
// TOP-LEVEL CONTENT (SleighLanguage.decode, verified)
// ---------------------------------------------------
// The packed stream's first element MUST be ELEM_SLEIGH (id 33). Its
// attributes carry the spec-level facts: version(34), bigendian(35),
// align(36), uniqbase(37), uniqmask(39), numsections(40). Children, in
// order: ELEM_SOURCEFILES(35), ELEM_SPACES(34) — whose children are
// ELEM_SPACE_OTHER(45, required first, skipped by Ghidra) then
// ELEM_SPACE(37)/ELEM_SPACE_UNIQUE(46) register/data spaces — and
// ELEM_SYMBOL_TABLE(38), the constructor/pattern/symbol decision tree.
// p-code itself is NOT in this file as such: constructors are stored as
// packed op templates (ELEM_CONSTRUCTOR/ELEM_OP_TPL/... elements with
// ATTRIB_* operands) that the runtime resolves against p-code opcodes.
// Decoding that is the deferred lane.
//
// ELEMENT/ATTRIBUTE IDS
// ---------------------
// Ids are NOT self-describing; they are assigned in SlaFormat.java /
// slaformat.cc (scope FORMAT_SCOPE=1). The full id->name tables are
// embedded in sla.cpp (kElementNames/kAttrNames) so diagnostics read
// "symbol_table" rather than "38". Unknown ids (newer Ghidra) still
// parse — they are counted and skippable, never misinterpreted.

#include "dc/result.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace dc::sleigh {

// ---------------------------------------------------------------------------
// Wire constants (PackedDecode / slaformat.cc)
// ---------------------------------------------------------------------------

inline constexpr uint8_t kSlaMagic0 = 's';
inline constexpr uint8_t kSlaMagic1 = 'l';
inline constexpr uint8_t kSlaMagic2 = 'a';
inline constexpr uint32_t kSlaFormatVersionCurrent = 4;  // SlaFormat.FORMAT_VERSION
inline constexpr uint32_t kSlaMaxPackedBytes = 1u << 24; // SlaFormat.MAX_FILE_SIZE (16 MiB uncompressed)

// Header-byte tag bits.
inline constexpr uint8_t kSlaTagMask = 0xc0;
inline constexpr uint8_t kSlaTagElementStart = 0x40;
inline constexpr uint8_t kSlaTagElementEnd = 0x80;
inline constexpr uint8_t kSlaTagAttribute = 0xc0;
inline constexpr uint8_t kSlaTagExtend = 0x20;
inline constexpr uint8_t kSlaIdMask = 0x1f;

// Attribute type codes (PackedDecode.TYPECODE_*).
enum class SlaAttrType : uint8_t {
    Bool = 1,
    SIntPositive = 2,
    SIntNegative = 3,
    UInt = 4,
    AddressSpace = 5,
    SpecialSpace = 6,
    String = 7,
};

// Well-known element/attribute ids (slaformat.cc). Only the ones the
// reader itself interprets are named here; the full tables live behind
// slaElementName()/slaAttrName().
inline constexpr uint32_t kSlaElemSleigh = 33;          // "sleigh"
inline constexpr uint32_t kSlaElemSpaces = 34;          // "spaces"
inline constexpr uint32_t kSlaElemSourceFiles = 35;     // "sourcefiles"
inline constexpr uint32_t kSlaElemSourceFile = 36;      // "sourcefile"
inline constexpr uint32_t kSlaElemSpace = 37;           // "space"
inline constexpr uint32_t kSlaElemSymbolTable = 38;     // "symbol_table"
inline constexpr uint32_t kSlaElemSpaceOther = 45;      // "space_other"
inline constexpr uint32_t kSlaElemSpaceUnique = 46;     // "space_unique"

inline constexpr uint32_t kSlaAttrVal = 2;              // "val"
inline constexpr uint32_t kSlaAttrId = 3;               // "id"
inline constexpr uint32_t kSlaAttrSpace = 4;            // "space"
inline constexpr uint32_t kSlaAttrName = 12;            // "name"
inline constexpr uint32_t kSlaAttrIndex = 9;            // "index"
inline constexpr uint32_t kSlaAttrSize = 15;            // "size"
inline constexpr uint32_t kSlaAttrVersion = 34;         // "version"
inline constexpr uint32_t kSlaAttrBigEndian = 35;       // "bigendian"
inline constexpr uint32_t kSlaAttrAlign = 36;           // "align"
inline constexpr uint32_t kSlaAttrUniqBase = 37;        // "uniqbase"
inline constexpr uint32_t kSlaAttrMaxDelay = 38;        // "maxdelay"
inline constexpr uint32_t kSlaAttrUniqMask = 39;        // "uniqmask"
inline constexpr uint32_t kSlaAttrNumSections = 40;     // "numsections"
inline constexpr uint32_t kSlaAttrDefaultSpace = 41;    // "defaultspace"
inline constexpr uint32_t kSlaAttrDelay = 42;           // "delay"
inline constexpr uint32_t kSlaAttrWordSize = 43;        // "wordsize"

// Special-space codes (PackedDecode.SPECIALSPACE_*).
inline constexpr uint32_t kSlaSpecialStack = 0;
inline constexpr uint32_t kSlaSpecialJoin = 1;
inline constexpr uint32_t kSlaSpecialFspec = 2;
inline constexpr uint32_t kSlaSpecialIop = 3;
inline constexpr uint32_t kSlaSpecialSpaceBase = 4;

// ---------------------------------------------------------------------------
// Parsed model
// ---------------------------------------------------------------------------

// One attribute of an element. `type` is the wire type code; only the
// fields relevant to that type are meaningful:
//   Bool            -> boolValue
//   SIntPositive/   -> sintValue (sign applied)
//   SIntNegative
//   UInt/AddressSpace -> uintValue (AddressSpace: address-space index)
//   SpecialSpace    -> specialSpace code
//   String          -> str (raw UTF-8 bytes; not validated)
struct SlaAttr {
    uint32_t id = 0;
    SlaAttrType type = SlaAttrType::UInt;
    bool boolValue = false;
    int64_t sintValue = 0;
    uint64_t uintValue = 0;
    uint32_t specialSpace = 0;
    std::string str;
};

// One packed element. Children are owned; walk via children[i].
struct SlaElement {
    uint32_t id = 0;                 // element id (see slaElementName)
    uint64_t offset = 0;             // byte offset of the START header
                                     // within the DECOMPRESSED packed
                                     // stream (0 for synthetic roots)
    std::vector<SlaAttr> attrs;
    std::vector<std::unique_ptr<SlaElement>> children;

    // First attribute with this id, or nullptr. (The format does not
    // forbid duplicate attribute ids; callers get the first, matching
    // PackedDecode's findMatchingAttribute which scans in order.)
    const SlaAttr* attr(uint32_t attrId) const;
    // First child element with this id, or nullptr.
    const SlaElement* child(uint32_t elemId) const;
};

// An address-space / register-space declaration (ELEM_SPACE /
// ELEM_SPACE_UNIQUE child of ELEM_SPACES). `kind` is the element name
// ("space" | "space_unique"). Fields absent in the file stay default.
struct SlaSpace {
    std::string name;
    int64_t index = 0;          // ATTRIB_INDEX (space unique number)
    int64_t delay = -1;         // ATTRIB_DELAY (-1 = none recorded)
    int64_t sizeBytes = 0;      // ATTRIB_SIZE (bytes per addressable unit... see note)
    int64_t wordSize = 1;       // ATTRIB_WORDSIZE
    std::string kind;           // element name
};

// A named symbol element: any element inside ELEM_SYMBOL_TABLE carrying
// a string ATTRIB_NAME. `kind` is the element name (e.g. "subtable_sym",
// "name_sym", "varnode_sym", "constructor", ...). Symbols are recorded
// in document order; `ordinal` is the running index.
struct SlaSymbol {
    uint64_t ordinal = 0;
    uint32_t elemId = 0;
    std::string kind;           // slaElementName(elemId)
    std::string name;           // ATTRIB_NAME string
    uint64_t offset = 0;        // packed-stream offset of the element
};

// The parsed .sla file.
struct SlaFile {
    uint32_t version = 0;              // header version byte (1..4 accepted)
    bool zlibCompressed = false;       // true for v4, false for v1-3
    uint64_t sourceBytes = 0;          // total file size
    uint64_t packedBytes = 0;          // decompressed packed-stream size

    // ELEM_SLEIGH attributes (spec-level facts). specVersion is the
    // ATTRIB_VERSION payload — Ghidra requires it to equal the file
    // FORMAT_VERSION; we record it but do not hard-fail on mismatch
    // (older files may carry older spec versions legitimately... v4
    // files always carry 4; a mismatch is surfaced via describe()).
    int64_t specVersion = -1;
    bool bigEndian = false;
    uint64_t align = 1;
    uint64_t uniqBase = 0;
    uint64_t uniqMask = 0;
    uint64_t numSections = 0;
    std::string defaultSpace;

    SlaElement sleigh;                 // the ELEM_SLEIGH root element
                                       // (empty id==0 if absent — parse
                                       // requires it, so always set on
                                       // success)
    std::vector<SlaSpace> spaces;      // ELEM_SPACES children
    uint64_t sourceFileCount = 0;      // ELEM_SOURCEFILE children of
                                       // ELEM_SOURCEFILES
    std::vector<SlaSymbol> symbols;    // named elements under
                                       // ELEM_SYMBOL_TABLE

    // Histogram of every element/attribute id seen in the packed
    // stream (includes ids with no registered name — future Ghidra
    // versions). Keyed by numeric id.
    std::unordered_map<uint32_t, uint64_t> elementCounts;
    std::unordered_map<uint32_t, uint64_t> attrCounts;
    uint64_t elementTotal = 0;
    uint64_t attrTotal = 0;
    uint64_t maxDepth = 0;

    // One-line inventory for diagnostics, e.g.
    //   "sla v4: 1234 elements (56 kinds), 87 symbols, 5 spaces,
    //    214 attrs — p-code decode not yet supported"
    std::string describe() const;
};

// Element/attribute id -> registered name ("symbol_table", "name", ...).
// Returns "" for ids not in the table (unknown/future ids are legal —
// they are counted, not rejected).
const char* slaElementName(uint32_t id);
const char* slaAttrName(uint32_t id);

// Parse an in-memory .sla file image. `bytes` is the WHOLE file
// including the 'sla'+version header. Never throws; malformed input
// returns Result::failure with an offset-annotated diagnostic.
Result<SlaFile> parseSla(std::string_view bytes);

// Read + parse a .sla file from disk. I/O failures are Result::error.
Result<SlaFile> parseSlaFile(const std::string& path);

}  // namespace dc::sleigh
