#pragma once

#include "dc/result.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace dc {

// PDB 7.0 (MSF "Microsoft C/C++ MSF 7.00") parser. Recovers what a
// decompiler needs from an MSVC Program Database for a PE image:
//
//   - MSF container: magic, block size, stream directory, stream index.
//   - PDB info stream (stream 1): signature, age, GUID, feature flags.
//   - DBI stream (stream 3): module list (object file names), section
//     contributions (section:offset:size -> module mapping), optional
//     debug-header stream table.
//   - Symbol record stream (DBI SymRecordStream): S_PUB32 public symbols
//     and S_GPROC32/S_LPROC32/S_GDATA32/S_LDATA32 function/data symbols
//     with section:offset locations.
//   - PE section headers embedded in the PDB (DBI optional debug header
//     "SectionHdr" stream) when present.
//   - TPI stream (stream 2): best-effort type records (structs, unions,
//     enums, pointers, arrays, functions, modifiers, arglists, bitfields)
//     decoded into a PdbType tree.
//
// All integer fields are little-endian. Parsing is fully bounds-checked;
// malformed or truncated input produces a Result error (container level)
// or simply yields empty/partial sub-results (stream level) — never an
// exception and never an out-of-bounds read.
//
// RVA mapping: PDB symbols are section:offset pairs. `sections()` exposes
// the PE section headers when the PDB embeds them (SectionHdr debug
// stream); `rvaOf()`/`imageOffsetOf()` convert using either those or a
// caller-supplied section table via setPeSections(). Section numbers in
// PDB records are 1-based and match PE section-table order.

// One PE/COFF section header (40 bytes on disk).
struct PdbSection {
    std::string name;              // up to 8 bytes, NUL-trimmed
    uint32_t virtualSize = 0;
    uint32_t virtualAddress = 0;   // RVA of section start
    uint32_t sizeOfRawData = 0;
    uint32_t pointerToRawData = 0;
    uint32_t characteristics = 0;
};

// One module record from the DBI module-info substream.
struct PdbModule {
    uint32_t index = 0;            // 0-based ordinal in module list
    uint32_t modi = 0;             // module index field from the record
    std::string name;              // module name
    std::string objectFile;        // contributing object file path
    uint16_t debugStream = 0;      // module debug info stream index
    uint32_t symbolBytes = 0;
    uint32_t c13Bytes = 0;
    uint32_t fileCount = 0;
};

// One section contribution from the DBI section-contribution substream.
struct PdbSectionContribution {
    uint16_t section = 0;          // 1-based section number
    uint32_t offset = 0;           // offset within the section
    uint32_t size = 0;             // contribution size in bytes
    uint32_t characteristics = 0;  // COFF characteristics
    uint32_t module = 0;           // 0-based module ordinal
    uint32_t dataCrc = 0;
    uint32_t relocCrc = 0;
};

// One decoded symbol record (S_PUB32, S_GPROC32, S_LPROC32, S_GDATA32,
// S_LDATA32). `section`/`offset` locate the symbol inside the PE image;
// use rvaOf() to get an RVA.
struct PdbSymbol {
    enum class Kind : uint8_t {
        Public,     // S_PUB32
        Procedure,  // S_GPROC32 / S_LPROC32
        Data,       // S_GDATA32 / S_LDATA32
        Other,
    };

    Kind kind = Kind::Other;
    uint16_t recordKind = 0;       // raw symbol record kind
    std::string name;
    uint32_t offset = 0;           // offset within section
    uint16_t section = 0;          // 1-based section number
    uint32_t flags = 0;            // PUB32 flags / DATA32 TI+segment
    uint32_t codeSize = 0;         // procedures only
};

// Classification of a TPI type record.
enum class PdbTypeKind : uint8_t {
    Unknown,
    Void,
    Simple,       // built-in scalar (char/int/float/...)
    Pointer,
    Modifier,     // const/volatile/...
    Array,
    Struct,       // LF_STRUCTURE / LF_CLASS / LF_INTERFACE
    Union,
    Enum,
    Function,     // LF_PROCEDURE
    MemberFunction, // LF_MFUNCTION
    ArgList,      // LF_ARGLIST
    BitField,
    FieldList,
    MethodList,
    ForwardRef,   // LF_INDEX / forward declaration
    Other,
};

// One member/field of a struct/union/enum, or a function parameter slot.
struct PdbTypeMember {
    std::string name;
    uint32_t typeIndex = 0;        // type index (simple index or TPI index)
    uint64_t offset = 0;           // byte offset within the aggregate
    uint64_t value = 0;            // enumerator value (LF_ENUMERATE)
    uint32_t attributes = 0;       // raw member attributes
    bool isStatic = false;
    bool isMethod = false;
    int32_t vtableOffset = -1;     // methods only
};

// One TPI type record decoded into a tree-friendly form. Type indices
// below TypeIndexBegin are "simple" built-in types (see simpleTypeName);
// indices at/above it index this vector (index - typeIndexBegin).
struct PdbType {
    uint32_t index = 0;            // type index
    uint16_t leaf = 0;             // raw TypeLeafKind
    PdbTypeKind kind = PdbTypeKind::Unknown;
    std::string name;              // tag name / decorated name
    uint64_t size = 0;             // size in bytes when known
    uint32_t typeIndexBegin = 0;

    // Kind-specific payload.
    uint32_t referent = 0;         // POINTER/MODIFIER/ARRAY element type
    uint32_t modifiers = 0;        // MODIFIER flags
    uint32_t returnType = 0;       // FUNCTION/MEMBER_FUNCTION
    uint32_t classType = 0;        // MEMBER_FUNCTION
    uint32_t argList = 0;          // FUNCTION/MEMBER_FUNCTION (or ARGLIST self)
    std::vector<uint32_t> params;  // ARGLIST contents / function params
    uint32_t fieldList = 0;        // STRUCT/UNION/ENUM member list TI
    uint32_t underlyingType = 0;   // ENUM
    uint16_t bitSize = 0;          // BITFIELD
    uint16_t bitOffset = 0;        // BITFIELD
    uint32_t arrayIndexType = 0;   // ARRAY
    std::string arrayName;         // ARRAY decoration

    // Resolved members for STRUCT/UNION/ENUM (and METHODLIST methods).
    std::vector<PdbTypeMember> members;
};

// PDB info stream (stream 1) header data.
struct PdbInfo {
    uint32_t version = 0;          // PdbImplVer (e.g. 20140508 = VC140)
    uint32_t signature = 0;
    uint32_t age = 0;
    std::string guid;              // 16-byte GUID as hex
    bool hasIdStream = false;      // PDB contains an IPI (item) stream
};

// Lightweight descriptor of one MSF stream.
struct PdbStreamInfo {
    uint32_t index = 0;
    uint64_t size = 0;             // declared byte size
    uint32_t pageCount = 0;
};

class PdbFile {
public:
    // Fallible loaders: Result carries the error message on failure.
    // `load(path)` reads the whole file; `load(span)` parses in-memory
    // bytes (the span is copied).
    static Result<PdbFile> load(const std::string& path);
    static Result<PdbFile> load(std::span<const uint8_t> data);

    // ---- container ----
    uint32_t blockSize() const { return blockSize_; }
    uint32_t numStreams() const { return static_cast<uint32_t>(streams_.size()); }
    const std::vector<PdbStreamInfo>& streams() const { return streams_; }
    std::span<const uint8_t> streamData(uint32_t index) const;

    // ---- decoded content ----
    const PdbInfo& info() const { return info_; }
    const std::vector<PdbModule>& modules() const { return modules_; }
    const std::vector<PdbSectionContribution>& contributions() const {
        return contributions_;
    }
    const std::vector<PdbSymbol>& publics() const { return publics_; }
    const std::vector<PdbSymbol>& functions() const { return functions_; }
    const std::vector<PdbSymbol>& dataSymbols() const { return dataSymbols_; }
    const std::vector<PdbSection>& sections() const { return sections_; }
    const std::vector<PdbType>& types() const { return types_; }
    uint32_t typeIndexBegin() const { return typeIndexBegin_; }

    // DBI metadata.
    uint16_t globalSymbolStream() const { return globalSymbolStream_; }
    uint16_t publicSymbolStream() const { return publicSymbolStream_; }
    uint16_t symbolRecordStream() const { return symbolRecordStream_; }

    // Override the section table used for RVA mapping (e.g. sections
    // parsed from the PE image itself). When empty, sections() content
    // (PDB-embedded SectionHdr stream) is used instead.
    void setPeSections(std::vector<PdbSection> sections) {
        peSections_ = std::move(sections);
    }

    // Convert a PDB section:offset pair to an RVA. Section numbers are
    // 1-based. Returns nullopt when the section is unknown or the offset
    // lies outside the section's declared span (VirtualSize when nonzero,
    // else SizeOfRawData; raw-file-backed extents only are *not* required
    // to match — PDB offsets are RVAs already).
    std::optional<uint64_t> rvaOf(uint16_t section, uint32_t offset) const;
    // Convert section:offset to a file offset inside the PE image.
    std::optional<uint64_t> imageOffsetOf(uint16_t section,
                                        uint32_t offset) const;

    // Resolve a type reference (simple index or TPI index) to a short
    // human-readable spelling ("int", "char *", "MyStruct", ...). Depth-
    // bounded; returns "<type 0x...>" for unresolvable indices.
    std::string typeName(uint32_t typeIndex, int depth = 4) const;
    // Name of a simple (built-in) type index, or "" when not simple.
    static std::string simpleTypeName(uint32_t typeIndex);

private:
    std::vector<uint8_t> data_;
    std::vector<PdbStreamInfo> streams_;
    std::vector<std::vector<uint32_t>> streamPages_;   // page numbers/stream
    mutable std::vector<std::vector<uint8_t>> streamCache_;  // lazily filled

    PdbInfo info_;
    std::vector<PdbModule> modules_;
    std::vector<PdbSectionContribution> contributions_;
    std::vector<PdbSymbol> publics_;
    std::vector<PdbSymbol> functions_;
    std::vector<PdbSymbol> dataSymbols_;
    std::vector<PdbSection> sections_;
    std::vector<PdbSection> peSections_;
    std::vector<PdbType> types_;
    uint32_t typeIndexBegin_ = 0;

    // Raw TPI record index (type index -> offset/len within the TPI
    // stream's type-record substream) used for lazy field-list decoding.
    struct TpiRec {
        uint32_t index = 0;
        uint32_t offset = 0;   // byte offset within stream 2
        uint16_t len = 0;      // record length field (kind+payload)
        uint16_t kind = 0;
    };
    std::vector<TpiRec> tpiRecs_;

    uint16_t globalSymbolStream_ = 0xffff;
    uint16_t publicSymbolStream_ = 0xffff;
    uint16_t symbolRecordStream_ = 0xffff;

    uint32_t blockSize_ = 0;

    void parseStreams();
    void parsePdbInfo(uint32_t index);
    void parseDbi(uint32_t index);
    void parseSymbolStream(uint32_t index);
    void parseTpi(uint32_t index);
    void decodeFieldListMembers(uint32_t fieldListTi, int depth,
                                std::vector<PdbTypeMember>& out);
    const PdbSection* findSection(uint16_t section) const;
};

}  // namespace dc
