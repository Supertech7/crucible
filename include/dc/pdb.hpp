#pragma once

#include "dc/result.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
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
    uint32_t typeIndex = 0;        // TPI index of the symbol's type
                                   // (procedures: LF_PROCEDURE; data:
                                   // the data type — same value as flags)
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
    uint32_t paramCount = 0;       // FUNCTION/MEMBER_FUNCTION declared count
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

// CodeView RSDS hint extracted from a PE debug directory (data dir 6):
// the PDB path recorded at link time plus the GUID+age that identify the
// expected PDB contents. guid uses the same 36-char text form as
// PdbInfo::guid so a candidate file can be verified before use.
struct PdbPeHint {
    std::string pdbPath;   // embedded path; may be absolute or bare name
    std::string guid;      // "" when the PE carries no RSDS record
    uint32_t age = 0;
};

// One function signature recovered from a procedure symbol's
// LF_PROCEDURE type record, spelled in the emitter's canonical
// vocabulary (the same limited set --type/DWARF produce: void, the
// intN_t/uintN_t scalars, "T *" pointer forms, int32_t for aggregates).
// Fields left unset mean "unknown — keep the inferred value"; merge
// field-wise like the DWARF/project signature merge does.
struct PdbSignature {
    bool hasRetType = false;
    std::string retType;
    bool returnsVoid = false;    // return type resolved to void
    bool paramsComplete = false; // every declared param resolved
    std::vector<std::string> params;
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

    // ---- PE-image enrichment helpers ----
    // Path this PdbFile was loaded from ("" for load(span)).
    const std::string& sourcePath() const { return path_; }

    // GUID -> 36-char text form ("xxxxxxxx-xxxx-...") shared with the PE
    // loader's RSDS decoding so hint.guid compares equal to info().guid.
    static std::string guidToHex(const uint8_t* p);

    // Reduce a PDB symbol name to an identifier-ish spelling for use as
    // a discovered-function name: MSVC decorated names ("?foo@@YAXXZ",
    // "?method@Class@@QAEXXZ") reduce to the base identifier ("foo",
    // "method"); undecorated names pass through trimmed. Returns "" for
    // names with no usable identifier (empty, "??_" special names like
    // vftable/RTTI records).
    static std::string identName(const std::string& raw);

    // Collects function locations from the symbol streams keyed by image
    // VA (imageBase + RVA via the section table — pass the PE's
    // ImageBase and call setPeSections() first for best results).
    // `names` gets identifier-ish names (procedures visited before
    // publics; first record per VA wins). `sigs` gets canonical
    // signatures for procedure symbols whose type index resolves to an
    // LF_PROCEDURE record (merged, not cleared). Both maps may be
    // non-empty on entry; existing entries are never overwritten.
    void collectImageFunctions(
        uint64_t imageBase,
        std::unordered_map<uint64_t, std::string>& names,
        std::unordered_map<uint64_t, PdbSignature>& sigs) const;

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
    std::string path_;   // source path for load(path); "" for load(span)

    void parseStreams();
    void parsePdbInfo(uint32_t index);
    void parseDbi(uint32_t index);
    void parseSymbolStream(uint32_t index);
    void parseTpi(uint32_t index);
    void decodeFieldListMembers(uint32_t fieldListTi, int depth,
                                std::vector<PdbTypeMember>& out);
    const PdbSection* findSection(uint16_t section) const;
    // O(1) lookup of a decoded TPI record by type index (nullptr when
    // the index is out of range or the record was not retained).
    const PdbType* typeByIndex(uint32_t index) const;
    // Maps a type index to the emitter's canonical vocabulary ("" when
    // the type cannot be spelled there). Depth-bounded.
    std::string canonType(uint32_t typeIndex, int depth = 0) const;
    // Builds the PdbSignature for a procedure symbol, or disengaged
    // optional when its type index does not resolve to a function type.
    std::optional<PdbSignature> signatureOf(const PdbSymbol& sym) const;
};

// Locate and load the PDB matching a PE image. Candidate paths come
// from (in order): the RSDS hint's embedded path (as recorded and as a
// bare filename beside the PE), `<pe-stem>.pdb` beside the PE, then the
// same names under each directory of the _NT_SYMBOL_PATH and
// _NT_ALT_SYMBOL_PATH env vars (';' separated; srv* cache specs are
// skipped). Each existing candidate is parsed; a GUID+age match with
// `hint` wins immediately, otherwise the first parseable PDB is used.
// `peSections` (the PE's own section table as PdbSection records) is
// installed via setPeSections() on the accepted file so symbol RVAs map
// against the image layout. Any failure (no candidates, unreadable or
// non-PDB files) returns a Result error — callers degrade silently.
Result<PdbFile> loadPdbForPe(const std::string& pePath,
                             const PdbPeHint& hint,
                             const std::vector<PdbSection>& peSections);

}  // namespace dc
