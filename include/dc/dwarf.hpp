#pragma once

#include "dc/elf.hpp"
#include "dc/typefactory.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {

// One struct/union member recovered from a DW_TAG_member DIE. `width` is
// the member's size in bytes derived from its resolved canonical type (0
// when unknown — e.g. nested aggregates).
struct DwarfMember {
    std::string name;
    int64_t offset = 0;
    int width = 0;
    std::string type;  // canonical emitter type ("" when unresolved)
    // DWARF bitfield members (DW_AT_bit_size + DW_AT_data_bit_offset in
    // DWARF5, DW_AT_bit_offset + DW_AT_data_member_location in DWARF4):
    // `bitOffset` is the member's absolute bit position within the
    // containing entity, counted LSB-first from the entity's first byte
    // (little-endian bit numbering); -1 marks an ordinary byte member.
    // `bitSize` is the field width in bits (0 for byte members). For
    // bitfields `offset`/`width` still describe the declared type's byte
    // size so consumers can bound-check the bit range.
    int64_t bitOffset = -1;
    int bitSize = 0;
};

// One formal parameter recovered from DWARF debug info. `name` may be
// empty (unnamed parameters still occupy an ABI slot); `type` is already
// mapped into the emitter's canonical type vocabulary. When the parameter
// is a pointer to an aggregate, `structName`/`structMembers` carry
// the pointee's layout so the emitter can print `p->member` instead of
// offset arithmetic. Anonymous aggregates get a synthetic `__anon_<off>`
// tag (unique per DIE) so their member layouts recover identically.
struct DwarfParam {
    std::string name;
    std::string type;
    std::string structName;
    std::vector<DwarfMember> structMembers;
};

// One local variable's home slot recovered from DWARF debug info.
// `fbreg` is the DW_OP_fbreg offset relative to the frame base — for
// RV32 GCC binaries the CFI sets the frame base to s0, so a slot at
// fbreg -36 is accessed as `s0 - 36`. `type`/`width` are the canonical
// emitter type and its byte size, used to gate substitution so a byte
// access never prints as a word-typed variable.
struct DwarfLocal {
    std::string name;
    int64_t fbreg = 0;
    std::string type;
    int width = 0;
    bool isParam = false;  // formal_parameter home slot (spill slot)
    int paramIndex = -1;   // ABI arg index when isParam (a0 + index)
    // Register-resident location (DW_OP_reg*): the variable lives in this
    // architectural register for (part of) the function. -1 = none. Only
    // populated when the location provably covers the whole function —
    // the emitter renames the register globally, so partial coverage
    // would mislabel unrelated values.
    int reg = -1;
    // By-value aggregate locals: member accesses at fbreg+offset print
    // `name.member` instead of raw slot arithmetic. Anonymous aggregates
    // carry a synthetic `__anon_<off>` structName (see DwarfParam).
    std::string structName;
    std::vector<DwarfMember> structMembers;
    int structSize = 0;
    // Pointer-to-aggregate local (`struct S *p` declared as a local, not
    // a parameter): the pointee's member layout so accesses through the
    // slot's loaded value can print `p->member`. Populated only when the
    // local's type is a pointer whose target resolves to an aggregate
    // DIE — distinct from structName/structMembers, which describe
    // by-value aggregate locals. Anonymous aggregates get the same
    // synthetic `__anon_<off>` layout tag DwarfParam uses.
    std::string pointeeName;
    std::vector<DwarfMember> pointeeMembers;
};

// One row of the .debug_line line-number program: a machine address mapped
// to a (file, line) pair. Rows are sorted by address; the source line for a
// code address is the last row at or before it.
struct DwarfLineRow {
    Addr addr = 0;
    std::string file;
    int32_t line = 0;
};

// A subprogram's debug-info signature, keyed by its low_pc address.
struct DwarfFunc {
    Addr lowPc = 0;
    Addr highPc = 0;
    bool hasHighPc = false;
    // Owning parse-stream id — the CU this function's DIEs were parsed
    // from, numbered like DwarfLocList::stream: 0 for the primary
    // .debug_info stream, then each .dwo stream in parse order (in-image
    // dwo first, then cross-file .dwo files). A function's DIEs come
    // from exactly one CU of one stream, so the parser always sets this
    // unambiguously; pass it as the `stream` argument of
    // locListAt/rngListAt/locValueAt — or use locValueForFunc — to
    // resolve this function's DIE-referenced loc/rng list section
    // offsets, which are only unique within the owning stream's
    // .debug_{loc,rng}lists section.
    uint64_t streamId = 0;
    bool hasRetType = false;    // retType resolved to the canonical vocabulary
    std::string retType;
    bool returnsVoid = false;   // concrete subprogram with no DW_AT_type
    bool paramsComplete = false;// every formal_parameter resolved
    bool variadic = false;      // DW_TAG_unspecified_parameters seen (...)
    std::vector<DwarfParam> params;
    // Source location from DW_AT_decl_file/decl_line resolved through the
    // CU's .debug_line file table. Empty srcFile = unknown.
    std::string srcFile;
    int srcLine = 0;
    // Line-program rows clipped to [lowPc, highPc); empty when the CU has
    // no line program or the function has no high_pc bound.
    std::vector<DwarfLineRow> lines;
    // DW_TAG_variable / formal_parameter home slots: locations that
    // provably describe one whole-function stack slot or register —
    // DW_OP_fbreg/DW_OP_call_frame_cfa (and DW_OP_breg of the
    // DW_AT_frame_base register), whole-object DW_OP_reg*, and
    // piece/bit_piece composites that tile a contiguous slot or share
    // one register.
    std::vector<DwarfLocal> locals;
};

// One DW_TAG_inlined_subroutine instance: a region of a caller's machine
// code where an inlined callee's body was emitted. The signature (name,
// return type, parameters) is recovered by following the DIE's
// DW_AT_abstract_origin / DW_AT_specification chain to the abstract
// declaration, exactly like concrete out-of-line subprogram copies.
struct DwarfInlineSite {
    Addr lowPc = 0;
    Addr highPc = 0;  // exclusive end of the primary span; see hasHighPc
    bool hasHighPc = false;
    // Owning parse-stream id — same numbering and semantics as
    // DwarfFunc::streamId (the CU the instance DIE was parsed from).
    uint64_t streamId = 0;
    // Discontiguous spans from DW_AT_ranges (DW_FORM_rnglistx/sec_offset
    // resolved through the CU's .debug_rnglists contribution). Empty when
    // the site used plain low_pc/high_pc.
    std::vector<std::pair<Addr, Addr>> ranges;
    // Callee identity recovered from the origin chain. `name` may be empty
    // for anonymous or unresolvable origins.
    std::string name;
    bool hasRetType = false;
    std::string retType;
    bool returnsVoid = false;    // origin DIE carried no DW_AT_type
    bool paramsComplete = false; // every formal_parameter resolved
    bool variadic = false;
    std::vector<DwarfParam> params;
    // Call-site source location: the inlined_subroutine DIE's own
    // DW_AT_call_file/DW_AT_call_line resolved through the CU's
    // .debug_line file table (where the call was written), versus
    // declFile/declLine (where the callee was declared).
    std::string callFile;
    int callLine = 0;
    std::string declFile;
    int declLine = 0;
    // low_pc of the nearest enclosing DW_TAG_subprogram DIE (the function
    // this instance was inlined into); 0 when unknown.
    Addr callerLowPc = 0;
    // Entry addresses of every span (lowPc plus each range begin), sorted
    // and deduplicated — the points where "inlined code starts here"
    // annotations can attach.
    std::vector<Addr> entries() const;
    // True when `addr` lies inside any span of this instance.
    bool contains(Addr addr) const;
};

// One named DW_TAG_class_type/structure_type/union_type DIE: aggregate
// metadata beyond the per-parameter member layouts already carried by
// DwarfParam::structMembers — base classes (DW_TAG_inheritance) and the
// names of member-function declarations.
struct DwarfClassInfo {
    std::string name;
    uint64_t tag = 0;  // DW_TAG_* value (class/structure/union type)
    int64_t byteSize = -1;  // DW_AT_byte_size; -1 = unknown
    std::vector<std::string> baseClasses;      // resolved type names
    // Parallel to baseClasses: the DW_AT_data_member_location byte
    // offset of each base subobject (-1 when the DIE omits it). Multiple
    // inheritance places later bases at nonzero offsets; offset 0 is the
    // usual primary-base/first-base case.
    std::vector<int64_t> baseOffsets;
    std::vector<std::string> memberFunctions;  // declared method names
    // Data members recovered via the same walk as
    // DwarfParam::structMembers (names, byte offsets, canonical type
    // spellings, bitfield positions). Empty for declaration-only DIEs.
    std::vector<DwarfMember> members;
    // GCC/Clang emit the vtable pointer as an ordinary member named
    // `_vptr$<Class>`; recorded here when present so consumers can treat
    // it as the vtable slot rather than a user field.
    std::string vtableMember;
};

// One DW_TAG_enumerator child of a DW_TAG_enumeration_type DIE:
// `name` is the enumerator identifier, `value` its DW_AT_const_value
// decoded to int64 (sign-extended from the enum's underlying width;
// absent const_value means previous enumerator + 1, first = 0).
struct DwarfEnumMember {
    std::string name;
    int64_t value = 0;
};

// One named DW_TAG_enumeration_type DIE with at least one
// DW_TAG_enumerator child: the tag name plus its enumerator list in
// declaration order. `byteSize` is DW_AT_byte_size (-1 = unknown) and
// `underlying` the canonical TypeFactory spelling of the enum's integer
// type ("" when unresolved) — informational only; C enum declarations
// do not carry an underlying type. Memberless or anonymous enums are
// not recorded (no printable declaration; resolveType degrades their
// spellings to the underlying integer).
struct DwarfEnum {
    std::string name;
    int64_t byteSize = -1;
    std::string underlying;
    std::vector<DwarfEnumMember> members;
};

// One named DW_TAG_typedef DIE: `name` is the sanitized alias spelling
// the emitter prints (`typedef uint32_t my_handle;` params emit
// `my_handle`), `underlying` the spelling resolveType produced for the
// typedef's DW_AT_type target — a canonical emitter type ("uint32_t",
// "enum Color") or another typedef alias for chains (`typedef A B`
// records underlying "A"). Typedefs over pointer/array targets are
// recorded too (their `typedef int32_t * P;` declarations stay
// emittable) even though use sites keep canonical spellings for them —
// resolveType only aliases non-pointer targets so isPtrType and
// pointer-arithmetic rendering keep working on the canonical
// vocabulary. First definition wins across CUs, matching byName/enums.
struct DwarfTypedef {
    std::string name;
    std::string underlying;
};

// Phase-3 type lattice view of the aggregate DIEs: every named
// struct/union/class DIE is interned into `tf` as a TypeFactory
// Struct/Union with real member TypeIds (base types, pointers, arrays,
// enums, typedefs, nested aggregates). `byName` maps the DWARF tag name
// to its TypeId; names are NOT namespace-qualified, so same-named tags
// from different namespaces/CUs collapse to the first definition
// (identical layouts still intern to one record). Base classes appear as
// by-value members at their DW_AT_data_member_location offset (offset 0
// when absent — the primary-base approximation); the `_vptr$*` member
// flows through as an ordinary pointer member. DW_AT_byte_size is
// honored via a trailing `_pad` bitfield member when the declared size
// exceeds the member span. Enums/typedefs reachable from member types
// are interned too; member-function signatures are NOT modeled
// (DwarfClassInfo::memberFunctions keeps the names only).
//
// `enums` is the enumeration counterpart: named DW_TAG_enumeration_type
// DIEs keyed by tag name (raw DWARF spelling; same-name tags across
// CUs/namespaces collapse to the first definition, matching byName).
// Each is also interned as a TypeFactory Enum node (reachable through
// member types), but Enum records model only name+underlying — the
// enumerator names/values live here. The emitter prints
// `enum <name> { ... };` declarations from this table so `enum X` type
// spellings produced by resolveType have a definition in the output.
//
// This is the global (non-function-scoped) counterpart of the per-
// parameter DwarfParam::structMembers path: consumers that want emitter
// StructOverride layouts should convert DwarfClassInfo::members (or the
// TypeFactory record via typeName/memberIndexAt) rather than re-walk
// DWARF.
struct DwarfTypes {
    TypeFactory tf;
    // Tag name -> interned aggregate TypeId (Struct or Union).
    std::unordered_map<std::string, TypeId> byName;
    // Tag name -> recovered enum declaration (see DwarfEnum).
    std::unordered_map<std::string, DwarfEnum> enums;
    // Sanitized alias name -> typedef declaration (see DwarfTypedef).
    // Populated for every named DW_TAG_typedef DIE, independent of
    // aggregate recovery; the emitter prints `typedef` declarations
    // only for aliases a recovered type spelling actually references.
    std::unordered_map<std::string, DwarfTypedef> typedefs;

    const TypeId* find(const std::string& name) const {
        const auto it = byName.find(name);
        return it == byName.end() ? nullptr : &it->second;
    }
};

// StructOverrides key encoding for pointer-to-aggregate LOCALS. The
// per-function inner map is keyed by register id for parameter
// aggregates; a frame-slot local has no register until the emitter
// resolves which register(s) load the slot, so its pointee layout is
// planted under a slot key instead: dwarfPtrSlotKey(fbreg) sets the top
// bit — unreachable by real register ids (ABI regs, 0x100+ frame
// pseudos, 0x2000+ SSA versions all stay far below 2^31). recoverStructs
// decodes the key back to the fbreg and applies the layout to every
// register provably defined by a load of that slot. fbreg is a stack
// displacement taken mod 2^32, so any int64 offset maps injectively
// over the int32 range real slots occupy.
inline uint32_t dwarfPtrSlotKey(int64_t fbreg) {
    return 0x80000000u + static_cast<uint32_t>(fbreg);
}

// One DIE candidate recovered from the DWARF5 .debug_names accelerator
// index. `cuOffset` is the .debug_info offset of the containing unit's
// header (compile unit or local type unit); `dieOffset` is the DIE's
// offset relative to that unit's start, header included — the same
// convention as the parser's internal DIE offsets, so an absolute
// .debug_info offset is `cuOffset + dieOffset`.
struct DwarfNameHit {
    uint64_t cuOffset = 0;
    uint64_t dieOffset = 0;
    // True when the entry's DW_IDX_die_offset used a section-absolute
    // form (DW_FORM_ref_addr / DW_FORM_sec_offset, e.g. dsymutil output):
    // `dieOffset` is then an absolute .debug_info offset and `cuOffset`
    // is meaningless for locating the DIE.
    bool dieOffsetAbsolute = false;
};

// One .debug_aranges tuple: the [begin, end) machine-address window of a
// set of entries belonging to one compile unit. `cuOffset` is the offset
// of that compile unit's header (its unit_length field) inside
// .debug_info — the same convention as DwarfInfo::cuNames keys and the
// cuOffset+DIE-offset addressing .debug_names hits use.
struct DwarfArange {
    Addr begin = 0;
    Addr end = 0;           // exclusive
    uint64_t cuOffset = 0;
};

// One location-list entry: a [begin,end) PC range plus the raw location
// expression bytes. `end == ~0` marks a default-location entry
// (DW_LLE_default_location in .debug_loclists; .debug_loc has no
// equivalent form). begin/end are absolute addresses — base-address
// selection entries have already been applied.
struct DwarfLocEntry {
    uint64_t begin = 0;
    uint64_t end = 0;
    std::vector<uint8_t> expr;
};

// One decoded location list: the LLE stream at `offset` inside
// .debug_loclists (DWARF5) or .debug_loc (DWARF<=4). `offset` is the
// section offset of the first entry byte — the same value a
// DW_FORM_sec_offset DW_AT_location carries; `version` is the DWARF
// version of the compile unit that referenced the list (2-4 for
// .debug_loc, 5 for .debug_loclists). `stream` identifies which parse
// stream's section `offset` indexes into: 0 is the primary section set
// (or the first stream when no primary .debug_info exists), then each
// .dwo stream in parse order — the same numbering parseDwarfSections
// applies to its infoOffset bias. Expression bytes stay raw —
// render them with formatLocExpr.
struct DwarfLocList {
    uint64_t offset = 0;
    uint64_t stream = 0;
    uint64_t version = 0;
    std::vector<DwarfLocEntry> entries;
};

// One range-list entry: a [begin,end) PC range. Range lists never carry
// location expressions, so there is no default-location form.
struct DwarfRangeEntry {
    uint64_t begin = 0;
    uint64_t end = 0;
};

// One decoded range list at `offset` inside .debug_rnglists — the same
// section-offset convention as DwarfLocList, including the `stream`
// namespace identifying which parse stream's section it indexes.
struct DwarfRangeList {
    uint64_t offset = 0;
    uint64_t stream = 0;
    std::vector<DwarfRangeEntry> entries;
};

// ---- location-expression evaluation types ---------------------------------
//
// Semantic counterpart of formatLocExpr (declared at the end of this
// header): evalLocExpr interprets the common DW_OP_* location forms into a
// concrete DwarfLocValue — a register, a frame-base/CFA/register-relative
// slot, a constant, an absolute address, implicit bytes, or a
// DW_OP_piece/bit_piece composite — or reports DwarfLocKind::Unknown for
// unsupported opcodes, malformed streams, and forms that need runtime
// state (derefs, TLS, calls). Range selection over a decoded
// DwarfLocList picks the DW_LLE entry covering an address or range —
// DW_LLE_default_location entries (end == ~0) are the fallback — and
// evalLocListAt combines selection + evaluation in one call. This is the
// per-address consumer backing for the variable-location recovery the
// locLists/rngLists tables were exposed for; DwarfFunc::locals remains
// the whole-function path fed by collectLocSlots inside the parser.

// What an evaluated location expression denotes.
enum class DwarfLocKind : uint8_t {
    Unknown = 0,  // unsupported/malformed/runtime-dependent form
    Register,     // DW_OP_reg*/regx: value resides in register `reg`
    FrameSlot,    // DW_OP_fbreg(+offset): value at frameBase + `offset`
    CfaSlot,      // DW_OP_call_frame_cfa(+offset): value at CFA + `offset`
    RegSlot,      // DW_OP_breg*/bregx: value at register `reg` + `offset`
    Constant,     // lit*/const*/constx: literal `value`
    Address,      // DW_OP_addr/addrx/GNU_encoded_addr: absolute `value`
    Implicit,     // DW_OP_implicit_value: compile-time bytes in `bytes`
    Pieces,       // DW_OP_piece/bit_piece composite: `pieces` list
};

// One DW_OP_piece/DW_OP_bit_piece component of a composite location.
// Mirrors the DwarfLocValue payload fields (DWARF does not nest piece
// operators); `sizeBits` is the piece width in bits and `bitOffset` the
// DW_OP_bit_piece bit offset inside the piece (0 for DW_OP_piece).
struct DwarfLocPiece {
    DwarfLocKind kind = DwarfLocKind::Unknown;
    int reg = -1;
    int64_t offset = 0;
    uint64_t value = 0;
    std::vector<uint8_t> bytes;  // Implicit payload
    uint64_t sizeBits = 0;
    uint64_t bitOffset = 0;
};

// The result of evaluating one DWARF location expression.
struct DwarfLocValue {
    DwarfLocKind kind = DwarfLocKind::Unknown;
    int reg = -1;             // Register / RegSlot register number
    int64_t offset = 0;       // FrameSlot / CfaSlot / RegSlot displacement
    uint64_t value = 0;       // Constant / Address payload
    bool stackValue = false;  // DW_OP_stack_value: a value, not a location
    bool entryValue = false;  // DW_OP_(GNU_)entry_value: at function entry
    std::vector<uint8_t> bytes;        // Implicit payload
    std::vector<DwarfLocPiece> pieces; // Pieces composite parts
};

// Inputs evalLocExpr needs beyond the expression bytes: the producing
// CU's address/offset sizes (DW_OP_addr/DW_OP_call_ref operand widths) and
// the CU's .debug_addr contribution ALREADY rebased to DW_AT_addr_base —
// the same slice DIE-attribute addrx resolution uses (empty when absent;
// addrx/constx/GNU_addr_index then evaluate to Unknown).
struct DwarfLocEvalCtx {
    int addrSize = 8;
    int offsetSize = 8;
    std::span<const uint8_t> debugAddr;
};

// One column entry of a .debug_cu_index/.debug_tu_index unit row: which
// package section the column feeds (a DW_SECT_* kind — 1 = .debug_info.dwo,
// 3 = .debug_abbrev.dwo, ...; raw producer values are preserved) plus the
// unit's [offset, offset+size) window inside that section.
struct DwarfPkgSectionRef {
    uint32_t section = 0;
    uint32_t offset = 0;
    uint32_t size = 0;
};

// One unit row of a DWARF package index: the 8-byte unit signature (the
// value DW_AT_dwo_id / DW_AT_GNU_dwo_id carries on the skeleton DIE for
// compile units; the type-unit signature for .debug_tu_index rows) and the
// per-column section windows. `signature` is 0 for index rows no hash slot
// references (dead rows kept so offset-window lookups stay complete).
struct DwarfPkgUnit {
    uint64_t signature = 0;
    std::vector<DwarfPkgSectionRef> sections;
};

// Parsed .debug_cu_index (isTu == false) or .debug_tu_index (isTu == true)
// contents — the DWARF5 package-file index (also the DWARF4 GNU
// DebugFission v2 layout). The section is a signature hash table over
// per-section offset/size tables; lookups are advisory — `ok` is false
// when the section was absent or rejected as malformed, and consumers
// must treat the index as a hint, never a hard requirement.
struct DwarfPackageIndex {
    bool ok = false;
    bool isTu = false;
    uint32_t version = 0;  // 2 (GNU fission) or 5 (DWARF5)
    uint32_t unitCount = 0;
    // Unit rows in table order (signature may be 0 — see DwarfPkgUnit).
    std::vector<DwarfPkgUnit> units;

    // Row carrying `signature` (signature 0 never matches), or nullptr.
    const DwarfPkgUnit* find(uint64_t signature) const;
    // Row whose DW_SECT_INFO (1) column window contains `off` — the
    // lookup a sequential .debug_info.dwo scan uses to name each
    // contribution. Returns nullptr when no INFO column exists or no
    // window covers the offset.
    const DwarfPkgUnit* findByInfoOffset(uint64_t off) const;
};

// The split-DWARF (.dwo) section set of a parse: the same sections as
// the primary set, taken from the .debug_*.dwo variants
// (or the .dwp package sections). Empty spans mean "not supplied"; a
// stream with an empty `info`/`types` AND `abbrev` combination is
// skipped entirely — a stream is usable when it has .debug_abbrev plus
// at least one unit-DIE section (.debug_info for DWARF5, which carries
// DW_UT_type/DW_UT_split_type units inline, or .debug_types for
// DWARF4).
struct DwarfDwoSections {
    std::span<const uint8_t> info;
    std::span<const uint8_t> abbrev;
    std::span<const uint8_t> str;
    std::span<const uint8_t> lineStr;
    std::span<const uint8_t> line;
    std::span<const uint8_t> loclists;
    std::span<const uint8_t> addr;
    std::span<const uint8_t> loc;
    std::span<const uint8_t> strOffsets;
    std::span<const uint8_t> rnglists;
    std::span<const uint8_t> names;
    std::span<const uint8_t> aranges;
    // DWARF4 .debug_types unit stream (appended last so positional
    // initializers of the original twelve fields stay valid). DWARF5
    // type units ride `info` via DW_UT_type/DW_UT_split_type instead,
    // so this is normally empty for v5 producers.
    std::span<const uint8_t> types;
};

// One skeleton/split unit's .dwo linkage: the DW_AT_dwo_name (or GNU
// variant) spelling plus the DW_AT_dwo_id (or GNU variant) signature when
// present. `dwoNames` keeps the names alone for compatibility; `dwoRefs`
// pairs name and signature per unit.
struct DwarfDwoRef {
    std::string name;
    uint64_t signature = 0;  // 0 = no DW_AT_dwo_id/GNU_dwo_id attribute
    // DW_AT_comp_dir of the skeleton unit ("" when absent) — anchors
    // relative dwo_name spellings during cross-file resolution.
    std::string compDir;
};

// A skeleton unit whose dwo_id signature resolved to a row of the parsed
// .debug_cu_index: `infoOffset`/`infoSize` are the unit's contribution
// window inside .debug_info.dwo (the INFO column of the index row).
struct DwarfDwoLink {
    std::string name;        // skeleton's dwo_name ("" when unnamed)
    uint64_t signature = 0;
    uint64_t infoOffset = 0;
    uint64_t infoSize = 0;
};

// ---- cross-file split-DWARF (.dwo) resolution -----------------------------
//
// When a skeleton CU's DW_AT_dwo_name resolves to a real file on disk,
// the file's .debug_* sections are loaded and parsed as an extra
// DW_UT_split_compile unit stream — the on-disk counterpart of the
// in-image .debug_*.dwo second stream.

// An auxiliary file opened during .dwo resolution: the raw file image
// plus the debug-section spans into it. Move-only — `sections` point
// into `bytes`, so a copy would leave them dangling. `path` records the
// filesystem path the file was loaded from.
struct DwarfAuxFile {
    std::vector<uint8_t> bytes;
    std::unordered_map<std::string, std::span<const uint8_t>> sections;
    std::string path;
    DwarfAuxFile() = default;
    DwarfAuxFile(DwarfAuxFile&&) noexcept = default;
    DwarfAuxFile& operator=(DwarfAuxFile&&) noexcept = default;
    DwarfAuxFile(const DwarfAuxFile&) = delete;
    DwarfAuxFile& operator=(const DwarfAuxFile&) = delete;
};

// One resolved cross-file link recorded on DwarfInfo::dwoFiles.
struct DwarfDwoFileLink {
    std::string name;  // skeleton DW_AT_dwo_name; "" for a linked debug
                       // file found via .gnu_debuglink/build-id rather
                       // than a named .dwo reference
    std::string path;  // filesystem path actually loaded
};

// The product of loadDwoFiles: loaded file storage plus one
// DwarfDwoSections stream per usable file, ready to pass as
// parseDwarfSections' `extraDwos` argument. `files` must outlive any
// use of `streams` (the spans point into each file's `bytes`).
struct DwarfDwoFileSet {
    std::vector<DwarfAuxFile> files;
    std::vector<DwarfDwoSections> streams;
    std::vector<DwarfDwoFileLink> links;  // parallel to streams
};

// One type unit (DW_UT_type / DW_UT_split_type in DWARF5 .debug_info —
// including .debug_info.dwo — or any unit in a DWARF4 .debug_types
// section) recovered during the DIE walk. `signature` is the unit
// header's 8-byte type signature — the value DW_FORM_ref_sig8
// attributes carry when a DIE references this unit's type; `typeOffset`
// is the header's type_offset field, the offset of the type DIE the
// unit describes, in the same unit-start-relative convention as DIE
// offsets (Die::offset). `infoOffset`/`streamId` use the same
// (possibly infoBias-shifted) .debug_info-space key convention as
// DwarfInfo::cuNames/cuStreamIds. `name` is the unit DIE's DW_AT_name
// (the type unit name, e.g. the qualified type spelling producers
// emit; "" when absent).
//
// Type-unit DIEs feed the same harvest products compile units do —
// DwarfInfo::classes, types.byName/types.enums/types.typedefs — but
// produce no functions, inline sites, or line rows. Cross-unit
// resolution IS performed internally: DW_FORM_ref_sig8 attributes
// resolve through a signature -> type-unit index built from every
// parsed type unit (see DwarfInfo::typeUnits for the bookkeeping), so
// parameters/return types/members typed by signature reach consumers
// exactly like CU-local DW_AT_type references. A signature that
// matches no parsed unit — or a type_offset that does not name a DIE —
// degrades honestly (paramsComplete=false / no return type), never
// guessing.
struct DwarfTypeUnit {
    uint64_t signature = 0;
    uint64_t typeOffset = 0;
    uint64_t infoOffset = 0;
    uint64_t streamId = 0;
    std::string name;
};

struct DwarfInfo {
    // Function signatures keyed by low_pc (== the function's entry address
    // for out-of-line definitions).
    std::unordered_map<Addr, DwarfFunc> funcs;
    // DW_TAG_inlined_subroutine instances across all CUs, sorted by lowPc.
    std::vector<DwarfInlineSite> inlineSites;
    // Named aggregate type DIEs across all CUs, in DIE order.
    std::vector<DwarfClassInfo> classes;
    // TypeFactory lattice over the same aggregate DIEs (see DwarfTypes).
    // Empty when the binary carries no named aggregates.
    DwarfTypes types;
    // Every .debug_line row across all CUs, sorted by address. Per-function
    // slices remain available as DwarfFunc::lines; this flat view backs the
    // lineForAddr/linesForRange queries for consumers that only have an
    // address (e.g. annotating emitted tokens).
    std::vector<DwarfLineRow> lineRows;
    // DW_AT_dwo_name references found on skeleton/split compile units —
    // the .dwo file names a full split-DWARF resolution would need. The
    // parser does not open them by name (see parseDwarf note); in-image
    // .dwo sections are resolved by presence, not filename.
    std::vector<std::string> dwoNames;
    // Name+signature pairs for the same skeleton/split units: `name` is
    // the DW_AT_dwo_name/GNU_dwo_name spelling ("" when absent),
    // `signature` the DW_AT_dwo_id/GNU_dwo_id value (0 when absent).
    // Signatures key into cuIndex below.
    std::vector<DwarfDwoRef> dwoRefs;
    // Parsed .debug_cu_index/.debug_tu_index package indexes supplied to
    // the parser (DWARF5 .dwp / GNU DebugFission). `ok == false` means the
    // section was absent or rejected as malformed — always advisory.
    DwarfPackageIndex cuIndex;
    DwarfPackageIndex tuIndex;
    // Skeleton units whose dwo_id signature matched a cu_index row:
    // name -> signature -> contribution window inside .debug_info.dwo.
    // Populated after both unit streams are parsed; empty when no index
    // was supplied or no signature resolved.
    std::vector<DwarfDwoLink> dwoLinks;
    // Cross-file .dwo/debug-file resolutions performed while parsing:
    // skeleton dwo_name -> filesystem path actually loaded (plus one
    // ""-named entry when a .gnu_debuglink/build-id file supplied the
    // debug sections). Populated only by parseDwarf(const ElfFile&) —
    // parseDwarfSections leaves it empty because it has no path context.
    std::vector<DwarfDwoFileLink> dwoFiles;
    // True when a .debug_names(.dwo) section was supplied to the parser.
    // `nameIndex` below carries whatever could be decoded from it.
    bool hasDebugNames = false;
    // Parsed .debug_names accelerator contents: every name-table string
    // mapped to the candidate DIEs that name refers to. Producers emit
    // both the linkage (mangled) and index (demangled/source) spellings
    // of a C++/Rust entity as separate name-table entries — usually
    // resolving to the same DIEs — so both forms appear as distinct keys
    // and callers should prefer the index spelling, falling back to the
    // linkage spelling. Empty when no .debug_names section was supplied
    // or it failed to parse; `hasDebugNames` reports presence either way.
    //
    // Consumers: lookupName / lookupLinkageName answer name -> DIE
    // queries, while funcNames below is the DIE/entry-address -> name
    // product the pipeline's function-naming pass consumes.
    std::unordered_map<std::string, std::vector<DwarfNameHit>> nameIndex;
    // Absolute .debug_info offset of every harvested subprogram DIE ->
    // its low_pc. Internal bookkeeping that lets .debug_names hits
    // (cuOffset + dieOffset, or a section-absolute dieOffset) be tied
    // back to the function they name; populated during the DIE walk,
    // independent of whether a .debug_names section was supplied.
    std::unordered_map<uint64_t, Addr> funcDieAddrs;
    // .debug_aranges coverage, sorted by begin: address windows mapped to
    // the owning compile unit's .debug_info header offset. Populated when
    // a .debug_aranges section is supplied to the parser; lets consumers
    // attribute addresses — including functions whose subprogram DIEs were
    // never harvested — to a CU even without .debug_names.
    std::vector<DwarfArange> aranges;
    // Compile-unit header offset (.debug_info) -> the CU DIE's DW_AT_name
    // (primary source file name), recorded during the DIE walk. Keys match
    // DwarfArange::cuOffset; only non-empty names are stored.
    std::unordered_map<uint64_t, std::string> cuNames;
    // CU -> owning parse-stream back-pointer: .debug_info header offset
    // (the same biased key space as cuNames/funcDieAddrs) -> stream id
    // (see DwarfFunc::streamId). Recorded for every CU whose unit DIE
    // passed the compile-unit tag check — including CUs that produced
    // no functions, classes, or enums — so consumers holding only a CU
    // offset (e.g. an aranges cuOffset) can still name the stream whose
    // .debug_{loc,rng}lists section its DIE-referenced offsets index.
    // Type units are recorded here too (same key space).
    std::unordered_map<uint64_t, uint64_t> cuStreamIds;
    // Type units (DW_UT_type/DW_UT_split_type, or DWARF4 .debug_types
    // units) in parse order, one entry per successfully walked unit.
    // Their DIEs already fed classes/types.typedefs/types.enums/
    // types.byName; this table carries the signature bookkeeping
    // DW_FORM_ref_sig8 references resolve through (see DwarfTypeUnit).
    std::vector<DwarfTypeUnit> typeUnits;
    // Function entry address -> candidate name spellings recovered by
    // resolving nameIndex hits through funcDieAddrs. Built once after
    // the index decode; each address's spellings are sorted for
    // determinism (index and linkage forms of the same entity both
    // appear — spelling selection is the consumer's job). Empty when no
    // .debug_names section was supplied, it failed to parse, or no
    // index entry resolved to a harvested subprogram DIE.
    std::unordered_map<Addr, std::vector<std::string>> funcNames;
    // Decoded location lists and range lists reachable from the parsed
    // CUs, sorted by (stream, section offset). .debug_loclists/.debug_rnglists
    // contributions are enumerated through each CU's offset table
    // (DW_AT_loclists_base / DW_AT_rnglists_base, or the
    // lone-leading-contribution fallback); sec_offset-referenced lists
    // outside the tables and every DIE-referenced .debug_loc list are
    // added during the DIE walk. Entries carry resolved absolute
    // begin/end addresses and raw expression bytes (see
    // formatLocExpr). There is currently no emit-side consumer of these
    // tables — they back future variable-location recovery and
    // diagnostics.
    std::vector<DwarfLocList> locLists;
    std::vector<DwarfRangeList> rngLists;
    bool ok = false;  // at least one unit (compile or type) parsed

    // Last .debug_line row at or before `addr` (rows are address-sorted);
    // nullptr when there is no row at or before it.
    const DwarfLineRow* lineForAddr(Addr addr) const;
    // All rows in [lo, hi) — the same slice DwarfFunc::lines carries, for
    // consumers working from raw addresses.
    std::vector<DwarfLineRow> linesForRange(Addr lo, Addr hi) const;

    // The .debug_aranges entry containing `addr`, or nullptr when no
    // range covers it (or no .debug_aranges section was parsed).
    const DwarfArange* arangeForAddr(Addr addr) const;
    // CU source-file name covering `addr`: resolves arangeForAddr's
    // cuOffset through cuNames. nullptr when the address is outside every
    // arange, the CU offset is unknown, or the CU DIE has no DW_AT_name.
    const std::string* cuNameForAddr(Addr addr) const;

    // The parse-stream id owning the CU whose .debug_info header sits
    // at `infoOffset` (cuStreamIds key space — biased for .dwo
    // streams), or nullptr when no parsed CU claims that offset.
    const uint64_t* streamIdForCu(uint64_t infoOffset) const;

    // The decoded location/range list starting at section offset `offset`
    // (.debug_loclists/.debug_loc and .debug_rnglists respectively) in
    // parse stream `stream` (see DwarfLocList::stream; 0 = primary),
    // or nullptr when no parsed list starts there. Offsets are only
    // unique within one stream's section — with split/multi-file DWARF
    // the same offset legitimately names different lists per stream,
    // so callers must pass the owning stream.
    const DwarfLocList* locListAt(uint64_t offset,
                                  uint64_t stream = 0) const;
    const DwarfRangeList* rngListAt(uint64_t offset,
                                    uint64_t stream = 0) const;
    // Convenience: evaluates the location list at `offset` in stream
    // `stream` for code address `addr` (see evalLocListAt). Declared
    // here because the free-function forms below are defined after
    // this struct.
    DwarfLocValue locValueAt(uint64_t offset, uint64_t addr,
                             const DwarfLocEvalCtx& ctx = {},
                             uint64_t stream = 0) const;
    // locValueAt routed through the function's own stream
    // back-pointer: equivalent to locValueAt(offset, addr, ctx,
    // f.streamId). The honest entry point for consumers holding a
    // DwarfFunc rather than a raw stream id.
    DwarfLocValue locValueForFunc(const DwarfFunc& f, uint64_t offset,
                                  uint64_t addr,
                                  const DwarfLocEvalCtx& ctx = {}) const;

    // .debug_names lookups: exact string match against `nameIndex`.
    // Returns every candidate DIE the name refers to (declaration and
    // definition entries alike); an empty vector when the index is absent
    // or has no such name. `lookupLinkageName` is the same lookup for
    // callers holding a linkage (mangled) spelling — the table stores
    // linkage and index spellings as separate keys and does not mark
    // which is which, so both queries are plain exact matches; prefer the
    // index (demangled) spelling for C++/Rust.
    std::vector<DwarfNameHit> lookupName(const std::string& name) const;
    std::vector<DwarfNameHit> lookupLinkageName(const std::string& name) const;
};

// Parses .debug_info/.debug_abbrev/.debug_str/.debug_line_str for
// DWARF2-DWARF5 C binaries (v2/v3/v4 share the pre-v5 CU and line-header
// layouts; .debug_loc covers their loclist format). Returns an empty
// DwarfInfo when the sections
// are absent or malformed — callers treat that as "no debug info", never
// an error. DWARF5 indexed forms resolve through their contribution
// tables: strx* via .debug_str_offsets (DW_AT_str_offsets_base), addrx*
// via .debug_addr (DW_AT_addr_base), loclistx via .debug_loclists
// (DW_AT_loclists_base), and rnglistx via .debug_rnglists
// (DW_AT_rnglists_base). `namesSec` is the DWARF5 .debug_names accelerator
// index; when present it is decoded into DwarfInfo::nameIndex (see
// lookupName). Split DWARF is supported in-image: skeleton
// (DW_UT_skeleton) and split (DW_UT_split_compile) units parse like compile
// units, DW_AT_dwo_name references are collected into DwarfInfo::dwoNames,
// and .debug_names(.dwo) sections feed the name index. When `cuIndexSec`/
// `tuIndexSec` (.debug_cu_index/.debug_tu_index) and/or a `dwo` section set
// are supplied, the package index is decoded into DwarfInfo::cuIndex/
// tuIndex, skeleton dwo_id signatures that resolve are recorded in
// dwoLinks, and the .dwo-side unit stream is parsed alongside the primary
// one — see the DwarfDwoSections/DwarfPackageIndex docs. DWARF5 type
// units (DW_UT_type/DW_UT_split_type) parse inline in every unit stream
// — their type DIEs feed the same classes/typedefs/enums/TypeFactory
// tables compile units do, and their signatures land in
// DwarfInfo::typeUnits; `typesSec` is the DWARF4 .debug_types unit
// stream (every unit there is a type unit — the section is the marker,
// there is no unit_type field). Each .dwo stream may likewise carry a
// .debug_types section (DwarfDwoSections::types) for DWARF4 split
// type units. Other unsupported unit types are skipped by unit length.
//
// Cross-file resolution IS performed when the ElfFile carries a source
// path (ElfFile::load/loadRaw record it; sourcePath()): skeleton
// DW_AT_dwo_name references are searched on the filesystem —
// comp_dir/dwo_name, then the image's directory and its .debug/
// subdirectory, then the debug-file directories ($DC_DEBUG_FILE_DIRECTORY,
// <image dir>/.debug, /usr/lib/debug) — each located file's .debug_*
// sections parse as an extra .dwo unit stream. When no named .dwo
// resolves (or the image has no .debug_info at all), a .gnu_debuglink
// target or a .build-id/xx/yy.debug file under the debug directories is
// tried as a last resort. Missing files degrade exactly like the
// in-image-absent case: the skeleton parse stays tolerant and honest —
// dwoRefs keeps the unresolved names and dwoFiles lists only files that
// actually loaded. The --image/BinaryImage path has no filesystem
// context and remains in-image only.
DwarfInfo parseDwarf(const ElfFile& elf);

// Reads `path` as an ELF object (ELF32 or ELF64, little-endian) and
// returns its .debug_* section bytes keyed by section name — both the
// plain names (.dwo files carry .debug_info, not .debug_info.dwo) and
// ".dwo"-suffixed variants (.dwp package files). Returns nullopt when
// the file is missing, not an ELF image, oversized (>256 MiB), or
// carries no .debug_* sections; individual sections are capped at
// 128 MiB. Used by the cross-file .dwo machinery; exposed for tests.
std::optional<DwarfAuxFile> loadDwarfAuxFile(const std::string& path);

// Candidate filesystem paths for one skeleton .dwo reference, in
// resolution order (callers try each until one loads):
//   1. absolute dwo_name, verbatim
//   2. comp_dir/dwo_name — a relative comp_dir first resolves under the
//      image's directory
//   3. <image dir>/dwo_name and <image dir>/.debug/dwo_name
//   4. <debugDir>/dwo_name for each entry of debugDirs — candidates that
//      would escape the directory via ".." are dropped
// Paths are normalized lexically (".", "..", duplicate separators;
// both '/' and '\\' accepted). Existence is NOT checked here.
std::vector<std::string> resolveDwoPaths(
    const std::string& dwoName, const std::string& compDir,
    const std::string& imagePath,
    const std::vector<std::string>& debugDirs = {});

// Resolves every named reference in `info.dwoRefs` against the
// filesystem and loads each located file as an extra .dwo unit stream.
// Search order per reference is resolveDwoPaths() with debugDirs plus
// $DC_DEBUG_FILE_DIRECTORY (';'-separated, ':' too on non-Windows) as
// implicit extra directories. At most 32 files are loaded; files that
// are missing, unreadable, oversized, or lack .debug_info+.debug_abbrev
// are skipped silently — resolution is advisory, matching the in-image
// behavior. `out` accumulates results; its `streams` spans stay valid
// while `out.files` is alive.
void loadDwoFiles(const DwarfInfo& info, const std::string& imagePath,
                  const std::vector<std::string>& debugDirs,
                  DwarfDwoFileSet& out);

// Span-based entry point (unit-testable without an ELF container).
// `arangesSec` is the .debug_aranges address->CU index; when present its
// tuples decode into DwarfInfo::aranges and each CU DIE's DW_AT_name into
// DwarfInfo::cuNames (see arangeForAddr/cuNameForAddr). `cuIndexSec`/
// `tuIndexSec` are the raw .debug_cu_index/.debug_tu_index sections;
// `dwo` carries the .debug_*.dwo section set parsed as a second unit
// stream (empty = no split resolution); `extraDwos` carries additional
// .dwo unit streams — typically cross-file .dwo files loaded via
// loadDwoFiles — each parsed with its own section set and its own
// .debug_info-space key bias (stream i biases by
// (i + (havePrimary ? 1 : 0)) << 40, so primary, in-image dwo, and every
// file stream never collide). Streams lacking .debug_info or
// .debug_abbrev are dropped. When streams are present the .dwo sides'
// .debug_info-space keys (cuNames, funcDieAddrs, aranges cuOffsets,
// .debug_names hits) are biased by a large constant so they cannot
// collide with the primary stream's — lookups inside DwarfInfo stay
// consistent, but a biased cuOffset is not a real .debug_info(.dwo)
// section offset. .debug_loclists/.debug_rnglists (and .debug_loc)
// section offsets ARE namespaced per stream: every decoded
// DwarfLocList/DwarfRangeList carries a `stream` field with the same
// numbering as the infoOffset bias (0 = primary, then each .dwo
// stream in parse order), and locListAt/rngListAt/locValueAt take that
// stream id so equal offsets in different files resolve to the right
// tables. DIE-side resolution (DW_FORM_loclistx/rnglistx/sec_offset,
// addrx, strx) always used the owning stream's section spans and is
// unaffected. The CU -> stream direction is also recoverable:
// DwarfFunc::streamId / DwarfInlineSite::streamId carry the id on each
// harvested DIE product, and DwarfInfo::cuStreamIds maps every parsed
// CU's (possibly biased) .debug_info header offset to its stream —
// locValueForFunc is the convenience wrapper that feeds a DwarfFunc's
// streamId into locValueAt.
DwarfInfo parseDwarfSections(std::span<const uint8_t> infoSec,
                             std::span<const uint8_t> abbrevSec,
                             std::span<const uint8_t> strSec,
                             std::span<const uint8_t> lineStrSec,
                             std::span<const uint8_t> lineSec = {},
                             std::span<const uint8_t> loclistsSec = {},
                             std::span<const uint8_t> addrSec = {},
                             std::span<const uint8_t> locSec = {},
                             std::span<const uint8_t> strOffsetsSec = {},
                             std::span<const uint8_t> rnglistsSec = {},
                             std::span<const uint8_t> namesSec = {},
                             std::span<const uint8_t> arangesSec = {},
                             std::span<const uint8_t> cuIndexSec = {},
                             std::span<const uint8_t> tuIndexSec = {},
                             DwarfDwoSections dwo = {},
                             std::span<const DwarfDwoSections> extraDwos = {},
                             std::span<const uint8_t> typesSec = {});

// Renders a DWARF location-expression bytecode stream (a DwarfLocEntry's
// `expr`, or a DW_FORM_exprloc payload) as a readable "; "-separated
// listing of DW_OP_* mnemonics with their operands, e.g.
// "DW_OP_fbreg -28; DW_OP_stack_value". Decodes the common location ops:
// lit*/reg*/breg*/regx/fbreg/bregx/cfa/lit/const*/piece/bit_piece/
// stack_value/implicit_value/entry_value (DWARF5 0xa3 and GNU 0xf3) plus
// the GNU const_type/regval_type/deref_type/convert/reinterpret family;
// arithmetic, control-flow, and call ops are also named but their
// operands are consumed only well enough to keep the listing aligned.
// Unknown or truncated opcodes emit "DW_OP_0xNN" and end the listing.
// `addrSize`/`offsetSize` should match the producing CU's header fields
// (DW_OP_addr/call_ref operand widths); the defaults assume dwarf64.
std::string formatLocExpr(std::span<const uint8_t> expr,
                          int addrSize = 8, int offsetSize = 8);

// ---- location-expression evaluation ---------------------------------------
// (DwarfLocKind/DwarfLocPiece/DwarfLocValue/DwarfLocEvalCtx are declared
// next to DwarfLocList above, before DwarfInfo, which references them.)
//
// Evaluates one location-expression byte stream (a DwarfLocEntry's `expr`
// or a DW_FORM_exprloc payload). Returns kind == Unknown for empty,
// truncated, or unsupported expressions — never a partial guess. Stack
// manipulation (dup/drop/pick/swap/rot), constant folding for
// lit*/const*/addr/constx plus arithmetic on constants and slot
// displacements (DW_OP_plus_uconst & friends), DW_OP_stack_value,
// DW_OP_implicit_value, and bounded DW_OP_(GNU_)entry_value recursion are
// supported; derefs, TLS, object addresses, calls, and the DIE-typed ops
// (deref_type/xderef_type) evaluate to Unknown — their type/DIE context
// is unavailable here. const_type/regval_type/convert/reinterpret consume
// their operands and keep the underlying value.
DwarfLocValue evalLocExpr(std::span<const uint8_t> expr,
                          const DwarfLocEvalCtx& ctx = {});

// Loclist entry selection: entries are scanned in list order and the
// first whose [begin,end) contains the address wins (DWARF lists are
// non-overlapping, so order only matters for malformed input). The
// DW_LLE_default_location sentinel (end == ~0) never wins a range match —
// it is returned only when no explicit range covers the address. Empty or
// inverted ranges are skipped. Returns nullptr when nothing applies.
const DwarfLocEntry* locEntryForAddr(const DwarfLocList& list,
                                     uint64_t addr);

// Range selection: prefers the entry whose [begin,end) contains the whole
// [lo,hi) window; when none does, falls back to locEntryForAddr(lo) (and
// hence the default-location entry). Pass hi <= lo to query a single
// point. Returns nullptr when nothing applies.
const DwarfLocEntry* locEntryForRange(const DwarfLocList& list,
                                      uint64_t lo, uint64_t hi);

// Selection + evaluation in one call: the DwarfLocValue of the entry
// covering `addr`, or kind == Unknown when no entry applies or the
// expression fails to evaluate.
DwarfLocValue evalLocListAt(const DwarfLocList& list, uint64_t addr,
                            const DwarfLocEvalCtx& ctx = {});

// Convenience on DwarfInfo (declared in the struct above): locValueAt is
// evalLocListAt(*locListAt(offset), addr, ctx); Unknown when the offset
// names no decoded list.

}  // namespace dc
