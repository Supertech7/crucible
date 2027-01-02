#pragma once

// Private internals shared by the src/emit/*.cpp translation units.
// Everything here used to live in anonymous namespaces inside the
// monolithic src/emit.cpp; it is NOT part of the public API in
// include/dc/emit.hpp. `namespace detail` keeps these names out of
// the dc:: namespace proper so they cannot collide with symbols in
// other translation units.

#include "dc/emit.hpp"

#include "dc/cfg.hpp"
#include "dc/dwarf.hpp"
#include "dc/passes.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <functional>
#include <iomanip>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace dc {
class PdbFile;
struct PdbType;
namespace detail {

// PDB TPI type/aggregate helpers (defined in emit_types.cpp / emit_structs.cpp).
const PdbType* resolvePdbAggregate(const PdbFile& pdb, uint32_t typeIndex,
                                   int maxDepth,
                                   std::unordered_set<uint32_t>& visiting);
std::string pdbTypeSpelling(const PdbFile& pdb, uint32_t typeIndex,
                            int depth = 0);
std::string pdbFieldNameAtOffset(const PdbFile& pdb, uint32_t typeIndex,
                                 uint64_t offset);
void importPdbTypes(const PdbFile& pdb, DwarfTypes& out,
                    size_t maxTypes = 4096);
std::optional<StructOverride> pdbTypeToStructOverride(
    const PdbFile& pdb, uint32_t typeIndex, size_t maxMembers = 256,
    const ArchInfo& arch = rv32Arch());
std::optional<StructOverride> pdbTypeToStructOverrideByName(
    const PdbFile& pdb, const std::string& name, size_t maxMembers = 256,
    const ArchInfo& arch = rv32Arch());

std::string hexDigits(Addr value);
std::string nameOfReg(uint32_t reg, const RegNames* names,
                      const ArchInfo& arch = rv32Arch());
uint32_t csrIndex(const ExprPtr& e);
std::string csrLvalue(uint32_t csr);
void collectExprCsr(const ExprPtr& e, std::set<uint32_t>& out);
void collectStmtCsr(const Stmt& s, std::set<uint32_t>& out);
void collectFnCsr(const Function& fn, std::set<uint32_t>& out);
std::string immText(int64_t value);
void scanAccessExpr(const ExprPtr& e, const ProgramView& elf,
                    ObjectAccessWidths& widths, const ArchInfo& arch);
void scanAccessStmt(const Stmt& s, const ProgramView& elf,
                    ObjectAccessWidths& widths, const ArchInfo& arch);
void scanAccessTerm(const Terminator& t, const ProgramView& elf,
                    ObjectAccessWidths& widths, const ArchInfo& arch);
bool unsignedOnly(const ObjectAccessWidths& widths,
                  const std::vector<Addr>& addrs);
ScalarObjectMap scalarObjectTypes(const std::vector<Function>& functions,
                                  const ProgramView& elf,
                                  const ObjectAccessWidths* preFold,
                                  const ArchInfo& arch = rv32Arch());

// True when an STT_OBJECT's file-backed bytes are the printable/NUL shape
// emitDataObjects declares as a char array. Numeric control characters are
// used here rather than escaped character literals so source generation and
// patch tooling cannot accidentally materialize raw newlines inside a char
// literal.
inline bool objectLooksLikeString(const ProgramView& elf, const ElfSymbol& obj) {
    if (obj.size < 4 || obj.size > 4096) return false;
    const auto bytes = elf.view(obj.value, obj.size);
    if (!bytes) return false;
    size_t printable = 0;
    for (const uint8_t c : *bytes) {
        if (c == 0) continue;
        if (c == 10 || c == 9 || c == 13 || (c >= 0x20 && c <= 0x7e)) {
            ++printable;
        } else {
            return false;
        }
    }
    return printable * 2 >= bytes->size();
}

void appendCStringBody(std::string& out, std::string_view text);
// Post-pass over finished emitted C text (emit_doc.cpp): lexes it into
// TokenSpans with kind classification and insnAddr provenance for tokens
// whose printed text honestly encodes a machine address (L_<hex> labels,
// sub_<hex>/str_<hex> names, `/* name @ 0x<addr> */` comments). `knownAddrs`
// gates the address resolution so coincidental identifiers never tag.
// `sources` carries statement-level provenance marks recorded during
// emission (byte `offset` into `text` + insnAddr + resolved DWARF
// file/srcLine); finalize derives each mark's line/col span and drops
// marks that fell outside the final text.
EmitDocument finalizeEmitDocument(std::string text,
                                  const std::unordered_set<Addr>& knownAddrs,
                                  std::vector<SourceSpan> sources = {});
std::string stringComment(const ElfString& str);
std::string loadType(uint32_t width, bool signExt);

// Per-register type names produced by inferRegTypes (M7).
using TypeMap = std::unordered_map<uint32_t, std::string>;

inline const char* kPtrType = "int32_t *";
inline const char* kBytePtrType = "uint8_t *";
inline const char* kShortPtrType = "uint16_t *";
// 64-bit-target word-element pointer (RV64 `int64_t *` reg types). Never
// produced on RV32, where the word pointer stays kPtrType.
inline const char* kLongPtrType = "int64_t *";
std::string typeName(const TypeMap* types, uint32_t reg,
                     const ArchInfo& arch = rv32Arch());
// Canonicalizes a type spelling against the DWARF aggregate lattice:
// `NAME`, `NAME *`, `struct NAME`, `union NAME **` (NAME a tag in
// DwarfTypes::byName) print as the TypeFactory spelling — `struct NAME`
// or `union NAME` plus the pointer suffix in emitter style (` *`, ` **`).
// Anything else (builtins, unknown names, arrays, empty input) returns
// the spelling unchanged, so callers can apply it unconditionally.
// Only aggregates are name-indexed in byName; `enum NAME` spellings
// resolve through DwarfTypes::enums (sanitized tag, same pointer-suffix
// handling); bare `NAME` spellings matching DwarfTypes::typedefs pass
// through as alias spellings (they win over same-named enum tags —
// `enum` spellings always carry the keyword). Other typedefs/enums
// interned into DwarfTypes::tf keep whatever spelling the caller
// supplied.
std::string dwarfTypeSpelling(const DwarfTypes* dt,
                              const std::string& spelling);
// `enum Tag { A = v, ... };` declarations for every DwarfTypes::enums
// entry referenced by `spellings` (each canonicalized through
// dwarfTypeSpelling, so `enum Color`, `Color *`, member types, etc. all
// count). Sorted by tag for determinism; "" when none are referenced.
// Emitted at program scope by emitProgram only — emitFunction output
// has no top-level decl section.
std::string dwarfEnumDeclText(const DwarfTypes* dt,
                              const std::vector<std::string>& spellings);
// Typedef aliases referenced by `spellings` (bare `name` forms — the
// only spelling resolveType produces for them — matched against
// DwarfTypes::typedefs), closed over alias->alias underlying chains and
// returned in dependency order (underlying aliases first) for
// dwarfTypedefDeclText. Empty when no spelling names a known alias.
std::vector<std::string> dwarfTypedefsUsed(
    const DwarfTypes* dt, const std::vector<std::string>& spellings);
// `typedef <underlying> <name>;` lines for each name in `names`
// (dependency order as returned by dwarfTypedefsUsed; underlying
// spellings pass through dwarfTypeSpelling so `enum` targets print
// their sanitized tags). "" when none apply.
std::string dwarfTypedefDeclText(const DwarfTypes* dt,
                                 const std::vector<std::string>& names);
bool isPtrType(const std::string& t);
int ptrElemSize(const std::string& t);

// Unsigned pointee scalar name for a pointer type (drives `*p` rendering).
const char* ptrPointee(const std::string& t);
std::string exprPtrType(const ExprPtr& e, const TypeMap* types, int depth = 0,
                        const ArchInfo& arch = rv32Arch());
std::string stringLiteralTextImpl(const ProgramView& elf, int64_t addr,
                                  const ArchInfo& arch);
std::string scalarType(const std::string& t);

struct CalleeTypes;
// Forward declaration: defined after CalleeTypes below. Returns the FP
// type ("double"/"float") when every function exit forwards an FP call
// result (`return f(...)` to a float/double callee), else "".
std::string fpForwardRetType(const Function& fn, const ProgramView& elf,
                             CalleeTypes& ct);
std::string returnTypeName(const Function& fn, const TypeMap* types,
                           bool returnsValue, const ProgramView* elf = nullptr,
                           bool fpReturn = false, CalleeTypes* ct = nullptr,
                           const ArchInfo& arch = rv32Arch());

// Callee signature data recovered by running the full pipeline on the callee
// once and caching the result per target address. The same info feeds
// interprocedural type feedback and external prototype emission.
struct CalleeTypes {
    struct Info {
        bool ok = false;
        bool returnsValue = true;
        std::string retType = "int32_t";
        std::vector<std::string> params;
        std::unordered_map<uint32_t, std::string> regTypes;
        // Register-save-area + va_list walk detected: prototypes append
        // `...`. params keeps every live-in arg register so call arity is
        // unchanged.
        bool variadic = false;
    };

    std::unordered_map<Addr, Info> infos;
    // Rust toolchain fingerprint forwarded to inferRegTypes so callee
    // signatures name pointer-niche Option types exactly like the
    // prototypes/bodies emitProgram produces (emit.hpp rustFp param).
    const RustFingerprint* rustFp = nullptr;
    // User --type overrides, applied on top of the inferred signature so
    // callers, prototypes, and interprocedural feedback all agree.
    const TypeOverrides* overrides = nullptr;
    // Recursion guard: info() feeds each callee its own interprocedural
    // feedback, which recursively queries this cache. A cyclic call graph
    // reports the in-progress callee as unknown — types lose precision but
    // never become wrong.
    std::unordered_set<Addr> active;

    const Info* info(const ProgramView& elf, Addr addr);
    // Architecture descriptor for ABI queries inside info(); nullptr
    // resolves rv32Arch(). Set by emitters that carry an injected arch.
    const ArchInfo* arch = nullptr;
    // Whole-program functions already lifted/transformed by emitProgram,
    // keyed by entry address. info() copies these instead of decoding and
    // re-running the callee pipeline whenever possible; recursion into
    // callees outside the program selection still uses the rebuild path.
    const std::unordered_map<Addr, const Function*>* programFunctions = nullptr;
    // Shared cross-scan arity facts for the buildFunction pipeline below.
    // Without it every cache miss re-refines the callee's transitive call
    // graph with an empty local cache; with it refinement degrades to
    // deterministic-table lookups. Read+mutex-guarded writes are race-free.
    CallArityCache* arityCache = nullptr;
    // Frozen read-only view of the program-wide serially recovered entries.
    // emitProgram populates the shared cache before emitter construction
    // becomes parallel and never mutates it afterwards, so worker threads
    // can serve any serially recovered target from this snapshot instead of
    // recomputing the callee pipeline in every per-emitter local cache.
    // Semantically identical to constructor seeding, just complete.
    const std::unordered_map<Addr, Info>* sharedInfos = nullptr;
    // Authoritative whole-program signatures emitProgram finally emitted.
    // Once set they take precedence over every local entry — the same
    // result as overwriting `infos` with them, without copying the whole
    // program table into each emitter. Owned by emitProgram and frozen
    // before it is published here.
    const std::unordered_map<Addr, Info>* finalInfos = nullptr;
    // Entry the snapshot must not serve: the emitter's own function. Its
    // shared entry predates constructor-time canonicalization; the
    // constructor publishes the final self-signature into the local cache.
    Addr sharedExclude = 0;

    const std::vector<std::string>* get(const ProgramView& elf, Addr addr) {
        return &info(elf, addr)->params;
    }

    // nullptr when the callee is unknown or returns void.
    const std::string* retType(const ProgramView& elf, Addr addr) {
        const Info* callee = info(elf, addr);
        if (!callee->ok || !callee->returnsValue) return nullptr;
        return &callee->retType;
    }
};
std::string fpForwardRetType(const Function& fn, const ProgramView& elf,
                             CalleeTypes& ct);
std::unordered_map<Addr, std::string> callReturnsFor(
    const Function& fn, const ProgramView& elf, CalleeTypes& calleeTypes);
std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>>
callArgTypesFor(const Function& fn, const ProgramView& elf, CalleeTypes& calleeTypes);
void speculativeSplitRegVersions(
    Function& fn, const ProgramView& elf,
    const std::unordered_map<Addr, std::string>* callReturns,
    const std::unordered_map<Addr,
        std::unordered_map<uint32_t, std::string>>* callParams,
    const ArchInfo& arch = rv32Arch(),
    const RustFingerprint* rustFp = nullptr);
// CalleeTypes::info is defined in emit_recover.cpp; the member is declared
// inside the CalleeTypes class above (out-of-class redeclaration is ill-formed).
int precedenceOf(BinOp op);

// ---- Aggregate (struct) recovery -----------------------------------------
// Loads/stores through one base register at constant byte offsets are
// printed as `((struct S_<reg> *)base)->f_<off>` instead of raw
// `*(type *)(base + off)` arithmetic. The synthesized struct declares
// explicit byte padding so offsetof() reproduces the machine layout
// exactly; it is emitted block-scope inside the function body, so names
// cannot collide across functions.

struct StructField {
    int64_t offset = 0;
    std::string ctype;
    int width = 4;
    std::string name;  // DWARF member name; empty prints f_<offset>
};

// Bitfield member inside a synthesized aggregate: a contiguous bit range
// [lo, hi] (inclusive) of the container word at `offset`.
struct BitfieldMember {
    int lo = 0;
    int hi = 0;
    std::string name;
    std::string ctype;  // declarator type; empty uses the group container type
};

struct BitfieldGroup {
    int64_t offset = 0;    // container byte offset within the struct
    int widthBytes = 4;    // container width (the replaced field's width)
    std::vector<BitfieldMember> members;  // sorted by lo, non-overlapping
    // True when any member was proven sign-extending (arithmetic-shift
    // extract idiom): fillers then use the signed container type so the
    // whole bitfield run shares one declarator signedness class.
    bool hasSigned = false;
};

// A register whose single definition is `r = *addr` and whose every use is
// provably positioned after that definition with no intervening memory
// write: the container word may be re-read through a bitfield member at
// each use site while the register keeps the raw load for plain uses.
// Maps temp register -> the defining Load expression.
using LoadTempMap = std::unordered_map<uint32_t, ExprPtr>;

struct StructDef {
    std::string name;
    std::vector<StructField> fields;  // sorted by offset, non-overlapping
    // Bitfield groups recovered from mask/shift idioms: each replaces the
    // byte field that used to sit at `offset` (that field is removed from
    // `fields`). Members are sorted by lo and never overlap.
    std::vector<BitfieldGroup> bitfields;
    // DWARF-declared bitfield members (StructMemberOverride entries with
    // bitSize > 0) inside this aggregate. recoverBitfields prefers these
    // real names/types over synthesized `f_bLo_Hi` names when a container
    // field's accesses are all bitfield idioms.
    std::vector<StructMemberOverride> dwarfBits;
    // Qualified load temps whose container load targets THIS base
    // register's fields (see LoadTempMap). Stored per-struct so the
    // ExprPrinter — which only receives the StructMap — can resolve
    // `Reg -> Load` for extract/insert idiom matching without signature
    // changes. Maps are disjoint across structs (a temp has one load).
    LoadTempMap loadTemps;
    // Qualified value temps (reg -> single defining expression) for the
    // bitfield matchers' value-temp splitting (see LoadTempMap). Unlike
    // loadTemps these are function-wide, not per-container: every struct
    // carries the same set so the printer's per-struct lookup resolves a
    // temp no matter which container the temp's own loads target.
    LoadTempMap valueTemps;
    // Frame-slot (stack object) aggregate synthesized by the frame
    // bitfield pass: accesses through `reg + frameAnchor + group.offset`
    // (e.g. `s0 - 20` -> reg=s0, frameAnchor=-20) print as bitfield member
    // accesses on `struct S_frame_<reg>_<anchor>`. `frameAnchor` is the
    // byte delta of the struct base relative to `reg`; bitfield group
    // offsets are rebased to it (always >= 0). Register-recovered structs
    // leave both at their defaults (isFrame=false, frameAnchor=0).
    bool isFrame = false;
    int64_t frameAnchor = 0;
    // True when the layout is a pure access-pattern guess (no DWARF or
    // --type/StructOverride evidence named it). The declaration printer
    // marks these honestly so a synthesized `S_*` tag is never mistaken
    // for a recovered source type.
    bool heuristic = false;
};

using StructMap = std::unordered_map<uint32_t, StructDef>;

// Read-only resolver for load temps, usable both by the recovery scan
// (flat per-function map) and the emitter (per-StructDef maps).
struct BitTempLookup {
    const LoadTempMap* flat = nullptr;
    const StructMap* byStruct = nullptr;
    // Qualified value temps for the recovery scan (reg -> defining
    // expression). The emitter reaches the same temps through
    // StructDef::valueTemps instead.
    const LoadTempMap* vflat = nullptr;
    const ExprPtr* operator()(uint32_t reg) const {
        if (flat) {
            const auto it = flat->find(reg);
            return it == flat->end() ? nullptr : &it->second;
        }
        if (byStruct) {
            for (const auto& [base, sd] : *byStruct) {
                const auto it = sd.loadTemps.find(reg);
                if (it != sd.loadTemps.end()) return &it->second;
            }
        }
        return nullptr;
    }
    // Resolves a value temp to its single defining expression: the flat
    // scan map first, then every struct's valueTemps (the emitter path).
    const ExprPtr* valueTemp(uint32_t reg) const {
        if (vflat) {
            const auto it = vflat->find(reg);
            if (it != vflat->end()) return &it->second;
        }
        if (byStruct) {
            for (const auto& [base, sd] : *byStruct) {
                const auto it = sd.valueTemps.find(reg);
                if (it != sd.valueTemps.end()) return &it->second;
            }
        }
        return nullptr;
    }
};
int ctypeBitWidth(const std::string& t);
std::string bitfieldCtype(const std::string& t, int bits);

// Heuristic stack-aggregate recovery for stripped binaries: recoverFrame
// promotes each word-sized stack slot to a pseudo-register (0x100 + byte
// depth, printed `local_N`). A run of at least two slots at consecutive
// 4-byte depths is very likely one aggregate local, so the member registers
// are renamed to `s.f_<off>` and declared as fields of a packed struct
// instead of unrelated `local_N` scalars. Offsets are relative to the
// cluster's highest slot (smallest depth).
struct FrameStructMember {
    uint32_t reg = 0;
    int64_t off = 0;
    std::string ctype;
    std::string name;  // f_<off>
};
struct FrameStructDef {
    std::string tag;
    std::string var;
    std::vector<FrameStructMember> members;  // sorted by off
};
bool isFrameSlotPseudoReg(uint32_t r);

// Defined below with the other aggregate helpers; forward-declared so the
// bitfield matchers can resolve field accesses.
bool constOffsetAddr(const ExprPtr& e, uint32_t& base, bool& baseSet,
                     int64_t& off, int depth = 0,
                     const ArchInfo& arch = rv32Arch());
bool lowOnesMask(uint32_t m, int& kOut);
std::optional<std::pair<ExprPtr, uint32_t>> andImmParts(const ExprPtr& e);

struct BitExtract {
    ExprPtr load;        // container Load node
    int lo = 0, hi = 0;  // inclusive bit range within the container word
    // True when the idiom sign-extends (arithmetic-shift pair): the
    // extracted value is the signed interpretation of bits [lo, hi].
    // Only the [0, 31-s] `Sar(Shl(x, s), s)` form is recognized; it
    // always has lo == 0.
    bool signExt = false;
};
const ExprPtr* bitContainer(const ExprPtr& x, const BitTempLookup* temps);
std::optional<BitExtract> matchBitExtract(const ExprPtr& e,
                                           const BitTempLookup* temps =
                                               nullptr);

struct BitInsert {
    ExprPtr load;      // preserve-side Load (same address as the store)
    ExprPtr value;     // source value before masking/shifting
    int lo = 0, hi = 0;  // inclusive bit range within the container word
};

// Shape of the "inserted bits" side of a bitfield store, before the
// preserve mask is taken into account.
struct InsertShape {
    int n = 0;             // destination bit position
    ExprPtr value;         // value before the position shift
    bool hasAndMask = false;
    uint32_t andMask = 0;  // mask applied after the shift (or at n == 0)
};
std::optional<InsertShape> insertShape(const ExprPtr& ins);
bool exprFitsMask(const ExprPtr& v, uint32_t fieldMask,
                  const BitTempLookup* temps, int depth = 0);
std::optional<BitInsert> matchBitInsert(const ExprPtr& e, const ExprPtr& addr,
                                        uint32_t width,
                                        const BitTempLookup* temps =
                                            nullptr);
bool structFieldAt(const StructMap& structs, const ExprPtr& addr,
                   uint32_t width, uint32_t& baseOut, int64_t& offOut,
                   const ArchInfo& arch = rv32Arch());
bool frameContainerKey(const StructMap& structs, const FrameSlots* slots,
                       const ExprPtr& addr, uint32_t width,
                       uint32_t& regOut, int64_t& deltaOut,
                       const ArchInfo& arch = rv32Arch());

// Accumulated evidence for one observed bit range [lo, hi]: whether an
// insert idiom writes it, and which extension behavior extracts proved
// (0 = none yet, 1 = zero-extending, 2 = sign-extending). A range seen
// with BOTH extension behaviors cannot be modeled by one member.
struct BitRangeAcc {
    bool insert = false;
    int sign = 0;
};

// Per-offset access classification for bitfield recovery: `plain` marks
// any load/store that is not part of a recognized idiom (disqualifies the
// offset); `tempDef` marks the defining load of a qualified load temp —
// its plain uses ride on the register, so the single raw load it prints
// is the split-temp case rather than an unrelated whole-word access.
// `bad` marks an idiom access whose bit range cannot be modeled.
struct BitfieldScan {
    struct OffInfo {
        bool plain = false;
        bool tempDef = false;
        bool bad = false;
        // Container access width in bytes (frame candidates only — record
        // sites call noteFrameWidth). A second width at the same
        // (reg, delta) marks the entry bad: the container is ambiguous.
        int width = 0;
        std::map<std::pair<int, int>, BitRangeAcc> ranges;
    };
    std::unordered_map<uint32_t, std::map<int64_t, OffInfo>> byBase;
};
void noteFrameWidth(BitfieldScan::OffInfo& oi, uint32_t width);
bool noteExtractSign(BitRangeAcc& acc, bool signExt);
void scanBitfieldExpr(const ExprPtr& e, StructMap& structs,
                      BitfieldScan& scan, const BitTempLookup* temps,
                      const FrameSlots* slots, int depth = 0,
                      const ArchInfo& arch = rv32Arch(),
                      bool tempDefLoads = false);
void scanBitfieldStmt(const Stmt& stmt, StructMap& structs,
                      BitfieldScan& scan, const BitTempLookup* temps,
                      const FrameSlots* slots,
                      const ArchInfo& arch = rv32Arch());
bool bitMemBarrier(const Stmt& stmt);
void collectRegUsePos(const ExprPtr& e, int block, int stmt, uint32_t reg,
                      std::vector<std::pair<int, int>>& out, int depth = 0);
void collectStmtRegUsePos(const Stmt& stmt, int block, int stmtIdx,
                          uint32_t reg,
                          std::vector<std::pair<int, int>>& out);
bool exprMentionsReg(const ExprPtr& e, uint32_t reg, int depth = 0);
bool exprExposesTemp(const ExprPtr& e, uint32_t reg,
                     const BitTempLookup& lookup, int depth = 0);
bool stmtExposesTemp(const Stmt& stmt, uint32_t reg,
                     const BitTempLookup& lookup);
LoadTempMap collectLoadTemps(const Function& fn, StructMap& structs,
                             const FrameSlots* slots,
                             const ArchInfo& arch = rv32Arch());
std::string unsignedContainerCtype(int widthBytes);
std::string signedContainerCtype(int widthBytes);
bool isSignedIntCtype(const std::string& t);

// Rewrites recovered aggregates whose every access at a field offset is a
// mask/shift bitfield idiom: the byte field is replaced by bitfield
// members. Runs on the final IR inside emitFunction, after recoverStructs.
void buildFrameBitfieldGroups(BitfieldScan& scan, StructMap& structs);
void recoverBitfields(const Function& fn, StructMap& structs,
                      const FrameSlots* slots,
                      const ArchInfo& arch = rv32Arch());
void buildFrameBitfieldGroups(BitfieldScan& scan, StructMap& structs);
int frameFieldSize(const std::string& t,
                   const ArchInfo& arch = rv32Arch());
bool constOffsetAddr(const ExprPtr& e, uint32_t& base, bool& baseSet,
                     int64_t& off, int depth,
                     const ArchInfo& arch);

// Per-offset access record: a field is only emitted when every access at
// that offset agrees on width (and sign for loads). FP accesses
// (flw/fld/fsw/fsd) are tracked separately: they can form float/double
// members, and an offset touched by BOTH integer and FP accesses is a
// union-shaped conflict that vetoes the field.
struct OffsetAccess {
    std::set<std::pair<int, bool>> loadKinds;  // (width, signExt) int loads
    std::set<int> storeWidths;                 // int stores
    std::set<int> fpLoadWidths;                // flw/fld widths (bytes)
    std::set<int> fpStoreWidths;               // fsw/fsd widths (bytes)
};

using OffsetMap = std::map<int64_t, OffsetAccess>;
using AccessTable = std::unordered_map<uint32_t, OffsetMap>;
void noteConstAccess(const ExprPtr& addr, AccessTable& acc, bool isStore,
                     uint32_t storeWidth = 0, uint32_t fpSize = 0,
                     const ArchInfo& arch = rv32Arch());
void collectExprAccesses(const ExprPtr& e, AccessTable& acc, int depth = 0,
                         const ArchInfo& arch = rv32Arch());
void collectStmtAccesses(const Stmt& stmt, AccessTable& acc,
                         const ArchInfo& arch = rv32Arch());
StructMap recoverStructs(const Function& fn, const TypeMap* types,
                        const std::unordered_map<uint32_t, StructOverride>* ov =
                            nullptr,
                        const ArchInfo& arch = rv32Arch());

// Program-scope aggregate dedup (emitProgram): a fingerprint of
// everything the packed-struct declaration prints — byte fields and
// bitfield groups including member names (they appear in `->name`
// accesses, so a member-name difference is a layout difference). Two
// StructDefs may share one file-scope declaration only when their keys
// compare equal; printer-only state (loadTemps/valueTemps/dwarfBits)
// is deliberately excluded.
std::string structLayoutKey(const StructDef& sd);

// Emits one packed-struct declaration for `sd` into `out`. `indent`
// prefixes the `struct`/`};` lines — two spaces inside function bodies,
// empty at file scope — so per-function and program-scope declarations
// are spelled identically. Shared by Emitter::emit and emitProgram's
// deduplicated file-scope section.
void appendStructDefDecl(std::string& out, const StructDef& sd,
                         const DwarfTypes* dwarfTypes,
                         const std::string& indent);

std::string canonicalObjectName(const ProgramView& elf, const ElfSymbol& sym);
std::string fpImmText(int64_t bits, uint32_t width);
std::string fpCvtToIntText(const std::string& arg, bool isUnsigned);

class ExprPrinter {
public:
    explicit ExprPrinter(const TypeMap* types = nullptr, const ProgramView* elf = nullptr,
                         const StructMap* structs = nullptr,
                         const ScalarObjectMap* scalarObjs = nullptr,
                         const RegNames* names = nullptr,
                         const FrameSlots* slots = nullptr,
                         const ArchInfo& arch = rv32Arch())
        : types_(types), elf_(elf), structs_(structs), scalarObjs_(scalarObjs),
          names_(names), slots_(slots), arch_(arch) {}

    std::string regText(uint32_t reg) const { return nameOfReg(reg, names_, arch_); }

    // The scalar-object entry for an absolute access address, when the
    // access width matches the object's uniform access width.
    const ScalarObject* scalarObject(Addr addr, uint32_t width) const {
        if (!scalarObjs_) return nullptr;
        const auto it = scalarObjs_->find(addr);
        if (it == scalarObjs_->end() || it->second.isArray ||
            it->second.width != width) return nullptr;
        return &it->second;
    }

    // A load/store through `s0 - k` names the DWARF fbreg slot at -k.
    // The width must match the slot's declared type exactly — a byte
    // access into a word slot keeps the raw dereference form.
    const FrameSlot* frameSlotMatch(const ExprPtr& addr, uint32_t width) const {
        if (!slots_ || !addr || addr->kind != Expr::Kind::Bin) return nullptr;
        int64_t fb = 0;
        bool match = false;
        if (addr->binOp == BinOp::Sub && addr->lhs && addr->rhs &&
            addr->lhs->kind == Expr::Kind::Reg && addr->lhs->reg == arch_.conv.framePointer &&
            addr->rhs->kind == Expr::Kind::Imm) {
            fb = -addr->rhs->imm;
            match = true;
        } else if (addr->binOp == BinOp::Add && addr->lhs && addr->rhs &&
                   addr->lhs->kind == Expr::Kind::Reg && addr->lhs->reg == arch_.conv.framePointer &&
                   addr->rhs->kind == Expr::Kind::Imm) {
            fb = addr->rhs->imm;
            match = true;
        }
        if (!match) return nullptr;
        for (const FrameSlot& s : *slots_) {
            if (s.fbreg == fb && s.width == static_cast<int>(width))
                return &s;
        }
        return nullptr;
    }

    std::string frameSlotName(const ExprPtr& addr, uint32_t width) const {
        if (const FrameSlot* s = frameSlotMatch(addr, width)) return s->name;
        return {};
    }

    // `name.member` for an access into a by-value aggregate local's home
    // slot: the absolute fbreg equals slot.fbreg + member.offset and the
    // access width must equal the member's declared width.
    std::string frameSlotMemberName(const ExprPtr& addr, uint32_t width) const {
        if (!slots_ || !addr || addr->kind != Expr::Kind::Bin) return {};
        int64_t fb = 0;
        bool match = false;
        if (addr->binOp == BinOp::Sub && addr->lhs && addr->rhs &&
            addr->lhs->kind == Expr::Kind::Reg && addr->lhs->reg == arch_.conv.framePointer &&
            addr->rhs->kind == Expr::Kind::Imm) {
            fb = -addr->rhs->imm;
            match = true;
        } else if (addr->binOp == BinOp::Add && addr->lhs && addr->rhs &&
                   addr->lhs->kind == Expr::Kind::Reg && addr->lhs->reg == arch_.conv.framePointer &&
                   addr->rhs->kind == Expr::Kind::Imm) {
            fb = addr->rhs->imm;
            match = true;
        }
        if (!match) return {};
        for (const FrameSlot& s : *slots_) {
            if (s.structName.empty()) continue;
            for (const auto& m : s.structMembers) {
                // Bitfield members have no byte-granular address; a word
                // access at their floor byte offset must not print `s.b`.
                if (m.bitSize > 0) continue;
                if (m.offset < 0 || m.offset > (int64_t{1} << 20)) continue;
                if (fb == s.fbreg + m.offset &&
                    m.width == static_cast<int>(width))
                    return s.name + "." + m.name;
            }
        }
        return {};
    }

    // `name.member` for a DWARF bitfield inside a by-value aggregate
    // local: the machine access is a container-word load at `addr` whose
    // mask/shift extract covers exactly the member's absolute bit range
    // [lo, hi] within that load. `&s.bitfield` is illegal C, so this is
    // only used for value reads/writes through the extract/insert idioms.
    std::string frameSlotBitfieldName(const ExprPtr& addr, int lo,
                                      int hi, uint32_t width) const {
        if (!slots_ || !addr || addr->kind != Expr::Kind::Bin) return {};
        int64_t fb = 0;
        bool match = false;
        if (addr->binOp == BinOp::Sub && addr->lhs && addr->rhs &&
            addr->lhs->kind == Expr::Kind::Reg && addr->lhs->reg == arch_.conv.framePointer &&
            addr->rhs->kind == Expr::Kind::Imm) {
            fb = -addr->rhs->imm;
            match = true;
        } else if (addr->binOp == BinOp::Add && addr->lhs && addr->rhs &&
                   addr->lhs->kind == Expr::Kind::Reg && addr->lhs->reg == arch_.conv.framePointer &&
                   addr->rhs->kind == Expr::Kind::Imm) {
            fb = addr->rhs->imm;
            match = true;
        }
        if (!match) return {};
        for (const FrameSlot& s : *slots_) {
            if (s.structName.empty()) continue;
            const int64_t aoff = fb - s.fbreg;  // byte offset into struct
            if (aoff < 0) continue;
            const int64_t winLo = aoff * 8;
            const int64_t winHi = winLo + static_cast<int64_t>(width) * 8;
            for (const auto& m : s.structMembers) {
                if (m.bitSize <= 0 || m.bitOffset < 0) continue;
                // The member's whole bit range must lie inside the
                // container load: `L >> 8` on a byte load cannot name a
                // member living in the next byte.
                if (m.bitOffset + m.bitSize > winHi) continue;
                if (m.bitOffset == winLo + lo &&
                    m.bitOffset + m.bitSize - 1 == winLo + hi)
                    return s.name + "." + m.name;
            }
        }
        return {};
    }

    // `e` is a Load of a DWARF-named pointer home slot (`*(s0-k)` holding
    // a `T *` param/local) — the loaded value is the pointer itself.
    const FrameSlot* slotPtrLoad(const ExprPtr& e) const {
        if (!e || e->kind != Expr::Kind::Load || !e->lhs) return nullptr;
        const FrameSlot* s = frameSlotMatch(e->lhs, e->width);
        if (!s) return nullptr;
        return ptrElemSize(s->type) > 0 ? s : nullptr;
    }

    // Value-position `s0 - k`: the address of a DWARF slot (`&s`) or of a
    // struct member (`&p.x`). Only used at top-level precedence so nested
    // arithmetic keeps byte-offset form (`(s0 - 28) + 4`, not `&p + 4`).
    std::string frameSlotAddrName(const ExprPtr& e) const {
        if (!slots_ || !e || e->kind != Expr::Kind::Bin) return {};
        int64_t fb = 0;
        bool match = false;
        if (e->binOp == BinOp::Sub && e->lhs && e->rhs &&
            e->lhs->kind == Expr::Kind::Reg && e->lhs->reg == arch_.conv.framePointer &&
            e->rhs->kind == Expr::Kind::Imm) {
            fb = -e->rhs->imm;
            match = true;
        } else if (e->binOp == BinOp::Add && e->lhs && e->rhs &&
                   e->lhs->kind == Expr::Kind::Reg && e->lhs->reg == arch_.conv.framePointer &&
                   e->rhs->kind == Expr::Kind::Imm) {
            fb = e->rhs->imm;
            match = true;
        }
        if (!match) return {};
        for (const FrameSlot& s : *slots_) {
            if (s.fbreg == fb) return "&" + s.name;
            for (const auto& m : s.structMembers) {
                // `&s.bitfield` is illegal C — bitfield members never
                // produce an address-of name.
                if (m.bitSize > 0) continue;
                if (m.offset < 0 || m.offset > (int64_t{1} << 20)) continue;
                if (fb == s.fbreg + m.offset)
                    return "&" + s.name + "." + m.name;
            }
        }
        return {};
    }

    // True when `e` prints as `&name`/`&s.member` in value position — the
    // frameSlotAddrName substitution. The IR shape (`s0 ± k`) is not
    // pointer-candidacy typed, so exprPrintsPtr misses it; callers that
    // reconcile scalar vs pointer destinations must check this separately.
    bool printsFrameSlotAddr(const ExprPtr& e) const {
        return !frameSlotAddrName(e).empty();
    }

    // valuePos=false suppresses the `s0 - k` -> `&slot` substitution for
    // sub-expression positions (array indices, scale terms) where an
    // address-of would be scaled or subscripted into invalid C.
    // Substitution map for DAG memoization: shared pure subtrees are
    // hoisted into statement-local temps by stmtText; occurrences print
    // as the temp name. Populated before printing, read-only during it.
    std::unordered_map<const Expr*, std::string> dagSubst_;

    // Public probe for DAG-memoization candidate filtering (the classifier
    // itself lives in the private section).
    bool exprIsFpValued(const ExprPtr& e) const { return exprFpValued(e); }
    // The per-kind printers recurse through print(); keeping them out of
    // line stops their large frames from being merged back into it.
#if defined(_MSC_VER)
#define DC_EMIT_NOINLINE __declspec(noinline)
#else
#define DC_EMIT_NOINLINE __attribute__((noinline))
#endif
    struct PrintedExpr {
        std::string text;
        int precedence = 100;
    };

    std::string print(const ExprPtr& expr, int parentPrecedence = 0,
                      bool valuePos = true) const {
        if (!expr) return "0";
        // DAG-memoized shared subtrees print as their hoisted temp
        // name; the temp is an atomic identifier at any precedence.
        if (!dagSubst_.empty()) {
            const auto sit = dagSubst_.find(expr.get());
            if (sit != dagSubst_.end() && !sit->second.empty())
                return sit->second;
        }
        // Display-only lazy-flag recovery: x64 cmp/jcc shapes otherwise
        // print as boolean assembly over __dc_flag_* helpers. Normalize a
        // copy for notation only; the IR seen by passes and the structurer
        // is unchanged (IR-level canonicalization currently exposes the
        // known tail-duplication artifacts). Gate the pool call narrowly —
        // most arithmetic Bin nodes cannot match these rules.
        const auto borrowLike = [](const ExprPtr& x) {
            return x &&
                   ((x->kind == Expr::Kind::Flag &&
                     x->auxOp == static_cast<uint32_t>(FlagOp::CarrySub)) ||
                    (x->kind == Expr::Kind::Bin &&
                     isUnsignedComparison(x->binOp)));
        };
        bool maybeLazyFlagCompare =
            expr->kind == Expr::Kind::Flag &&
            expr->auxOp == static_cast<uint32_t>(FlagOp::CarrySub);
        if (!maybeLazyFlagCompare && expr->kind == Expr::Kind::Un &&
            expr->unOp == UnOp::LogNot && expr->lhs &&
            ((expr->lhs->kind == Expr::Kind::Bin &&
              (expr->lhs->binOp == BinOp::Or ||
               isComparison(expr->lhs->binOp))) ||
             (expr->lhs->kind == Expr::Kind::Flag &&
              expr->lhs->auxOp == static_cast<uint32_t>(FlagOp::CarrySub)))) {
            maybeLazyFlagCompare = true;
        }
        if (!maybeLazyFlagCompare && expr->kind == Expr::Kind::Bin) {
            if (expr->binOp == BinOp::Or) {
                // Composite roots need a direct borrow/comparison child;
                // deeper valid subshapes print through their own recursive
                // Or node. This keeps vector mask Or trees out of the pool.
                maybeLazyFlagCompare = borrowLike(expr->lhs) ||
                                       borrowLike(expr->rhs);
            } else if (expr->binOp == BinOp::Eq || expr->binOp == BinOp::Ne) {
                const ExprPtr& nz = expr->lhs && expr->lhs->kind == Expr::Kind::Imm &&
                                            expr->lhs->imm == 0
                                        ? expr->rhs
                                        : expr->lhs;
                maybeLazyFlagCompare =
                    nz &&
                    ((nz->kind == Expr::Kind::Bin &&
                      (isComparison(nz->binOp) || nz->binOp == BinOp::Or)) ||
                     (nz->kind == Expr::Kind::Flag &&
                      nz->auxOp == static_cast<uint32_t>(FlagOp::CarrySub)));
            }
        }
        if (maybeLazyFlagCompare) {
            const ExprPtr display =
                normalizeUnsignedFlagCompareText(expr, arch_);
            if (display.get() != expr.get())
                return print(display, parentPrecedence, valuePos);
        }
        // `s0 - k` in value position is a slot/member address (`&s`,
        // `&p.x`) — only at top level, where no enclosing arithmetic
        // could misinterpret the pointer as a byte offset.
        if (parentPrecedence == 0 && valuePos) {
            if (const std::string an = frameSlotAddrName(expr); !an.empty())
                return an;
        }

        int precedence = 100;
        std::string text;
        switch (expr->kind) {
            case Expr::Kind::Imm: {
                PrintedExpr printed = printImmKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            case Expr::Kind::Reg: {
                PrintedExpr printed = printRegKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            case Expr::Kind::Ssa: {
                PrintedExpr printed = printSsaKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            case Expr::Kind::Opaque: {
                PrintedExpr printed = printOpaqueKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            case Expr::Kind::FImm: {
                PrintedExpr printed = printFImmKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            case Expr::Kind::Fma: {
                PrintedExpr printed = printFmaKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            case Expr::Kind::Load: {
                PrintedExpr printed = printLoadKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            case Expr::Kind::Un: {
                PrintedExpr printed = printUnKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            case Expr::Kind::Bin: {
                PrintedExpr printed = printBinKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            // IR v2 kinds: Extract/Concat print real C when the bit
            // window/join is statically known and fits a 64-bit value
            // (the sleigh SUBPIECE/PIECE and bitrange paths produce
            // these); degenerate or wider windows keep the placeholder.
            // FP-valued operands contribute their raw bit pattern via
            // the same union pun UnOp::FMvXD prints — a numeric cast
            // would silently convert the double VALUE.
            case Expr::Kind::Extract: {
                PrintedExpr printed = printExtractKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            case Expr::Kind::Concat: {
                PrintedExpr printed = printConcatKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            case Expr::Kind::ZeroExt: {
                PrintedExpr printed = printZeroExtKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            case Expr::Kind::SignExt: {
                PrintedExpr printed = printSignExtKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            case Expr::Kind::Intrinsic: {
                PrintedExpr printed = printIntrinsicKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            case Expr::Kind::Flag: {
                PrintedExpr printed = printFlagKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
            case Expr::Kind::Select: {
                PrintedExpr printed = printSelectKind(expr);
                text = std::move(printed.text);
                precedence = printed.precedence;
                break;
            }
        }

        if (precedence < parentPrecedence) return "(" + text + ")";
        return text;
    }

    DC_EMIT_NOINLINE PrintedExpr printImmKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            result.text = valueObjectText(expr->imm);
            if (result.text.empty()) result.text = stringLiteralText(expr->imm);
            if (result.text.empty()) result.text = immText(expr->imm);
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printRegKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            result.text = expr->reg == arch_.conv.zeroReg ? "0" : regText(expr->reg);
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printSsaKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            result.text = "v" + std::to_string(expr->ssa);
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printOpaqueKind(const ExprPtr&) const {
        PrintedExpr result;
        do {
            result.text = "0 /* unknown */";
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printFImmKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            result.text = fpImmText(expr->imm, expr->width);
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printFmaKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            const char* fn = expr->width == 4 ? "fmaf" : "fma";
            const std::string a = print(expr->lhs, 0);
            const std::string b = print(expr->rhs, 0);
            const std::string c = print(expr->selElse, 0);
            switch (expr->fmaOp) {
                case 0: result.text = fn + std::string("(") + a + ", " + b + ", " + c + ")"; break;
                case 1: result.text = fn + std::string("(") + a + ", " + b + ", -(" + c + "))"; break;
                case 2: result.text = fn + std::string("(-") + a + ", " + b + ", " + c + ")"; break;
                default: result.text = std::string("-(") + fn + "(" + a + ", " + b + ", " + c + "))"; break;
            }
            result.precedence = 100;
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printLoadKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            if (expr->width == 16 && !expr->fpSize) {
                const std::string aT = print(expr->lhs, 0);
                const bool scalarA = scalarIntText(expr->lhs, aT);
                result.text = "dc_load128(" +
                              std::string(scalarA ? "(" : "(uintptr_t)(") +
                              aT + "))";
                result.precedence = 100;
                break;
            }
            if (expr->fpSize) {
                // FP-typed load: flw/fld read a float/double value.
                // A recovered aggregate's float/double member prints
                // as `->f_<off>`; anything else keeps the raw cast.
                const std::string ft = expr->fpSize == 4 ? "float" : "double";
                if (const std::string sf = structFieldAccess(
                        expr->lhs, expr->width, false, false,
                        ft.c_str());
                    !sf.empty()) {
                    result.text = sf;
                    break;
                }
                const std::string addr =
                    expr->lhs && expr->lhs->kind == Expr::Kind::Imm
                        ? immText(expr->lhs->imm)
                        : print(expr->lhs, 0);
                result.text = ptrDerefText(ft, expr->lhs, addr);
                break;
            }
            const std::string lt = loadType(expr->width, expr->signExt);
            if (expr->lhs && expr->lhs->kind == Expr::Kind::Imm) {
                const Addr a = static_cast<Addr>(expr->lhs->imm);
                if (const ScalarObject* so = scalarObject(a, expr->width)) {
                    result.text = so->name;
                    break;
                }
                // A word load from a slot an applied relocation tied to
                // an undefined symbol yields that symbol's address:
                // print `&name`/`name` plus the reloc addend instead of
                // dereferencing the (zero) relocated contents.
                if (elf_ && expr->width ==
                                 static_cast<uint32_t>(arch_.addrBits / 8)) {
                    int32_t xadd = 0;
                    if (const ElfExternal* ext = elf_->externAt(a, &xadd)) {
                        std::string t = ext->function
                            ? "(intptr_t)(" + sanitizeName(ext->name) + ")"
                            : "(intptr_t)(&" + sanitizeName(ext->name) + ")";
                        if (xadd > 0) {
                            t += " + " + std::to_string(xadd);
                        } else if (xadd < 0) {
                            t += " - " +
                                 std::to_string(-static_cast<int64_t>(xadd));
                        }
                        result.text = t;
                        break;
                    }
                }
                if (const std::string oa = objectAddrText(expr->lhs->imm); !oa.empty()) {
                    result.text = "*(" + lt + " *)(" + oa + ")";
                    break;
                }
            }
            if (const std::string sn = frameSlotName(expr->lhs, expr->width);
                !sn.empty()) {
                result.text = sn;
                break;
            }
            if (const std::string mn = frameSlotMemberName(expr->lhs, expr->width);
                !mn.empty()) {
                result.text = mn;
                break;
            }
            if (const std::string sf =
                    structFieldAccess(expr->lhs, expr->width, expr->signExt, false);
                !sf.empty()) {
                result.text = sf;
                break;
            }
            // A whole-address load through a pointer-typed register drops
            // the intptr_t cast and reads as a normal dereference.
            if (expr->lhs && expr->lhs->kind == Expr::Kind::Reg &&
                isPtrType(typeName(types_, expr->lhs->reg, arch_))) {
                const std::string addr = regText(expr->lhs->reg);
                const std::string bt = typeName(types_, expr->lhs->reg, arch_);
                result.text = lt == ptrPointee(bt) ? "*" + addr
                                            : "*(" + lt + " *)(" + addr + ")";
            } else if (const std::string id =
                           (lt == "int32_t" || lt == "uint8_t" ||
                            lt == "uint16_t" || lt == "int64_t" ||
                            lt == "uint64_t")
                               ? indexedDeref(expr->lhs, expr->width)
                               : "";
                       !id.empty()) {
                result.text = id;
            } else if (const std::string ba = printByteAddr(expr->lhs); !ba.empty()) {
                result.text = "*(" + lt + " *)(" + ba + ")";
            } else {
                // An Imm address operand keeps numeric form — a string
                // literal would claim lvalue/string semantics it lacks.
                // The intptr_t hop appears only where it is load-bearing
                // (wide-container operands) — see printsPtrConvertible.
                const std::string addr =
                    expr->lhs && expr->lhs->kind == Expr::Kind::Imm
                        ? immText(expr->lhs->imm)
                        : print(expr->lhs, 0);
                result.text = ptrDerefText(lt, expr->lhs, addr);
            }
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printUnKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            // Zicsr CSR access: reads and store-target markers print as
            // `csr_<name>` lvalues (unknown numbers keep csr_0xNNN).
            if (expr->unOp == UnOp::CsrRead || expr->unOp == UnOp::CsrAddr) {
                result.text = csrLvalue(csrIndex(expr));
                result.precedence = 100;
                break;
            }
            // RV32F/D unary ops: sqrt, conversions, raw moves, fclass.
            if (expr->unOp >= UnOp::FSqrtS) {
                const std::string arg = print(expr->lhs, 0);
                switch (expr->unOp) {
                    case UnOp::FSqrtS: result.text = "sqrtf((float)(" + arg + "))"; break;
                    case UnOp::FSqrtD: result.text = "sqrt(" + arg + ")"; break;
                    case UnOp::FMvXW: result.text = "dc_f2u32((float)(" + arg + "))"; break;
                    case UnOp::FMvWX: result.text = "dc_u32f((uint32_t)(" + arg + "))"; break;
                    case UnOp::FClassS: result.text = "dc_fclass_s((float)(" + arg + "))"; break;
                    case UnOp::FClassD: result.text = "dc_fclass_d(" + arg + ")"; break;
                    case UnOp::FCvtWS: case UnOp::FCvtWD:
                        result.text = fpCvtToIntText(arg, false); break;
                    case UnOp::FCvtWUS: case UnOp::FCvtWUD:
                        result.text = fpCvtToIntText(arg, true); break;
                    case UnOp::FCvtSW: case UnOp::FCvtDW:
                        result.text = "((" + std::string(expr->unOp == UnOp::FCvtSW
                                 ? "float" : "double") + ")(int32_t)(" +
                               arg + "))";
                        break;
                    case UnOp::FCvtSWU: case UnOp::FCvtDWU:
                        result.text = "((" + std::string(expr->unOp == UnOp::FCvtSWU
                                 ? "float" : "double") + ")(uint32_t)(" +
                               arg + "))";
                        break;
                    case UnOp::FCvtSD: result.text = "((float)(" + arg + "))"; break;
                    case UnOp::FCvtDS: result.text = "(" + arg + ")"; break;
                    // fp16/bf16 <-> fp32 and round-to-odd narrows: the
                    // operand is a raw bit pattern (vector lane), so the
                    // helpers take/return bit patterns, not floats.
                    case UnOp::FCvtSH:
                        result.text = "dc_f16_to_f32_bits((uint32_t)(" + arg + "))";
                        break;
                    case UnOp::FCvtHS:
                        result.text = "dc_f32_to_f16_bits((uint32_t)(" + arg + "))";
                        break;
                    case UnOp::FCvtSB:
                        result.text = "dc_bf16_to_f32_bits((uint32_t)(" + arg + "))";
                        break;
                    case UnOp::FCvtBS:
                        result.text = "dc_f32_to_bf16_bits((uint32_t)(" + arg + "))";
                        break;
                    case UnOp::FCvtTO:
                        result.text = "dc_f64_to_f32_rto_bits((uint64_t)(" + arg + "))";
                        break;
                    // 64-bit int -> double bit reinterpret (fmv.d.x):
                    // dc_u64d is emitted whenever any FP code exists.
                    case UnOp::FMvDX:
                        result.text = "dc_u64d((uint64_t)(" + arg + "))";
                        break;
                    // 64-bit double bits -> int64 (fmv.x.d): the
                    // INVERSE of FMvDX. Prints self-contained — no
                    // dc_* helper exists for this direction and the
                    // helper table lives in emit_emit.cpp — so it
                    // uses a union pun (the same idiom dc_u64d
                    // implements, inverted).
                    case UnOp::FMvXD:
                        result.text = fpBitsText(arg);
                        break;
                    // FP-domain round-to-integral (double -> double):
                    // the result stays a double value in the FPR.
                    case UnOp::FTruncD: result.text = "trunc(" + arg + ")"; break;
                    case UnOp::FCeilD:  result.text = "ceil(" + arg + ")"; break;
                    case UnOp::FFloorD: result.text = "floor(" + arg + ")"; break;
                    case UnOp::FRoundD: result.text = "nearbyint(" + arg + ")"; break;
                    default: result.text = arg; break;
                }
                result.precedence = 100;
                break;
            }
            // Bitmanip unary ops print as GCC builtins. Count
            // operations are width-sensitive: ctz/clz/popcount of zero
            // and clz's leading-zero count differ between 16/32/64-bit
            // machine operands. The IR carries the domain width
            // explicitly because emission-prep rewrites can remove the
            // width-carrying Extract that originally showed it.
            if (isCountUnOp(expr->unOp) || expr->unOp == UnOp::Rev8) {
                const std::string arg = print(expr->lhs, 0);
                if (isCountUnOp(expr->unOp)) {
                    result.text = countOpText(expr->unOp, arg,
                                       countDomainWidth(expr));
                } else if (wordBits(arch_) == 64) {
                    result.text = "__builtin_bswap64((unsigned long long)(" + arg +
                           "))";
                } else {
                    result.text = "__builtin_bswap32((unsigned int)(" + arg + "))";
                }
                result.precedence = 100;
                break;
            }
            if (expr->unOp == UnOp::BitNot && exprPrintsPtr(expr->lhs)) {
                result.text = "~" + castUnsignedWord(expr->lhs, 90);
                result.precedence = 90;
                break;
            }
            if (expr->unOp == UnOp::BitNot && bitwiseFpTree(expr)) {
                // XMM bitwise instructions operate on raw vector bits even
                // though scalar xmm locals are declared double for FP use.
                // Reinterpret through the bit pattern and bitcast the
                // result back to double so assignment/extraction stays valid C.
                result.text = "dc_u64d((uint64_t)(~" +
                       bitPatternText(expr->lhs) + "))";
                result.precedence = 100;
                break;
            }
            const char* op = "?";
            switch (expr->unOp) {
                case UnOp::Neg: op = "-"; break;
                case UnOp::LogNot: op = "!"; break;
                case UnOp::BitNot: op = "~"; break;
                default: break;
            }
            result.text = std::string(op) + print(expr->lhs, 90);
            result.precedence = 90;
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printBinKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            const BinOp op = expr->binOp;
            // EVEX vpcmpb mask-computation or-chains compress to the
            // lane-compare helper: the lifter's per-lane bit assembly
            // is exact but enormous (~200 chars per lane).
            if (op == BinOp::Or) {
                ExprPtr vva, vvb, vkm;
                if (matchVpcmpbMask128(expr, vva, vvb, vkm)) {
                    result.text = "dc_vpcmpb8x128_msk(" + vectorWideText(vva) +
                           ", " + vectorWideText(vvb) + ", (uint64_t)(" +
                           print(vkm, 0) + "))";
                    result.precedence = 100;
                    break;
                }
                // pmovmskb sign-bit gather: the lifter assembles the
                // scalar mask bit by bit (~60 chars per lane in the
                // arithmetic print), the helper is the exact gather.
                ExprPtr mmb, mmh;
                int mmLanes = 0, mmHiMode = 0;
                if (matchMovmskb128(expr, mmb, mmh, mmLanes,
                                    mmHiMode)) {
                    if (mmLanes == 16) {
                        const std::string mmt = vectorWideText(mmb);
                        if (!mmt.empty()) {
                            result.text = "dc_pmovmskb8x128(" + mmt + ")";
                            result.precedence = 100;
                            break;
                        }
                    } else if (mmLanes == 32) {
                        // Unified form slices the wide base into its
                        // halves; the companion form reads each half
                        // container directly.
                        const std::string loT =
                            mmHiMode == 1
                                ? laneVectorText(mmb, 0)
                                : vectorWideText(mmb);
                        const std::string hiT =
                            mmHiMode == 1
                                ? laneVectorText(mmb, 128)
                                : vectorWideText(mmh);
                        if (!loT.empty() && !hiT.empty()) {
                            result.text = "dc_pmovmskb8x256(" + loT + ", " +
                                   hiT + ")";
                            result.precedence = 100;
                            break;
                        }
                    }
                }
                // vpcmp-style compare-mask gathers: bit i is the
                // byte-lane compare result (string/memchr scans).
                {
                    ExprPtr gaLo, gaHi, gbLo, gbHi, gkm;
                    int gLanes = 0, gOp = -1, gImmB = -1;
                    int gHmA = 0, gHmB = 0;
                    if (matchCmpGatherG(expr, gLanes, gaLo, gaHi, gbLo,
                                        gbHi, gOp, gkm, gImmB, gHmA,
                                        gHmB)) {
                        const bool wide = (gLanes == 32);
                        const std::string kmT =
                            gkm ? print(gkm, 100)
                                : (wide ? "0xffffffffull" : "0xffffull");
                        std::string text2;
                        if (wide) {
                            const std::string aloT =
                                gHmA == 1 ? laneVectorText(gaLo, 0)
                                          : vectorWideText(gaLo);
                            const std::string ahiT =
                                gHmA == 1 ? laneVectorText(gaLo, 128)
                                          : vectorWideText(gaHi);
                            std::string bloT, bhiT;
                            if (gImmB >= 0) {
                                bloT = splatLaneConstantText(
                                    static_cast<uint64_t>(gImmB), 8);
                                bhiT = bloT;
                            } else {
                                bloT = gHmB == 1
                                           ? laneVectorText(gbLo, 0)
                                           : vectorWideText(gbLo);
                                bhiT = gHmB == 1
                                           ? laneVectorText(gbLo, 128)
                                           : vectorWideText(gbHi);
                            }
                            if (!aloT.empty() && !ahiT.empty() &&
                                !bloT.empty() && !bhiT.empty()) {
                                text2 = "dc_cmpmaskg8x256(" + aloT +
                                        ", " + ahiT + ", " + bloT +
                                        ", " + bhiT + ", " +
                                        std::to_string(gOp) + ", " +
                                        kmT + ")";
                            }
                        } else {
                            const std::string aT = vectorWideText(gaLo);
                            std::string bT;
                            if (gImmB >= 0)
                                bT = splatLaneConstantText(
                                    static_cast<uint64_t>(gImmB), 8);
                            else
                                bT = vectorWideText(gbLo);
                            if (!aT.empty() && !bT.empty()) {
                                text2 = "dc_cmpmaskg8x128(" + aT +
                                        ", " + bT + ", " +
                                        std::to_string(gOp) + ", " +
                                        kmT + ")";
                            }
                        }
                        if (!text2.empty()) {
                            result.text = text2;
                            result.precedence = 100;
                            break;
                        }
                    }
                }
                ExprPtr caLo, caHi, cbLo, cbHi;
                int cmOp = -1, cmImmB = -1, cmHmA = 0, cmHmB = 0;
                if (matchCmpMask8x256(expr, caLo, caHi, cbLo, cbHi,
                                      cmOp, cmImmB, cmHmA, cmHmB)) {
                    const std::string aloT =
                        cmHmA == 1 ? laneVectorText(caLo, 0)
                                   : vectorWideText(caLo);
                    const std::string ahiT =
                        cmHmA == 1 ? laneVectorText(caLo, 128)
                                   : vectorWideText(caHi);
                    std::string bloT, bhiT;
                    if (cmImmB >= 0) {
                        bloT = splatLaneConstantText(
                            static_cast<uint64_t>(cmImmB), 8);
                        bhiT = bloT;
                    } else {
                        bloT = cmHmB == 1
                                   ? laneVectorText(cbLo, 0)
                                   : vectorWideText(cbLo);
                        bhiT = cmHmB == 1
                                   ? laneVectorText(cbLo, 128)
                                   : vectorWideText(cbHi);
                    }
                    if (!aloT.empty() && !ahiT.empty() &&
                        !bloT.empty() && !bhiT.empty()) {
                        result.text = "dc_cmpmask8x256(" + aloT + ", " +
                               ahiT + ", " + bloT + ", " + bhiT +
                               ", " + std::to_string(cmOp) + ")";
                        result.precedence = 100;
                        break;
                    }
                }
            }
            // Bitfield extract on a recovered aggregate word: prints as
            // the synthesized bitfield member (atomic, never parens).
            if (const std::string bf = bitfieldExtractText(expr);
                !bf.empty()) {
                result.text = bf;
                result.precedence = 100;
                break;
            }
            // RV32F/D binary ops: arithmetic, min/max, sign injection,
            // and comparisons (which yield an integer 0/1).
            if (isFpBinOp(op)) {
                const bool single = isFpSingle(op);
                // Operands print at atomic precedence: a bare Select
                // (precedence ~20) would otherwise be swallowed by the
                // surrounding operator — `(a + c ? x : y)` parses as
                // `(a + c) ? x : y`. The (float)(...) cast already
                // parenthesizes single-precision operands, but doubles
                // go in bare, so 100 is required for both.
                const std::string a = print(expr->lhs, 100);
                const std::string b = print(expr->rhs, 100);
                if (isFpCompare(op)) {
                    const char* sym = op == BinOp::FEqS || op == BinOp::FEqD ? "=="
                        : op == BinOp::FLtS || op == BinOp::FLtD ? "<" : "<=";
                    const std::string ae = single ? "(float)(" + a + ")" : a;
                    const std::string be = single ? "(float)(" + b + ")" : b;
                    result.text = "(" + ae + " " + sym + " " + be + ")";
                } else if (op == BinOp::FMinS || op == BinOp::FMinD ||
                           op == BinOp::FMaxS || op == BinOp::FMaxD) {
                    const std::string fn =
                        (op == BinOp::FMinS ? "fminf" : op == BinOp::FMinD ? "fmin"
                         : op == BinOp::FMaxS ? "fmaxf" : "fmax");
                    result.text = fn + "(" + (single ? "(float)(" + a + "),(float)(" + b + ")"
                                              : a + "," + b) + ")";
                } else if (op == BinOp::FSGnjS || op == BinOp::FSGnjD ||
                           op == BinOp::FSGnjnS || op == BinOp::FSGnjnD ||
                           op == BinOp::FSGnjxS || op == BinOp::FSGnjxD) {
                    const std::string fn = single ? "copysignf" : "copysign";
                    std::string signSrc;
                    if (op == BinOp::FSGnjS || op == BinOp::FSGnjD)
                        signSrc = b;
                    else if (op == BinOp::FSGnjnS || op == BinOp::FSGnjnD)
                        signSrc = "-(" + b + ")";
                    else {
                        // fsgnjx: result sign = sign(a) XOR sign(b).
                        // copysign(±1, x) extracts exactly the sign bit —
                        // correct for NaN/inf operands where a*b would
                        // produce a NaN whose sign is not the XOR — and
                        // the product is always ±1, never NaN.
                        const std::string one = single ? "1.0f" : "1.0";
                        const std::string aw =
                            single ? "(float)(" + a + ")" : a;
                        const std::string bw =
                            single ? "(float)(" + b + ")" : b;
                        signSrc = fn + "(" + one + ",(" + aw + "))*" +
                                  fn + "(" + one + ",(" + bw + "))";
                    }
                    result.text = fn + "((" + (single ? "(float)(" + a + ")" : a) + "),(" +
                           signSrc + "))";
                } else {
                    // FAdd/FSub/FMul/FDiv/FNeg per precision.
                    const char* sym = op == BinOp::FAddS || op == BinOp::FAddD ? "+"
                        : op == BinOp::FSubS || op == BinOp::FSubD ? "-"
                        : op == BinOp::FMulS || op == BinOp::FMulD ? "*" : "/";
                    const std::string ae = single ? "(float)(" + a + ")" : a;
                    const std::string be = single ? "(float)(" + b + ")" : b;
                    result.text = "(" + ae + " " + sym + " " + be + ")";
                }
                result.precedence = 100;
                break;
            }
            const char* symbol = binOpSymbol(op);

            if ((op == BinOp::And || op == BinOp::Or || op == BinOp::Xor) &&
                bitwiseFpTree(expr)) {
                // Logical SIMD instructions are integer bit operations on
                // architectural vector registers. Because the C model uses
                // double-typed xmm locals for scalar FP, spell the whole
                // bitwise tree in uint64_t bit space and bitcast the result
                // back to double; a direct `xmm0 & xmm1` is ill-formed C.
                result.text = "dc_u64d((uint64_t)(" +
                       bitPatternText(expr->lhs) + " " + symbol + " " +
                       bitPatternText(expr->rhs) + "))";
                result.precedence = 100;
                break;
            }

            if ((op == BinOp::And || op == BinOp::Or || op == BinOp::Xor) &&
                (exprPrintsPtr(expr->lhs) || exprPrintsPtr(expr->rhs))) {
                // Bitwise machine ops sometimes share a register version
                // that type recovery also uses as a pointer base. The
                // operation itself is integer bit manipulation, so both
                // sides must be reinterpreted as word bits rather than
                // forming ill-formed pointer arithmetic.
                result.text = "(" + castUnsignedWord(expr->lhs, 80) + " " +
                       symbol + " " + castUnsignedWord(expr->rhs, 81) + ")";
                result.precedence = 100;
                break;
            }

            if (isUnsignedComparison(op)) {
                result.text = "(" + castUnsignedWord(expr->lhs, 50) + " " + symbol + " " +
                       castUnsignedWord(expr->rhs, 50) + ")";
                result.precedence = 100;
                break;
            }
            // Signed/equality comparison with exactly one pointer-typed
            // operand: `p < 5` / `p == q` mixes pointer and integer,
            // which C forbids. The machine compares word-width
            // patterns, so reinterpret the pointer side as the signed
            // word type (signed semantics match slt/sle/seq on the
            // raw bits). `p == 0` stays a plain null-pointer comparison.
            if (op == BinOp::Lt || op == BinOp::Le || op == BinOp::Gt ||
                op == BinOp::Ge || op == BinOp::Eq || op == BinOp::Ne) {
                const bool lp = exprPrintsPtr(expr->lhs);
                const bool rp = exprPrintsPtr(expr->rhs);
                if (lp != rp) {
                    const ExprPtr& pexpr = lp ? expr->lhs : expr->rhs;
                    const ExprPtr& iexpr = lp ? expr->rhs : expr->lhs;
                    const bool nullCmp =
                        (op == BinOp::Eq || op == BinOp::Ne) &&
                        iexpr->kind == Expr::Kind::Imm && iexpr->imm == 0;
                    if (!nullCmp) {
                        const std::string ptxt =
                            "(" + std::string(signedWordT()) + ")(" +
                            print(pexpr, 0) + ")";
                        const std::string itxt = castSignedWord(iexpr, 50);
                        result.text = lp ? "(" + ptxt + " " + symbol + " " + itxt + ")"
                                  : "(" + itxt + " " + symbol + " " + ptxt + ")";
                        result.precedence = 100;
                        break;
                    }
                }
            }
            if (op == BinOp::DivU || op == BinOp::RemU) {
                result.text = "(" + castUnsignedWord(expr->lhs, 80) + " " + symbol + " " +
                       castUnsignedWord(expr->rhs, 81) + ")";
                result.precedence = 100;
                break;
            }
            if (op == BinOp::MulH || op == BinOp::MulHU || op == BinOp::MulHSU) {
                // High word of a 64-bit product, spelled out with explicit
                // operand signedness so the C semantics match RV32M.
                const bool lSign = op != BinOp::MulHU;
                const bool rSign = op == BinOp::MulH;
                result.text = std::string("(int32_t)((") + mulOperand(expr->lhs, lSign) + " * " +
                       mulOperand(expr->rhs, rSign) + ") >> 32)";
                result.precedence = 100;
                break;
            }
            if (op == BinOp::Clmul || op == BinOp::ClmulH ||
                op == BinOp::ClmulR) {
                // Zbc carry-less multiply has no C operator; the
                // dc_clmul* helpers (emitted when used) compute the
                // selected window of the 64-bit GF(2) product.
                const char* fn = op == BinOp::Clmul ? "dc_clmul"
                                : op == BinOp::ClmulH ? "dc_clmulh"
                                                      : "dc_clmulr";
                result.text = std::string(fn) + "(" + print(expr->lhs, 0) + "," +
                       print(expr->rhs, 0) + ")";
                result.precedence = 100;
                break;
            }
            if (op == BinOp::Shr) {
                result.text = "(" + castUnsignedWord(expr->lhs, 71) + " >> " + print(expr->rhs, 90) + ")";
                result.precedence = 100;
                break;
            }
            if (op == BinOp::Sar) {
                result.text = "(" + castSignedWord(expr->lhs, 71) + " >> " + print(expr->rhs, 90) + ")";
                result.precedence = 100;
                break;
            }
            if (op == BinOp::Shl) {
                // C binds shifts looser than +/-/*, so `a + b << c` reads
                // ambiguously even though it parses as `(a + b) << c`;
                // parenthesize any composite operand for clarity.
                result.text = print(expr->lhs, 71) + " << " + print(expr->rhs, 71);
                result.precedence = 60;
                break;
            }

            const int p = precedenceOf(op);
            const int childPrecedence = p + 1;
            // Pointer +/- integer is byte arithmetic on the machine; C
            // scales the integer operand by the pointee element size, so
            // spell it through intptr_t and keep the pointer type on the
            // result. Self-arithmetic (`p += k`) on a wide pointer never
            // reaches here — inference demotes those registers to scalar —
            // but derived defs (`q = p + k`) keep the operand's pointer
            // type, so the cast is required for correctness.
            if (op == BinOp::Add || op == BinOp::Sub) {
                const bool lp = exprPrintsPtr(expr->lhs);
                const bool rp = exprPrintsPtr(expr->rhs);
                // `int - ptr` has no pointer-result form and `i - p` is
                // not valid C — spell it as integer subtraction through
                // intptr_t (same shape as the ptr-ptr case below).
                if (op == BinOp::Sub && rp && !lp) {
                    result.text = "((intptr_t)" + print(expr->lhs, 100) +
                           " - (intptr_t)" + print(expr->rhs, 100) + ")";
                    result.precedence = 100;
                    break;
                }
                if (lp != rp && (op == BinOp::Add || lp)) {
                    const ExprPtr& pexpr = lp ? expr->lhs : expr->rhs;
                    const ExprPtr& iexpr = lp ? expr->rhs : expr->lhs;
                    // Byte pointers scale by 1 — plain `p + k` is already
                    // faithful; only wider element types need intptr_t.
                    // The pointer operand may be composite (`(p + i) + k`
                    // on an int32_t* base) — exprPtrType finds its type
                    // through the Add/Sub/Select chain, and the printed
                    // operand is already pointer-typed so (intptr_t)
                    // recovers the raw address.
                    const std::string pt = exprPtrType(pexpr, types_, 0, arch_);
                    if (ptrElemSize(pt) > 1) {
                        std::string sym = op == BinOp::Sub ? "-" : "+";
                        std::string itext;
                        if (iexpr->kind == Expr::Kind::Imm) {
                            if (op == BinOp::Add && iexpr->imm < 0) {
                                sym = "-";
                                itext = immText(-iexpr->imm);
                            } else {
                                itext = immText(iexpr->imm);
                            }
                        } else {
                            itext = "(intptr_t)" + print(iexpr, 100);
                        }
                        result.text = "(" + pt + ")((intptr_t)" +
                               print(pexpr, 100) + " " + sym + " " +
                               itext + ")";
                        result.precedence = 100;
                        break;
                    }
                }
            }
            if (op == BinOp::Add && expr->rhs->kind == Expr::Kind::Imm && expr->rhs->imm < 0) {
                result.text = print(expr->lhs, p) + " - " + immText(-expr->rhs->imm);
                result.precedence = p;
                break;
            }
            // Pointer + pointer is not valid C — the machine add is
            // integer arithmetic (e.g. `end = p + q` on two pointer-
            // typed registers). Spell it through intptr_t as an integer
            // result; pointer difference likewise yields an integer,
            // not a pointer. Operands may be composite pointer
            // expressions, so test exprPrintsPtr rather than Reg kind.
            if ((op == BinOp::Add || op == BinOp::Sub) &&
                exprPrintsPtr(expr->lhs) && exprPrintsPtr(expr->rhs)) {
                if (op == BinOp::Add) {
                    result.text = "((intptr_t)" + print(expr->lhs, 100) +
                           " + (intptr_t)" + print(expr->rhs, 100) + ")";
                    result.precedence = 100;
                } else {
                    // Byte-pointer difference: `a - b` on two uint8_t*
                    // yields ptrdiff_t in elements == the machine's byte
                    // count, so the intptr_t casts are redundant. Wider
                    // element types would scale by element size — wrong.
                    const std::string lt = exprPtrType(expr->lhs, types_, 0, arch_);
                    const std::string rt = exprPtrType(expr->rhs, types_, 0, arch_);
                    if (lt == kBytePtrType && rt == kBytePtrType) {
                        result.text = print(expr->lhs, p) + " - " +
                               print(expr->rhs, childPrecedence);
                        result.precedence = p;
                    } else {
                        result.text = "((intptr_t)" + print(expr->lhs, 100) + " - (intptr_t)" +
                               print(expr->rhs, 100) + ")";
                        result.precedence = 100;
                    }
                }
                break;
            }
            // Signed comparisons and division: an unsigned-typed
            // subexpression (e.g. an inlined DivU/Shr result) would flip
            // C semantics — `0xFFFFFFFFu < 5` is false where the machine's
            // slt says -1 < 5. Pin both operands to the signed word
            // type; the cast elides itself when the operand is provably
            // signed.
            if (op == BinOp::Lt || op == BinOp::Le || op == BinOp::Gt ||
                op == BinOp::Ge || op == BinOp::Mul || op == BinOp::Div ||
                op == BinOp::Rem) {
                result.text = castSignedWord(expr->lhs, p) + " " + symbol + " " +
                       castSignedWord(expr->rhs, childPrecedence);
                result.precedence = p;
                break;
            }
            result.text = print(expr->lhs, p) + " " + symbol + " " + print(expr->rhs, childPrecedence);
            result.precedence = p;
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printExtractKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            const unsigned wb = expr->bits;
            // Width-exactness rule shared by every slice print below:
            // the final cast truncates to uintTypeForWidth(wb) bits, so
            // when that width IS the slice width (8/16/32/64) the mask
            // keeps exactly the bits the cast would keep anyway — drop
            // it. A zero shift is identity — drop it. And when no shift
            // remains the container conversion is redundant too:
            // conversion through any unsigned integer width preserves
            // low bits exactly, so `(uint8_t)((uint64_t)x >> 0) & 0xff`
            // collapses to `(uint8_t)(x)` — the idiomatic C form.
            // Non-exact widths (bitfield slices) keep their mask.
            const bool exactW =
                wb == 8 || wb == 16 || wb == 32 || wb == 64;
            // Slices of provably-zero windows fold to the zero constant:
            // the vector-zero idiom (vpxor-self) threads Concat(0,0)
            // trees through memcmp/strlen byte compares, and printing
            // them through the concat/extract macros is both unreadable
            // and lossy.
            if (provablyZeroWindow(expr->lhs, expr->loBit, wb)) {
                result.text = "0";
                result.precedence = 100;
                break;
            }
            // Proven-wide sources must slice structurally regardless of
            // where the window lands: the container paths below print
            // the source through sliceOperandText, which degrades wide
            // concat trees to the truncating 64-bit __dc_concat macro —
            // bits [127:64] of the real value silently read as zero.
            // printWideSlice navigates the source structure instead; a
            // failure keeps the historical fallback exactly as before.
            if (wb != 0 && wb <= 128 && exprWidth(expr->lhs) > 128) {
                if (const std::string ws =
                        printWideSlice(expr->lhs, expr->loBit, wb);
                    !ws.empty()) {
                    const std::string rt =
                        wb <= 64 ? std::string(uintTypeForWidth(wb))
                                 : "unsigned __int128";
                    result.text = "(" + rt + ")(" + ws + ")";
                    result.precedence = 100;
                    break;
                }
            }
            if (wb != 0 && wb <= 64 && expr->loBit + wb <= 64) {
                if (expr->loBit == 0) {
                    if (exactW) {
                        result.text = "(" + std::string(uintTypeForWidth(wb)) + ")(" +
                               sliceOperandText(expr->lhs) + ")";
                    } else {
                        result.text = "(" + std::string(uintTypeForWidth(wb)) + ")((" +
                               sliceOperandText(expr->lhs) + ") & 0x" +
                               hexDigits((1ull << wb) - 1) + "ull)";
                    }
                } else {
                    std::string t = "((uint64_t)(" + sliceOperandText(expr->lhs) +
                                    ") >> " + std::to_string(expr->loBit) + ")";
                    if (wb < 64 && !exactW)
                        t += " & 0x" + hexDigits((1ull << wb) - 1) + "ull";
                    result.text = "(" + std::string(uintTypeForWidth(wb)) + ")(" + t + ")";
                }
            } else if (wb != 0 && wb <= 128 && expr->loBit + wb <= 128) {
                // 128-bit vector slices use GCC's unsigned __int128 in
                // emitted pseudocode. The source is coerced through the
                // bit-container rules (vector registers include their
                // high companion halves).
                const bool vectorBase =
                    expr->lhs && expr->lhs->kind == Expr::Kind::Reg &&
                    vector128Reg(expr->lhs->reg);
                if (vectorBase && expr->loBit >= 64 && wb <= 64 &&
                    !extXmmPseudo(expr->lhs->reg)) {
                    // High-half lanes come directly from the companion
                    // uint64_t local; expanding the whole 128-bit vector
                    // for every byte lane is exact but needlessly enormous.
                    const unsigned hiLo = expr->loBit - 64;
                    if (hiLo == 0 && exactW) {
                        result.text = "(" + std::string(uintTypeForWidth(wb)) + ")(" +
                               vectorHighName(expr->lhs->reg) + ")";
                    } else if (hiLo == 0) {
                        result.text = "(" + std::string(uintTypeForWidth(wb)) + ")((" +
                               vectorHighName(expr->lhs->reg) + ") & 0x" +
                               hexDigits((1ull << wb) - 1) + "ull)";
                    } else {
                        std::string t = "((uint64_t)(" +
                                        vectorHighName(expr->lhs->reg) + ") >> " +
                                        std::to_string(hiLo) + ")";
                        if (wb < 64 && !exactW)
                            t += " & 0x" + hexDigits((1ull << wb) - 1) + "ull";
                        result.text = "(" + std::string(uintTypeForWidth(wb)) + ")(" + t + ")";
                    }
                } else {
                    std::string src = sliceOperandText(expr->lhs);
                    if (vectorBase) src = vectorReg128Text(expr->lhs->reg);
                    const std::string rt = wb <= 64 ? std::string(uintTypeForWidth(wb))
                                                    : "unsigned __int128";
                    const bool exact128 = exactW || wb == 128;
                    if (expr->loBit == 0 && exactW) {
                        // Low-end slice of a 128-bit container: the cast
                        // chain collapses exactly like the 64-bit path.
                        result.text = "(" + rt + ")(" + src + ")";
                    } else {
                        std::string t = "(((unsigned __int128)(" + src + "))";
                        if (expr->loBit != 0)
                            t += " >> " + std::to_string(expr->loBit);
                        t += ")";
                        if (wb < 128 && !exact128)
                            t += " & " + u128MaskText(wb);
                        result.text = "(" + rt + ")(" + t + ")";
                    }
                }
            } else {
                // Slice of a wide (>128-bit) base: navigate the value
                // structurally instead of truncating through the 64-bit
                // __dc_extract macro. Only wide bases route here — a
                // narrow base would re-enter this exact fallback.
                if (wb != 0 && wb <= 128 && exprWidth(expr->lhs) > 128) {
                    if (const std::string ws =
                            printWideSlice(expr->lhs, expr->loBit, wb);
                        !ws.empty()) {
                        const std::string rt =
                            wb <= 64 ? std::string(uintTypeForWidth(wb))
                                     : "unsigned __int128";
                        result.text = "(" + rt + ")(" + ws + ")";
                        result.precedence = 100;
                        break;
                    }
                }
                result.text = "__dc_extract(" + print(expr->lhs, 0) + ", " +
                       std::to_string(expr->loBit) + ", " +
                       std::to_string(expr->bits) + ")";
            }
            result.precedence = 100;
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printConcatKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            const unsigned whi = concatHiPrintWidth(expr);
            const unsigned wlo = concatLoPrintWidth(expr);
            // whi/wlo > 0 is implied by the <=64 sum check below only
            // when both are nonzero; unknown widths keep the
            // placeholder (same honesty rule as ZeroExt).
            if (whi != 0 && wlo != 0 && whi + wlo == 128) {
                {
                    ExprPtr va, vb;
                    unsigned eqBits = 0;
                    std::vector<std::pair<ExprPtr, unsigned>> eqLeaves;
                    unsigned eqTotal = 0;
                    int eqLaneOffA = 0, eqLaneOffB = 0;
                    int eqImmA = -1, eqImmB = -1;
                    if (flattenConcatLeaves(expr, eqLeaves, eqTotal) &&
                        eqTotal == 128 &&
                        matchPackedEq128(expr, eqLeaves, va, vb, eqBits,
                                         eqLaneOffA, eqLaneOffB,
                                         eqImmA, eqImmB)) {
                        // The helper reads each operand slice
                        // [off, off+128) independently; positions
                        // proven uniform per operand. A splat-constant
                        // side prints as the replicated lane constant.
                        const std::string eqta =
                            eqImmA >= 0
                                ? splatLaneConstantText(
                                      static_cast<uint64_t>(eqImmA),
                                      eqBits)
                                : laneVectorText(va, eqLaneOffA);
                        const std::string eqtb =
                            eqImmB >= 0
                                ? splatLaneConstantText(
                                      static_cast<uint64_t>(eqImmB),
                                      eqBits)
                                : laneVectorText(vb, eqLaneOffB);
                        if (!eqta.empty() && !eqtb.empty()) {
                            result.text = "dc_pcmpeq" + std::to_string(eqBits) +
                                   "x128(" + eqta + ", " + eqtb + ")";
                            result.precedence = 100;
                            break;
                        }
                    }
                    int gtLaneOffA = 0, gtLaneOffB = 0;
                    if (matchPackedGt128(eqLeaves, va, vb, eqBits,
                                         gtLaneOffA, gtLaneOffB)) {
                        const std::string gta =
                            laneVectorText(va, gtLaneOffA);
                        const std::string gtb =
                            laneVectorText(vb, gtLaneOffB);
                        if (!gta.empty() && !gtb.empty()) {
                            result.text = "dc_pcmpgt" + std::to_string(eqBits) +
                                   "x128(" + gta + ", " + gtb + ")";
                            result.precedence = 100;
                            break;
                        }
                    }
                    int mmKind = -1;
                    int mmLaneOffA = 0, mmLaneOffB = 0;
                    if (matchPackedMinMax128(eqLeaves, va, vb, eqBits,
                                             mmKind, mmLaneOffA,
                                             mmLaneOffB)) {
                        const std::string mma =
                            laneVectorText(va, mmLaneOffA);
                        const std::string mmb =
                            laneVectorText(vb, mmLaneOffB);
                        if (!mma.empty() && !mmb.empty()) {
                            static const char* kMmNames[4] = {
                                "dc_pminu", "dc_pmins", "dc_pmaxu",
                                "dc_pmaxs"};
                            result.text = std::string(kMmNames[mmKind]) +
                                   std::to_string(eqBits) + "x128(" +
                                   mma + ", " + mmb + ")";
                            result.precedence = 100;
                            break;
                        }
                    }
                    {
                        ExprPtr kv, mvb;
                        int bitOff = 0, kmOffA = 0, kmOffB = 0;
                        bool zeroing = false;
                        if (matchKmerge128(eqLeaves, va, vb, kv, eqBits,
                                           bitOff, kmOffA, kmOffB,
                                           zeroing)) {
                            const std::string ka =
                                laneVectorText(va, kmOffA);
                            std::string kt =
                                "(uint64_t)(" + print(kv, 0) + ")";
                            if (bitOff)
                                kt = "(" + kt + " >> " +
                                     std::to_string(bitOff) + ")";
                            if (!ka.empty()) {
                                if (zeroing) {
                                    result.text = "dc_kzero" +
                                           std::to_string(eqBits) +
                                           "x128(" + ka + ", " + kt +
                                           ")";
                                } else {
                                    const std::string kb =
                                        laneVectorText(vb, kmOffB);
                                    if (kb.empty()) goto kmerge_done;
                                    result.text = "dc_kmerge" +
                                           std::to_string(eqBits) +
                                           "x128(" + ka + ", " + kb +
                                           ", " + kt + ")";
                                }
                                result.precedence = 100;
                                break;
                            }
                        }
                    kmerge_done:;
                    }
                    {
                        int bbOffA = 0, bbOffB = 0, bbOffM = 0;
                        ExprPtr mvb;
                        if (matchByteBlend128(eqLeaves, va, vb, mvb,
                                              eqBits, bbOffA, bbOffB,
                                              bbOffM)) {
                            const std::string ba =
                                laneVectorText(va, bbOffA);
                            const std::string bb =
                                laneVectorText(vb, bbOffB);
                            const std::string bm =
                                laneVectorText(mvb, bbOffM);
                            if (!ba.empty() && !bb.empty() &&
                                !bm.empty()) {
                                result.text = "dc_bblend" +
                                       std::to_string(eqBits) +
                                       "x128(" + ba + ", " + bb +
                                       ", " + bm + ")";
                                result.precedence = 100;
                                break;
                            }
                        }
                    }
                    BinOp asOp = BinOp::Add;
                    int asLaneOffA = 0, asLaneOffB = 0;
                    if (matchPackedAddSub128(eqLeaves, va, vb, eqBits,
                                             asOp, asLaneOffA,
                                             asLaneOffB)) {
                        const std::string ata =
                            laneVectorText(va, asLaneOffA);
                        const std::string atb =
                            laneVectorText(vb, asLaneOffB);
                        if (!ata.empty() && !atb.empty()) {
                            result.text = asOp == BinOp::Add ? "dc_padd"
                                                      : "dc_psub";
                            result.text += std::to_string(eqBits) + "x128(" +
                                    ata + ", " + atb + ")";
                            result.precedence = 100;
                            break;
                        }
                    }
                    {
                        ExprPtr vsh;
                        unsigned shW = 0;
                        uint64_t shImm = 0;
                        BinOp shOp = BinOp::Shr;
                        int shOff = 0;
                        if (matchPackedShift128(eqLeaves, vsh, shW,
                                                shOp, shImm, shOff)) {
                            const std::string st =
                                laneVectorText(vsh, shOff);
                            if (!st.empty()) {
                                result.text = "dc_ps";
                                result.text += shOp == BinOp::Shl
                                            ? "ll"
                                            : (shOp == BinOp::Sar ? "ra"
                                                                  : "rl");
                                result.text += std::to_string(shW) + "x128(" +
                                        st + ", " +
                                        std::to_string(shImm) + ")";
                                result.precedence = 100;
                                break;
                            }
                        }
                    }
                    {
                        ExprPtr wma, wmb;
                        bool wsigned = false;
                        int woffA = 0, woffB = 0;
                        if (matchWideningMul128(eqLeaves, wma, wmb,
                                                wsigned, woffA,
                                                woffB)) {
                            const std::string wa =
                                laneVectorText(wma, woffA);
                            const std::string wb =
                                laneVectorText(wmb, woffB);
                            if (!wa.empty() && !wb.empty()) {
                                result.text = wsigned ? "dc_pmuldq32x128("
                                               : "dc_pmuludq32x128(";
                                result.text += wa + ", " + wb + ")";
                                result.precedence = 100;
                                break;
                            }
                        }
                    }
                    {
                        ExprPtr vma, vmb;
                        unsigned mw = 0;
                        int moffA = 0, moffB = 0;
                        if (matchPackedMul128(eqLeaves, vma, vmb, mw,
                                              moffA, moffB)) {
                            const std::string ma =
                                laneVectorText(vma, moffA);
                            const std::string mb =
                                laneVectorText(vmb, moffB);
                            if (!ma.empty() && !mb.empty()) {
                                result.text = "dc_pmull" +
                                       std::to_string(mw) + "x128(" +
                                       ma + ", " + mb + ")";
                                result.precedence = 100;
                                break;
                            }
                        }
                    }
                    {
                        ExprPtr vtab, vctr;
                        if (matchPshufb128(eqLeaves, vtab, vctr)) {
                            result.text = "dc_pshufb8x128(" +
                                   vectorWideText(vtab) + ", " +
                                   vectorWideText(vctr) + ")";
                            result.precedence = 100;
                            break;
                        }
                    }
                    {
                        ExprPtr vpma, vpmb;
                        uint64_t vpmLo = 0, vpmHi = 0;
                        unsigned vpmW = 0;
                        if (matchPermt2b128(eqLeaves, vpma, vpmb,
                                            vpmLo, vpmHi, vpmW)) {
                            const std::string ta =
                                laneVectorText(vpma, 0);
                            const std::string tb =
                                vpmb ? laneVectorText(vpmb, 0) : ta;
                            if (!ta.empty() && !tb.empty()) {
                                char ibuf[96];
                                snprintf(
                                    ibuf, sizeof(ibuf),
                                    "(((unsigned __int128)0x%llxull << "
                                    "64) | 0x%llxull)",
                                    (unsigned long long)vpmHi,
                                    (unsigned long long)vpmLo);
                                result.text = "dc_vpermt2w" +
                                       std::to_string(vpmW) + "x128(" +
                                       ta + ", " + tb + ", " + ibuf +
                                       ")";
                                result.precedence = 100;
                                break;
                            }
                        }
                    }
                }
                ExprPtr splat;
                unsigned laneBits = 0;
                const auto [symSplat, symBits] = repeatedSplatBase(expr);
                if (symSplat && (symBits == 8 || symBits == 16 ||
                                 symBits == 32 || symBits == 64)) {
                    splat = symSplat;
                    laneBits = symBits;
                } else {
                    std::vector<std::pair<ExprPtr, unsigned>> leaves;
                    unsigned total = 0;
                    if (flattenConcatLeaves(expr, leaves, total) &&
                        total == 128 && !leaves.empty()) {
                        const unsigned w = leaves.front().second;
                        if ((w == 8 || w == 16 || w == 32 || w == 64) &&
                            w * leaves.size() == 128) {
                            bool same = true;
                            for (size_t i = 1; i < leaves.size(); ++i) {
                                if (leaves[i].second != w ||
                                    !sameExpr(leaves[i].first, leaves.front().first)) {
                                    same = false;
                                    break;
                                }
                            }
                            if (same) {
                                splat = leaves.front().first;
                                laneBits = w;
                            }
                        }
                    }
                }
                if (splat) {
                    result.text = "dc_splat" + std::to_string(laneBits) + "(" +
                           sliceOperandText(splat) + ")";
                    result.precedence = 100;
                    break;
                }
            }
            if (whi != 0 && wlo != 0 && whi + wlo > 64 &&
                whi + wlo <= 128) {
                const std::string hiT =
                    "(((unsigned __int128)(" +
                    concatOperandSliceText(expr->lhs, whi) +
                    ")) & " + u128MaskText(whi) + ")";
                const std::string loT =
                    "(((unsigned __int128)(" +
                    concatOperandSliceText(expr->rhs, wlo) +
                    ")) & " + u128MaskText(wlo) + ")";
                result.text = "((" + hiT + " << " + std::to_string(wlo) + ") | " +
                       loT + ")";
            } else if (concatUsesPlaceholder(expr)) {
                appendConcatPlaceholder(expr, result.text);
            } else {
                const std::string hiT =
                    "((uint64_t)(" +
                    concatOperandSliceText(expr->lhs, whi) +
                    ") & 0x" + hexDigits((1ull << whi) - 1) + "ull)";
                const std::string loT =
                    "((uint64_t)(" +
                    concatOperandSliceText(expr->rhs, wlo) +
                    ") & 0x" + hexDigits((1ull << wlo) - 1) + "ull)";
                result.text = "(" + hiT + " << " + std::to_string(wlo) + " | " +
                       loT + ")";
            }
            result.precedence = 100;
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printZeroExtKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            // A provably <=32-bit source zero-extended to 64 bits
            // prints as a real C cast chain (the sleigh FMV_DX path
            // needs this for FPSCR->FPR: a signed 32-bit register
            // must not sign-extend into the double's high word).
            // Wider or unknown-width sources keep the placeholder.
            if (expr->bits == 64 && expr->lhs &&
                expr->lhs->bits != 0 && expr->lhs->bits <= 32) {
                result.text = "(uint64_t)(" +
                       std::string(uintTypeForWidth(expr->lhs->bits)) +
                       ")(" + print(expr->lhs, 0) + ")";
            } else {
                result.text = "__dc_zext(" + print(expr->lhs, 0) + ", " +
                       std::to_string(expr->bits) + ")";
            }
            result.precedence = 100;
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printSignExtKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            // Sign extension is a signed widening conversion. The node
            // carries its source width explicitly: range rewrites are
            // allowed to remove width-carrying Extract children, so the
            // operand's current `bits` metadata is not a reliable sign
            // position. Standard widths print as C cast chains; exact
            // non-standard widths print the shift idiom. The placeholder
            // is kept only when the source width is genuinely unknown.
            const unsigned sw = signExtSourceWidth(expr);
            const bool standardTarget =
                expr->bits == 8 || expr->bits == 16 || expr->bits == 32 ||
                expr->bits == 64;
            if (expr->lhs && (sw == 8 || sw == 16 || sw == 32) &&
                expr->bits > sw && standardTarget) {
                result.text = "(" + std::string(intTypeForWidth(expr->bits)) + ")(" +
                       std::string(intTypeForWidth(sw)) + ")(" +
                       print(expr->lhs, 0) + ")";
            } else if (expr->lhs && sw == expr->bits && standardTarget) {
                // Identity-width SignExt is a pure signedness
                // reinterpretation of the same container.
                result.text = "(" + std::string(intTypeForWidth(expr->bits)) + ")(" +
                       print(expr->lhs, 0) + ")";
            } else if (expr->lhs && sw != 0 && sw < expr->bits &&
                       standardTarget) {
                // Exact non-standard source width (lane/bitfield slices):
                // shift the sign bit to the container top and arithmetically
                // shift it back down. Bits above the source width are
                // discarded by the left shift, exactly as the IR node
                // specifies.
                const std::string sh = std::to_string(expr->bits - sw);
                const std::string it = std::string(intTypeForWidth(expr->bits));
                const std::string ut = std::string(uintTypeForWidth(expr->bits));
                result.text = "((" + it + ")((" + ut + ")(" + print(expr->lhs, 0) +
                       ") << " + sh + ") >> " + sh + ")";
            } else if ((expr->bits == 64 || expr->bits == 32) &&
                       expr->lhs && lowBitsWidthOf(expr->lhs) > 0 &&
                       lowBitsWidthOf(expr->lhs) < expr->bits) {
                // Legacy nodes without srcBits: recover the intended width
                // when the operand is structurally zero above it.
                const std::string sh =
                    std::to_string(expr->bits - lowBitsWidthOf(expr->lhs));
                const std::string it = std::string(intTypeForWidth(expr->bits));
                const std::string ut = std::string(uintTypeForWidth(expr->bits));
                result.text = "((" + it + ")((" + ut + ")(" + print(expr->lhs, 0) +
                       ") << " + sh + ") >> " + sh + ")";
            } else {
                result.text = "__dc_sext(" + print(expr->lhs, 0) + ", " +
                       std::to_string(expr->bits) + ")";
            }
            result.precedence = 100;
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printIntrinsicKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            std::string t = "__dc_intrinsic_" +
                            std::to_string(expr->auxOp) + "(";
            for (size_t i = 0; i < expr->args.size(); ++i) {
                if (i != 0) t += ", ";
                // pcmpistri vector operands are 128-bit values: plain
                // print() scalarizes wide memory/concat shapes to 64
                // bits and would silently zero the high lanes — route
                // through the wide-container coercion instead.
                if (expr->auxOp == 21 && i < 2) {
                    t += vectorWideText(expr->args[i]);
                } else {
                    t += print(expr->args[i], 0);
                }
            }
            result.text = t + ")";
            result.precedence = 100;
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printFlagKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            result.text = std::string("__dc_flag_") +
                   flagOpName(static_cast<FlagOp>(expr->auxOp)) + "(" +
                   print(expr->lhs, 0) + ", " + print(expr->rhs, 0) + ")";
            result.precedence = 100;
            break;
        } while (false);
        return result;
    }

    DC_EMIT_NOINLINE PrintedExpr printSelectKind(const ExprPtr& expr) const {
        PrintedExpr result;
        do {
            // Exhaustive byte-select chains (pshufb-style variable byte
            // extraction) print as one shift instead of a 16-deep ternary
            // nest — see tryByteSelectChain.
            if (const std::string chain = tryByteSelectChain(expr); !chain.empty()) {
                result.text = chain;
                result.precedence = 100;
                break;
            }
            // C's `?:` sits below `||`; arms print one notch tighter so a
            // nested select parenthesizes for readability (it would
            // associate correctly either way).
            const bool tp0 = exprPrintsPtr(expr->rhs);
            const bool ep0 = exprPrintsPtr(expr->selElse);
            std::string tt = print(expr->rhs, 21);
            std::string te = print(expr->selElse, 21);
            // A recovered string address is pointer-valued in C even
            // though its IR leaf is an integer immediate. When the other
            // arm is scalar, keep the machine-word select in integer
            // space; otherwise the string arm participates as a pointer.
            const bool tstr = !tt.empty() && tt.front() == '"';
            const bool estr = !te.empty() && te.front() == '"';
            bool tstrInt = false, estrInt = false;
            if (tstr) {
                if (ep0) {
                    tt = "(void *)(intptr_t)(" + tt + ")";
                } else {
                    tt = "(intptr_t)(" + tt + ")";
                    tstrInt = true;
                }
            }
            if (estr) {
                if (tp0) {
                    te = "(void *)(intptr_t)(" + te + ")";
                } else {
                    te = "(intptr_t)(" + te + ")";
                    estrInt = true;
                }
            }
            bool tp = tp0 || (tstr && !tstrInt);
            bool ep = ep0 || (estr && !estrInt);
            // `cond ? ptr : int` is a C constraint violation (only a
            // null-pointer-constant integer arm is allowed). Route a
            // non-zero integer arm through void* so the select is
            // pointer-typed; a literal 0 arm is already valid.
            if (tp != ep) {
                auto fixArm = [](const ExprPtr& e, std::string& s) {
                    if (e->kind == Expr::Kind::Imm && e->imm == 0) return;
                    s = "(void *)(intptr_t)(" + s + ")";
                };
                if (tp) fixArm(expr->selElse, te);
                else fixArm(expr->rhs, tt);
            }
            result.text = print(expr->lhs, 21) + " ? " + tt + " : " + te;
            result.precedence = 20;
            break;
        } while (false);
        return result;
    }


    // Renders `e` as arithmetic on a pointer-typed base when it is a
    // pointer register plus constant or scaled-index offsets; returns ""
    // for any other shape. For an int32_t* base whose offsets are all
    // multiples of the element size, terms are emitted in elements
    // (`a1 + (i)` == byte offset i*4); anything else falls back to byte
    // arithmetic on a char* base. Mirrors scanAddrExpr in passes.cpp:
    // pointer registers may only appear where the machine adds raw
    // addresses, so offsets must be spelled in the right units.
    std::string printByteAddr(const ExprPtr& e) const {
        uint32_t base = 0;
        bool baseSet = false;
        std::vector<std::string> terms;
        if (!collectByteAddr(e, base, baseSet, terms, 0, 0) || !baseSet) {
            return "";
        }
        const std::string bt = typeName(types_, base, arch_);
        if (!isPtrType(bt)) return "";
        if (bt == kBytePtrType) {
            // Byte pointer: byte offsets are already element offsets, so
            // plain pointer arithmetic needs no char* detour.
            std::string out = regText(base);
            for (const std::string& t : terms) out += " " + t;
            return out;
        }
        {
            const int es = ptrElemSize(bt);
            uint32_t ebase = 0;
            bool eset = false;
            std::vector<std::string> eterms;
            if (collectByteAddr(e, ebase, eset, eterms, 0, es) && eset &&
                ebase == base) {
                std::string out = regText(base);
                for (const std::string& t : eterms) out += " " + t;
                return out;
            }
        }
        std::string out = "(char *)" + regText(base);
        for (const std::string& t : terms) out += " " + t;
        return out;
    }

    // Decomposes an address into `base + index` where index counts pointer
    // elements (elemSize bytes each): every offset term must be
    // element-aligned. index accumulates through makeBin so constant terms
    // fold. Returns false for any non-element-aligned or non-decomposable
    // shape.
    bool elemIndexOf(const ExprPtr& e, uint32_t& base, bool& baseSet,
                     ExprPtr& index, int elemSize, int elemShift, int depth) const {
        if (!e || depth > 16) return false;
        const auto addTerm = [&](ExprPtr term) {
            index = index ? Expr::makeBin(BinOp::Add, index, std::move(term))
                          : std::move(term);
        };
        switch (e->kind) {
            case Expr::Kind::Reg:
                if (e->reg == arch_.conv.zeroReg) return false;
                if (!baseSet) {
                    base = e->reg;
                    baseSet = true;
                    return true;
                }
                // Byte-element pointers: a second bare register is the
                // `p[i]` index (`char *p; p[i]` compiles to `p + i` with a
                // byte offset). Wider elements cannot take a bare register
                // index — it would be a byte offset, not an element count.
                // A pointer-typed index would print `p[q]` — invalid C.
                if (elemSize == 1 &&
                    !isPtrType(typeName(types_, e->reg, arch_))) {
                    addTerm(Expr::makeReg(e->reg));
                    return true;
                }
                return false;
            case Expr::Kind::Imm:
                if (e->imm % elemSize != 0) return false;
                addTerm(Expr::makeImm(e->imm / elemSize));
                return true;
            case Expr::Kind::Bin: {
                const BinOp op = e->binOp;
                if (op == BinOp::Add)
                    return elemIndexOf(e->lhs, base, baseSet, index, elemSize,
                                       elemShift, depth + 1) &&
                           elemIndexOf(e->rhs, base, baseSet, index, elemSize,
                                       elemShift, depth + 1);
                if (op == BinOp::Sub && e->rhs->kind == Expr::Kind::Imm) {
                    const int64_t v = e->rhs->imm;
                    if (v % elemSize != 0) return false;
                    if (!elemIndexOf(e->lhs, base, baseSet, index, elemSize,
                                     elemShift, depth + 1))
                        return false;
                    addTerm(Expr::makeImm(-v / elemSize));
                    return true;
                }
                if (op == BinOp::Mul &&
                    (e->lhs->kind == Expr::Kind::Imm || e->rhs->kind == Expr::Kind::Imm)) {
                    const ExprPtr& x = e->lhs->kind == Expr::Kind::Imm ? e->rhs : e->lhs;
                    const int64_t scale = e->lhs->kind == Expr::Kind::Imm ? e->lhs->imm : e->rhs->imm;
                    if (scale % elemSize != 0 || exprPrintsPtr(x)) return false;
                    const int64_t shown = scale / elemSize;
                    addTerm(shown == 1 ? x
                                       : Expr::makeBin(BinOp::Mul, x, Expr::makeImm(shown)));
                    return true;
                }
                if (op == BinOp::Shl && e->rhs->kind == Expr::Kind::Imm &&
                    e->rhs->imm >= elemShift && e->rhs->imm <= 16 &&
                    !exprPrintsPtr(e->lhs)) {
                    // `i << elemShift` is exactly the element scale — the
                    // index is `i` itself, not `i << 0`.
                    if (e->rhs->imm == elemShift) {
                        addTerm(e->lhs);
                    } else {
                        addTerm(Expr::makeBin(BinOp::Shl, e->lhs,
                                              Expr::makeImm(e->rhs->imm - elemShift)));
                    }
                    return true;
                }
                return false;
            }
            default:
                return false;
        }
    }

    // `((struct S_<reg> *)base)->f_<off>` when addr is `base + constoff`
    // and the recovered aggregate has a field at that offset with a
    // matching access width/type. Returns "" otherwise. `wantCtype`
    // overrides the integer loadType check for FP accesses (flw/fld
    // print as float/double members); stores keep the historical
    // width-only check unless an override is given.
    std::string structFieldAccess(const ExprPtr& addr, uint32_t width,
                                  bool signExt, bool isStore,
                                  const char* wantCtype = nullptr) const {
        if (!structs_ || !addr) return "";
        uint32_t base = 0;
        bool baseSet = false;
        int64_t off = 0;
        if (!constOffsetAddr(addr, base, baseSet, off, 0, arch_) || !baseSet || off < 0)
            return "";
        const auto it = structs_->find(base);
        if (it == structs_->end()) return "";
        const StructDef& sd = it->second;
        for (const auto& f : sd.fields) {
            if (f.offset != off || f.width != static_cast<int>(width)) continue;
            if (wantCtype) {
                if (f.ctype != wantCtype) return "";
            } else if (!isStore && f.ctype != loadType(width, signExt)) {
                return "";
            }
            // Scalar-integer bases cast integer→pointer directly — the
            // intptr_t hop is a textual no-op in that conversion chain —
            // and pointer-typed bases cast pointer-to-pointer. Wide-
            // container bases (unsigned __int128 prints) cannot convert
            // directly at all — the truncating hop is load-bearing there.
            const std::string bt2 = typeName(types_, base, arch_);
            const bool baseWide =
                vector128Reg(base) || bt2 == "unsigned __int128";
            const std::string casted =
                "(struct " + sd.name + " *)" +
                (baseWide ? "(intptr_t)(" : "(") + regText(base) + ")";
            // Parenthesize the cast: `->` binds tighter than a C cast, so
            // `(struct S *)(p)->f` would parse as `(struct S *)((p)->f)`.
            const std::string fname =
                f.name.empty() ? "f_" + std::to_string(off) : f.name;
            return "(" + casted + ")->" + fname;
        }
        return "";
    }

    // C type of the recovered aggregate field at this exact address/width,
    // or empty when no such field exists. Store emission uses this to
    // reconcile address-valued string literals with integer machine words.
    std::string structFieldCType(const ExprPtr& addr, uint32_t width,
                                 bool signExt, bool isStore) const {
        if (!structs_ || !addr) return "";
        uint32_t base = 0;
        bool baseSet = false;
        int64_t off = 0;
        if (!constOffsetAddr(addr, base, baseSet, off, 0, arch_) ||
            !baseSet || off < 0)
            return "";
        const auto it = structs_->find(base);
        if (it == structs_->end()) return "";
        for (const auto& f : it->second.fields) {
            if (f.offset != off || f.width != static_cast<int>(width))
                continue;
            if (!isStore && f.ctype != loadType(width, signExt)) return "";
            return f.ctype;
        }
        return "";
    }

    // `((struct S_<reg> *)base)-><bitfield>` when addr is `base + constoff`
    // and the recovered aggregate has a bitfield group at that offset
    // containing exactly [lo, hi]. Frame aggregates (isFrame) anchor the
    // struct at `base + frameAnchor`, so group offsets compare against
    // `off - frameAnchor` and the cast recomputes the byte address
    // through intptr_t — faithful for pointer-typed bases like s0/sp.
    // Returns "" otherwise.
    std::string bitfieldAccess(const ExprPtr& addr, int lo, int hi,
                               uint32_t width) const {
        if (!structs_ || !addr) return "";
        uint32_t base = 0;
        bool baseSet = false;
        int64_t off = 0;
        if (!constOffsetAddr(addr, base, baseSet, off, 0, arch_) || !baseSet)
            return "";
        const auto it = structs_->find(base);
        if (it == structs_->end()) return "";
        const StructDef& sd = it->second;
        int64_t rel = off;
        if (sd.isFrame) {
            rel = off - sd.frameAnchor;
            if (rel < 0) return "";
        } else if (off < 0) {
            return "";
        }
        for (const auto& g : sd.bitfields) {
            if (g.offset != rel || g.widthBytes != static_cast<int>(width))
                continue;
            for (const auto& m : g.members) {
                if (m.lo != lo || m.hi != hi) continue;
                const std::string bt = typeName(types_, base, arch_);
                const bool basePtr = isPtrType(bt);
                std::string casted;
                // Wide-container bases (vector registers printing as
                // unsigned __int128) cannot convert to a pointer type
                // directly — the truncating intptr_t hop stays
                // load-bearing for them in either shape below.
                const bool baseWide = vector128Reg(base) ||
                    bt == "unsigned __int128";
                if (sd.isFrame) {
                    // No register base to cast: spell the struct address
                    // as `reg +/- frameAnchor` bytes. The intptr_t hop is
                    // load-bearing for a pointer-typed base (byte
                    // arithmetic must not scale by the pointee) and for a
                    // wide base; scalar bases already do integer
                    // arithmetic.
                    std::string baseExpr =
                        (basePtr || baseWide) ? "(intptr_t)(" + regText(base) + ")"
                                              : "(" + regText(base) + ")";
                    if (sd.frameAnchor != 0)
                        baseExpr += sd.frameAnchor > 0
                                        ? " + " +
                                              std::to_string(sd.frameAnchor)
                                        : " - " +
                                              std::to_string(-sd.frameAnchor);
                    casted = "(struct " + sd.name + " *)(" + baseExpr + ")";
                } else {
                    casted = "(struct " + sd.name + " *)" +
                             (baseWide ? "(intptr_t)(" : "(") +
                             regText(base) + ")";
                }
                return "(" + casted + ")->" + m.name;
            }
        }
        return "";
    }

    // Load-temp resolver for idiom matching: qualified temps live inside
    // the per-base StructDefs (see StructDef::loadTemps).
    BitTempLookup tempLookup() const { return BitTempLookup{nullptr, structs_}; }

    // Bitfield extract: `(w >> n) & mask` (and its canonical variants) on a
    // recovered aggregate word prints as the synthesized bitfield member.
    // Returns "" for any other expression.
    std::string bitfieldExtractText(const ExprPtr& e) const {
        if (!structs_ && !slots_) return "";
        const BitTempLookup temps = tempLookup();
        const auto ex = matchBitExtract(e, &temps);
        if (!ex) return "";
        std::string r = bitfieldAccess(ex->load->lhs, ex->lo, ex->hi,
                                       ex->load->width);
        if (r.empty())
            r = frameSlotBitfieldName(ex->load->lhs, ex->lo, ex->hi,
                                      ex->load->width);
        return r;
    }

    // Bitfield store: `addr = (addr & ~mask) | (v << n)` prints as
    // `s->f_bLo_Hi = v & mask;`. Returns the full statement text or "".
    std::string bitfieldStoreText(const Stmt& stmt) const {
        if ((!structs_ && !slots_) || stmt.atomic || stmt.fpSize ||
            stmt.width < 1 || stmt.width > 4)
            return "";
        if (stmt.addr && stmt.addr->kind == Expr::Kind::Un &&
            stmt.addr->unOp == UnOp::CsrAddr)
            return "";
        const BitTempLookup temps = tempLookup();
        const auto ins = matchBitInsert(stmt.value, stmt.addr, stmt.width,
                                        &temps);
        if (!ins || ins->load->width != stmt.width) return "";
        std::string lhs = bitfieldAccess(ins->load->lhs, ins->lo, ins->hi,
                                         ins->load->width);
        if (lhs.empty())
            lhs = frameSlotBitfieldName(ins->load->lhs, ins->lo, ins->hi,
                                        ins->load->width);
        if (lhs.empty()) return "";
        const int w = ins->hi - ins->lo + 1;
        const uint32_t fmask =
            w >= 32 ? 0xFFFFFFFFu : ((uint32_t(1) << w) - 1);
        return lhs + " = " + print(ins->value, 36) + " & " +
               immText(fmask) + ";";
    }

    // `a1[i]` sugar for an access through a pointer base whose element size
    // matches the access: `accessWidth` is the machine access width in
    // bytes. Returns "" for any other shape (caller falls back to the
    // dereference form).
    std::string indexedDeref(const ExprPtr& addr, uint32_t accessWidth) const {
        if (!addr || addr->kind != Expr::Kind::Bin) return "";
        // `slot[i]` where `slot` is a DWARF-named pointer home: the
        // address is `Load(slot) + index * elemsize`. The loaded pointer
        // has no register, so the register-based decomposition below
        // cannot see it.
        if (addr->binOp == BinOp::Add && slots_) {
            const FrameSlot* ps = nullptr;
            const ExprPtr* idxExpr = nullptr;
            if ((ps = slotPtrLoad(addr->lhs)) != nullptr) {
                idxExpr = &addr->rhs;
            } else if ((ps = slotPtrLoad(addr->rhs)) != nullptr) {
                idxExpr = &addr->lhs;
            }
            if (ps && idxExpr && *idxExpr) {
                const int elemSize = ptrElemSize(ps->type);
                if (elemSize > 0 &&
                    static_cast<int>(accessWidth) == elemSize) {
                    uint32_t base = 0;
                    bool baseSet = false;
                    ExprPtr index;
                    const int elemShift = elemShiftOf(elemSize);
                    if (elemIndexOf(*idxExpr, base, baseSet, index, elemSize,
                                    elemShift, 0) &&
                        !baseSet) {
                        return ps->name + "[" +
                               print(index ? index : Expr::makeImm(0), 0, false) + "]";
                    }
                }
            }
        }
        // First pass at byte granularity discovers the base register; the
        // real decomposition then runs at that pointer's element size.
        uint32_t base = 0;
        bool baseSet = false;
        ExprPtr index;
        if (!elemIndexOf(addr, base, baseSet, index, 1, 0, 0) || !baseSet) {
            return "";
        }
        const int elemSize = ptrElemSize(typeName(types_, base, arch_));
        if (elemSize <= 0 || static_cast<int>(accessWidth) != elemSize) return "";
        const int elemShift = elemShiftOf(elemSize);
        base = 0;
        baseSet = false;
        index.reset();
        if (!elemIndexOf(addr, base, baseSet, index, elemSize, elemShift, 0) ||
            !baseSet || !isPtrType(typeName(types_, base, arch_))) {
            return "";
        }
        return regText(base) + "[" + print(index ? index : Expr::makeImm(0), 0, false) + "]";
    }

    // Absolute load/store addresses that land inside a named STT_OBJECT
    // print as `&name` (plus a byte offset into the object) instead of hex.
    std::string objectAddrText(int64_t addr) const {
        if (!elf_ || addr < 0) return {};
        const Addr a = static_cast<Addr>(addr);
        const auto* sym = elf_->objectAt(a);
        if (!sym) {
            // A discovered string's start address names its emitted global;
            // the bare array name decays to char* in pointer contexts.
            // The global is declared at the string's base address, so name
            // it by `s->addr` (an interior reference resolves to the owning
            // string) and annotate only an exact base-address use with the
            // string's content.
            if (const ElfString* s = elf_->stringAt(a)) {
                const std::string name =
                    "str_" + hexDigits(s->addr);
                if (s->addr == a)
                    return name + stringComment(*s);
                // Interior reference: the char array decays to char*, so
                // `str_X + k` is the honest byte-offset spelling.
                return name + " + " + std::to_string(a - s->addr);
            }
            return {};
        }
        const int64_t off = addr - static_cast<int64_t>(sym->value);
        // Objects are always emitted as arrays, so the bare name decays to
        // a pointer to the first element — `name + off`, not `&name + off`.
        std::string base;
        if (scalarObjs_) {
            const auto nit = scalarObjs_->find(sym->value);
            if (nit != scalarObjs_->end()) base = nit->second.name;
        }
        if (base.empty()) base = canonicalObjectName(*elf_, *sym);
        if (off == 0) return base;
        // Typed-array objects scale offsets by the element width: an
        // aligned byte offset k*w prints `name + k` (element arithmetic).
        if (scalarObjs_) {
            const auto it = scalarObjs_->find(sym->value);
            if (it != scalarObjs_->end() && it->second.isArray &&
                off % static_cast<int64_t>(it->second.elemWidth) == 0) {
                return base + " + " +
                       std::to_string(off / it->second.elemWidth);
            }
        }
        return "(char *)" + base + " + " + immText(off);
    }

    // Cast type for an absolute access naming a typed-array object: the
    // declared element type when the access width matches elemWidth, so a
    // `uint16_t uarr[8]` store prints `*(uint16_t *)(uarr + 1)` rather than
    // the signed width-derived `int16_t`. Empty for scalars, byte arrays,
    // and width-mismatched accesses.
    std::string objectAccessType(int64_t addr, uint32_t width) const {
        if (!elf_ || !scalarObjs_ || addr < 0 ||
            static_cast<uint64_t>(addr) >
                maskAddr(std::numeric_limits<Addr>::max(), arch_))
            return {};
        const auto* sym = elf_->objectAt(static_cast<Addr>(addr));
        if (!sym) return {};
        const auto it = scalarObjs_->find(sym->value);
        if (it == scalarObjs_->end() || !it->second.isArray ||
            it->second.elemWidth != width)
            return {};
        return it->second.type;
    }

    // True when this object is emitted as an array rather than a scalar
    // lvalue. scalarObjectTypes deliberately excludes string-looking objects
    // from scalar collapse because emitDataObjects declares those as char
    // arrays before consulting the scalar-object map.
    bool objectEmittedAsArray(const ElfSymbol& sym) const {
        if (scalarObjs_) {
            const auto it = scalarObjs_->find(sym.value);
            if (it != scalarObjs_->end()) return it->second.isArray;
        }
        return true;
    }

    // True when printed text is exactly the name of an array object.
    bool textNamesArrayObject(const std::string& text) const {
        if (!elf_ || text.empty() ||
            !(std::isalpha(static_cast<unsigned char>(text.front())) ||
              text.front() == '_'))
            return false;
        struct NameCache {
            const ProgramView* elf = nullptr;
            const ScalarObjectMap* scalarObjs = nullptr;
            std::unordered_map<std::string, bool> names;
        };
        // ExprPrinter is intentionally cheap and is constructed per statement;
        // a member cache would be rebuilt for every assignment. Keep the
        // name index thread-local instead: parallel emitters each build it at
        // most once per input image/scalar-object map pair.
        static thread_local std::vector<NameCache> caches;
        for (const auto& cache : caches) {
            if (cache.elf != elf_ || cache.scalarObjs != scalarObjs_) continue;
            const auto it = cache.names.find(text);
            return it != cache.names.end() && it->second;
        }
        if (caches.size() >= 8) caches.clear();
        caches.emplace_back();
        NameCache& cache = caches.back();
        cache.elf = elf_;
        cache.scalarObjs = scalarObjs_;
        for (const auto& obj : elf_->objects()) {
            std::string name;
            if (scalarObjs_) {
                const auto it = scalarObjs_->find(obj.value);
                if (it != scalarObjs_->end()) name = it->second.name;
            }
            if (name.empty()) name = canonicalObjectName(*elf_, obj);
            if (!name.empty())
                cache.names[name] = objectEmittedAsArray(obj);
        }
        const auto it = cache.names.find(text);
        return it != cache.names.end() && it->second;
    }

    // True when an immediate names data emitted as an array object rather
    // than a scalar-collapsed lvalue. Array names decay to pointers in C,
    // while the machine treats the same immediate as an integer address.
    bool immNamesArrayObject(int64_t addr) const {
        if (!elf_ || addr < 0) return false;
        const auto* sym = elf_->objectAt(static_cast<Addr>(addr));
        return sym && objectEmittedAsArray(*sym);
    }

    // Value-position absolute addresses that name a data object or a
    // discovered string print as `(intptr_t)name` — bit-identical to the
    // hex literal but readable. Scalar-collapsed objects are lvalues, not
    // arrays, so they need `&name`; interior offsets keep the `(char *)`
    // byte-arithmetic form inside the cast.
    std::string valueObjectText(int64_t addr) const {
        if (!elf_ || addr < 0 ||
            static_cast<uint64_t>(addr) >
                maskAddr(std::numeric_limits<Addr>::max(), arch_))
            return {};
        const Addr a = static_cast<Addr>(addr);
        if (scalarObjs_) {
            const auto it = scalarObjs_->find(a);
            if (it != scalarObjs_->end() && !it->second.isArray)
                return "(intptr_t)&" + it->second.name;
        }
        const std::string oa = objectAddrText(addr);
        if (oa.empty()) return {};
        return "(intptr_t)(" + oa + ")";
    }

    // Value-position address of a short NUL-terminated printable run in
    // read-only data that string discovery skipped (its floor is 4 chars):
    // referenced strings like "hi"/"yo" still deserve a literal. Requires
    // the address to begin a run (previous byte non-printable or section
    // start) so interior pointers keep the hex form.
    std::string stringLiteralText(int64_t addr) const {
        return elf_ ? stringLiteralTextImpl(*elf_, addr, arch_) : std::string();
    }

    // True when the printed form is provably a C integer type — used to
    // decide whether a pointer compound-assign step needs an intptr_t cast.
    bool exprPrintsInt(const ExprPtr& e) const {
        return exprIsSignedWord(e) || exprIsUnsignedWord(e);
    }

    // Public query used by assignment emission for FP bit-container moves.
    // This is a printed-C-type query, not just an IR FP-op query: bitwise
    // XMM trees print through dc_u64d even though their machine operation
    // is integer bit manipulation.
    bool printsFpValue(const ExprPtr& e) const {
        if (!e) return false;
        if (exprFpValued(e)) return true;
        if (e->kind == Expr::Kind::Select)
            return printsFpValue(e->rhs) && printsFpValue(e->selElse);
        if ((e->kind == Expr::Kind::Bin &&
             (e->binOp == BinOp::And || e->binOp == BinOp::Or ||
              e->binOp == BinOp::Xor)) ||
            (e->kind == Expr::Kind::Un && e->unOp == UnOp::BitNot))
            return bitwiseFpTree(e);
        return false;
    }

    // True when the printed form is pointer-typed: a pointer-typed register,
    // or Add/Sub arithmetic this printer spells as a pointer (exactly one
    // pointer operand — ptr - ptr prints an integer difference instead).
    bool exprPrintsPtr(const ExprPtr& e, int depth = 0) const {
        if (!e || depth > 8) return false;
        if (e->kind == Expr::Kind::Reg)
            return isPtrType(typeName(types_, e->reg, arch_));
        if (e->kind != Expr::Kind::Bin) {
            // `cond ? p : q` on two pointer-typed arms prints pointer-typed;
            // mixed ptr/int arms are routed through void* and also print
            // pointer-typed, so any pointer arm makes the result a pointer.
            if (e->kind == Expr::Kind::Select)
                return exprPrintsPtr(e->rhs, depth + 1) ||
                       exprPrintsPtr(e->selElse, depth + 1);
            return false;
        }
        if (e->binOp == BinOp::Add) {
            // ptr + ptr is integer arithmetic (intptr_t spelling), not a
            // pointer — only exactly-one-pointer-operand adds stay pointer.
            const bool lp = exprPrintsPtr(e->lhs, depth + 1);
            const bool rp = exprPrintsPtr(e->rhs, depth + 1);
            return lp != rp;
        }
        if (e->binOp == BinOp::Sub) {
            const bool lp = exprPrintsPtr(e->lhs, depth + 1);
            const bool rp = exprPrintsPtr(e->rhs, depth + 1);
            // Only `ptr - int` prints pointer-typed: `int - ptr` and
            // `ptr - ptr` both spell integer subtraction through intptr_t.
            return lp && !rp;
        }
        return false;
    }

    // True for the architectural 128-bit SIMD/FP registers currently
    // modeled as a low scalar-FP lane plus a high-lane companion local.
    // Split-personality vector registers: the architectural xmm/FP regs
    // whose 128 bits are modeled as a scalar-FP low lane plus a companion
    // uint64 high lane in emitted C. Extended xmm chunks (EVEX lanes 16+)
    // and lane pseudos are UNSPLIT 128-bit containers -- they must not
    // grow companion decls or dc_u64d-split assignments.
    bool vectorSplitReg(uint32_t reg) const {
        return (arch_.id == ArchId::X64 || arch_.id == ArchId::AARCH64) &&
               arch_.regs.isFp(reg);
    }

    bool vector128Reg(uint32_t reg) const {
        if ((arch_.id == ArchId::X64 || arch_.id == ArchId::AARCH64) &&
            arch_.regs.isFp(reg))
            return true;
        // EVEX extended xmm chunks (lanes 16..31 low halves) are internal
        // pseudos outside the architectural fp register file but play the
        // same 128-bit container role.
        return arch_.id == ArchId::X64 && reg >= 0x688 && reg < 0x698;
    }

    // True when the printed form of `e` can convert directly to a pointer
    // type without an intptr_t hop. Scalar integers convert through the
    // integer→pointer rule — which on every target compiler IS the
    // intptr_t conversion followed by reinterpretation, so the hop is a
    // textual no-op — and pointer-typed text casts pointer-to-pointer.
    // 128-bit lane containers print as `unsigned __int128` and gcc
    // rejects integer128→pointer conversions outright, so the explicit
    // truncating hop remains load-bearing whenever a wide leaf can reach
    // the printed text.
    bool printsPtrConvertible(const ExprPtr& e, int depth = 0) const {
        if (!e || depth > 24) return true;
        switch (e->kind) {
            case Expr::Kind::Imm:
                return true;
            case Expr::Kind::Reg:
            case Expr::Kind::Load:
            case Expr::Kind::Extract:
            case Expr::Kind::Concat: {
                const unsigned w = exprWidth(e);
                return w == 0 || w <= 64;
            }
            case Expr::Kind::Bin:
                return printsPtrConvertible(e->lhs, depth + 1) &&
                       printsPtrConvertible(e->rhs, depth + 1);
            case Expr::Kind::Un:
                return printsPtrConvertible(e->lhs, depth + 1);
            case Expr::Kind::Select:
                return printsPtrConvertible(e->rhs, depth + 1) &&
                       printsPtrConvertible(e->selElse, depth + 1);
            case Expr::Kind::Fma:
                return printsPtrConvertible(e->lhs, depth + 1) &&
                       printsPtrConvertible(e->rhs, depth + 1) &&
                       printsPtrConvertible(e->selElse, depth + 1);
            default:
                return true;
        }
    }

    // True when the printed operand text is a scalar integer value in C —
    // the additional check beyond printsPtrConvertible/exprPrintsPtr for
    // print-time substitutions the expression shape cannot foresee: string
    // literals print `"..."` (char *), frame-slot addresses print `&name`,
    // and both are pointer values in C. Gates integer-cast elision where
    // the operand feeds an integer-parameter helper or byte arithmetic.
    bool scalarIntText(const ExprPtr& e, const std::string& text) const {
        if (!printsPtrConvertible(e) || exprPrintsPtr(e)) return false;
        if (text.empty()) return false;
        return text.front() != '"' && text.front() != '&';
    }

    // `*(T *)(addr)` memory dereference text: the intptr_t hop is emitted
    // only when the operand needs it (see printsPtrConvertible).
    std::string ptrDerefText(const std::string& ctype, const ExprPtr& addr,
                             const std::string& addrText) const {
        return "*(" + ctype + " *)" +
               (printsPtrConvertible(addr) ? "(" : "(intptr_t)(") + addrText +
               ")";
    }

    std::string vectorHighName(uint32_t reg) const {
        return nameOfReg(reg, names_, arch_) + "_hi";
    }

    // Full 128-bit bit-container value of a vector register. The low lane
    // remains the historical double-typed local; the high lane is the
    // companion uint64_t emitted beside it.
    // EVEX extended xmm chunks (lanes 16..31 low halves, ids 0x688..0x697)
    // are full 128-bit containers in a single local — unlike architectural
    // xmm0..15, whose low lane is the scalar double local with bits
    // [127:64] in the companion xmmN_hi. Extract/print paths must NOT
    // reference a companion for these: there is none.
    bool extXmmPseudo(uint32_t reg) const {
        return arch_.id == ArchId::X64 && reg >= 0x688 && reg < 0x698;
    }

    std::string vectorReg128Text(uint32_t reg) const {
        if (extXmmPseudo(reg))
            return "((unsigned __int128)(" + nameOfReg(reg, names_, arch_) +
                   "))";
        // Lane reconstruction goes through the dc_v128 demand helper:
        // bit-identical to the expanded shift/or form (~76 chars) it
        // replaces at every wide read of a split vector register.
        return "dc_v128(" + nameOfReg(reg, names_, arch_) + ", " +
               vectorHighName(reg) + ")";
    }

    // Expression text coerced to an unsigned 128-bit bit container. FP-valued
    // scalar expressions contribute their low 64 raw bits; vector register
    // copies contribute both 64-bit halves.
    std::string vectorWideText(const ExprPtr& e) const {
        if (!e) return "0";
        if (e->kind == Expr::Kind::Reg && vector128Reg(e->reg))
            return vectorReg128Text(e->reg);
        // The destination container is exactly 128 bits, so an over-wide
        // value keeps only bits [0,128). Slice them structurally: plain
        // print() of a wide memory load scalarizes to uint64_t and would
        // silently zero bits [127:64] of the lane (the ymm/xmm copy shape
        // foldRedundantMasks produces when it drops the redundant extract
        // of a 32-byte load).
        if (exprWidth(e) > 128) {
            if (const std::string s = printWideSlice(e, 0, 128); !s.empty())
                return "((unsigned __int128)(" + s + "))";
        }
        const std::string t = print(e, 0);
        if (exprFpValued(e))
            return "((unsigned __int128)" + fpBitsText(t) + ")";
        return "((unsigned __int128)(" + t + "))";
    }

    // Best-effort bit width of an expression (0 = unknown). Widths are
    // structural: Concat metadata wins, arithmetic inherits operand width,
    // memory uses the access width, vector registers are 128-bit containers.
    // Scalar registers/temps report the architecture word — a temp that
    // carries a wider value through a narrow C local is precisely the case
    // the caller must keep rejecting, so there is no benefit in guessing.
    unsigned exprWidth(const ExprPtr& e) const {
        if (!e) return 0;
        switch (e->kind) {
            case Expr::Kind::Reg: {
                if (vector128Reg(e->reg)) return 128;
                // x64 ymm/zmm high-lane pseudos are 128-bit containers by
                // construction (ids 0x620..0x67F — the same ranges the x64
                // interpreter hardcodes): ymm hi [255:128], zmm hi2/hi3.
                if (arch_.id == ArchId::X64 && e->reg >= 0x620 &&
                    e->reg < 0x680)
                    return 128;
                if (types_) {
                    const auto it = types_->find(e->reg);
                    if (it != types_->end() &&
                        it->second == "unsigned __int128")
                        return 128;
                }
                return static_cast<unsigned>(arch_.addrBits);
            }
            case Expr::Kind::Imm: return 64;
            case Expr::Kind::Concat: {
                const unsigned hi = concatHiPrintWidth(e);
                const unsigned lo = concatLoPrintWidth(e);
                return (hi && lo) ? hi + lo : 0;
            }
            case Expr::Kind::Extract: return e->bits;
            case Expr::Kind::ZeroExt:
            case Expr::Kind::SignExt: return e->bits;
            case Expr::Kind::Load: return e->width * 8;
            case Expr::Kind::Bin: {
                // FP arithmetic result width is intrinsic to the op — the
                // operands are FP values in containers whose integer widths
                // are irrelevant noise (a scalar add reads the low lanes of
                // 128-bit xmm regs and a 64-bit memory operand alike).
                switch (e->binOp) {
                    case BinOp::FAddD: case BinOp::FSubD: case BinOp::FMulD:
                    case BinOp::FDivD: case BinOp::FMinD: case BinOp::FMaxD:
                        return 64;
                    case BinOp::FAddS: case BinOp::FSubS: case BinOp::FMulS:
                    case BinOp::FDivS: case BinOp::FMinS: case BinOp::FMaxS:
                        return 32;
                    default: break;
                }
                const unsigned a = exprWidth(e->lhs);
                const unsigned b = exprWidth(e->rhs);
                if (a && b) return a == b ? a : 0;
                return a ? a : b;
            }
            case Expr::Kind::Un: return exprWidth(e->lhs);
            case Expr::Kind::Select: {
                const unsigned a = exprWidth(e->rhs);
                const unsigned b = exprWidth(e->selElse);
                if (a && a == b) return a;
                // Machine constants are width-polymorphic: an Imm lane
                // reads mod 2^width in whatever lane contains it, so it
                // adopts the sibling branch's width exactly. Without this
                // the folded zero lane of a masked-vector select (width 64
                // as a bare Imm) poisoned the whole tree's width proof.
                if (a && e->selElse->kind == Expr::Kind::Imm) return a;
                if (b && e->rhs->kind == Expr::Kind::Imm) return b;
                return 0;
            }
            default: return 0;
        }
    }

    // Recognize exhaustive byte-select chains: right-nested
    //   Select(Eq(X, K), Extract(S, K*8, 8), rest)   for K = 0..N-1
    // where X is provably bounded in [0, N) (And mask or extraction width),
    // every arm extracts byte K of the SAME source S, and the chain covers
    // the whole range — the final else is then dead, so the chain is exactly
    // a variable byte extraction. lifters encode pshufb-style byte permutes
    // as these 16-deep mux trees because the IR has no dynamic Extract;
    // printing them verbatim produces ~1.7MB functions. The compact form is
    // semantics-exact: (uint8_t)((S) >> (X * 8)). Returns "" when the shape
    // does not match — callers print the generic select tree.
    std::string tryByteSelectChain(const ExprPtr& e) const {
        if (!e || e->kind != Expr::Kind::Select) return "";
        // Walk the right-nested chain collecting (caseValue, arm) pairs.
        struct Arm {
            int64_t k = -1;
            ExprPtr body;
        };
        std::vector<Arm> arms;
        ExprPtr idx;
        ExprPtr cur = e;
        int depth = 0;
        while (cur && cur->kind == Expr::Kind::Select && depth < 24) {
            const ExprPtr& cond = cur->lhs;
            if (!cond || cond->kind != Expr::Kind::Bin ||
                cond->binOp != BinOp::Eq)
                break;
            // K on either side of the Eq.
            const ExprPtr* xside = nullptr;
            int64_t kv = -1;
            const auto immVal = [](const ExprPtr& x, int64_t& v) {
                if (!x) return false;
                if (x->kind == Expr::Kind::Imm) { v = x->imm; return true; }
                // Lane constants are width-wrapped by maskTo as
                // Extract(imm, 0, w) when construction did not fold them.
                if (x->kind == Expr::Kind::Extract && x->loBit == 0 &&
                    x->lhs && x->lhs->kind == Expr::Kind::Imm) {
                    v = x->lhs->imm & ((1ll << x->bits) - 1);
                    return true;
                }
                return false;
            };
            int64_t lv = -1, rv = -1;
            const bool lImm = immVal(cond->lhs, lv);
            const bool rImm = immVal(cond->rhs, rv);
            if (rImm && !lImm) {
                xside = &cond->lhs;
                kv = rv;
            } else if (lImm && !rImm) {
                xside = &cond->rhs;
                kv = lv;
            } else {
                break;
            }
            if (!xside || !*xside) break;
            if (!idx) {
                idx = *xside;
            } else if (!sameExpr(idx, *xside)) {
                break;
            }
            arms.push_back({kv, cur->rhs});
            cur = cur->selElse;
            ++depth;
        }
        if (arms.size() < 4) return "";  // small chains read fine as-is

        // The case values must be exactly [0, N) with no duplicates.
        const int64_t n = static_cast<int64_t>(arms.size());
        std::vector<char> seen(static_cast<size_t>(n), 0);
        for (const auto& a : arms) {
            if (a.k < 0 || a.k >= n || seen[static_cast<size_t>(a.k)])
                return "";
            seen[static_cast<size_t>(a.k)] = 1;
        }

        // X must be provably bounded in [0, N): an And mask of exactly N-1
        // (power-of-two coverage) or an extraction whose width yields N.
        const std::function<int64_t(const ExprPtr&, int)> boundedRange =
            [&](const ExprPtr& x, int depth) -> int64_t {
            if (!x || depth > 6) return -1;
            if (x->kind == Expr::Kind::Bin && x->binOp == BinOp::And) {
                const ExprPtr im =
                    x->rhs && x->rhs->kind == Expr::Kind::Imm ? x->rhs
                    : x->lhs && x->lhs->kind == Expr::Kind::Imm ? x->lhs
                                                                : nullptr;
                if (im && im->imm >= 0 && (im->imm & (im->imm + 1)) == 0)
                    return im->imm;  // range [0, imm]
            }
            if (x->kind == Expr::Kind::Extract &&
                x->bits > 0 && x->bits < 20) {
                // ANY extraction is bounded in [0, 2^bits) regardless of
                // bit position — the window width alone decides. When the
                // extraction is at bit 0 the inner refinement also applies:
                // extracting low bits of an already-bounded value (the
                // lifter's Extract(And(x,m),0,w) wrapper) is a no-op and
                // the tighter inner bound stands.
                const int64_t own = (1ll << x->bits) - 1;
                if (x->loBit == 0) {
                    const int64_t inner = x->lhs ? boundedRange(x->lhs, depth + 1) : -1;
                    if (inner >= 0 && inner < (1ll << x->bits)) return inner;
                }
                return own;
            }
            return -1;
        };

        // The index must be provably bounded at all: exact coverage
        // (bound == n-1) makes the final else dead and the compaction is a
        // bare shift; wider bounds (e.g. an unmasked byte extraction at
        // [0,255] feeding a 16-case chain) are still exact with a range
        // guard, since values in [0,n) match exactly their case and
        // everything else falls through to the same final else.
        const int64_t idxBound = boundedRange(idx, 0);
        if (idxBound < n - 1) return "";
        const bool exact = (idxBound == n - 1);

        // Arm K must be Extract(S, off, 8) with off a multiple of 8.
        // SSA fragmentation splits vector sources into lo/hi pseudos, so
        // arms need not share one source — instead each source must own a
        // contiguous ascending run of chain bytes starting at its own
        // byte 0, and the runs must tile [0,N) contiguously. The dominant
        // shapes: one 64-bit source (N=8) or lo/hi pair (N=16).
        struct SrcRun {
            ExprPtr src;
            int64_t firstK = 0;   // first chain byte of the run
            int64_t count = 0;    // consecutive bytes owned
            int64_t baseOff = 0;  // bit offset of the run's first byte in src
        };
        std::vector<SrcRun> runs;
        {
            // arms are unordered by k; index them by case value.
            std::vector<const Arm*> byk(static_cast<size_t>(n), nullptr);
            for (const auto& a : arms) byk[static_cast<size_t>(a.k)] = &a;
            int64_t k = 0;
            while (k < n) {
                const ExprPtr b = byk[static_cast<size_t>(k)]->body;
                if (!b || b->kind != Expr::Kind::Extract || b->bits != 8 ||
                    !b->lhs || (b->loBit % 8) != 0)
                    return "";
                const ExprPtr src0 = b->lhs;
                const int64_t baseOff = b->loBit;
                SrcRun run;
                run.src = src0;
                run.firstK = k;
                run.baseOff = baseOff;
                while (k < n) {
                    const ExprPtr bk = byk[static_cast<size_t>(k)]->body;
                    if (!bk || bk->kind != Expr::Kind::Extract ||
                        bk->bits != 8 || !bk->lhs ||
                        !sameExpr(bk->lhs, src0) ||
                        bk->loBit != baseOff + (k - run.firstK) * 8)
                        break;
                    ++run.count;
                    ++k;
                }
                // A run's first arm must start at the source's byte 0 of
                // its owned region — baseOff itself is the byte offset of
                // chain byte firstK within the source; requiring the run
                // to be contiguous-ascending is what the shift form needs.
                runs.push_back(run);
                if (run.count == 0) return "";
            }
        }
        if (runs.empty() || runs.size() > 4) return "";

        // Reassemble the conceptual source as a concatenation of the run
        // sources: run r covers chain bytes [firstK, firstK+count), so the
        // concatenated value has byte k = the run source's byte at the
        // run-relative offset. Printing the concatenation at width N*8 and
        // shifting by idx*8 then yields exactly chain byte idx.
        const int64_t totalBits = n * 8;
        const std::string wide =
            totalBits > 64 ? "(unsigned __int128)(" : "(uint64_t)(";
        std::string acc;
        for (const SrcRun& run : runs) {
            const int64_t runBits = run.count * 8;
            // The exact source window backing this run's chain bytes —
            // printWideSlice re-bases memory/vector shapes soundly and
            // fails honest when the window cannot be proven.
            std::string piece = printWideSlice(
                run.src, static_cast<unsigned>(run.baseOff),
                static_cast<unsigned>(runBits));
            if (piece.empty()) return "";
            const std::string casted = wide + piece + ")";
            const int64_t shl = run.firstK * 8;
            if (acc.empty()) {
                acc = shl ? "((" + casted + ") << " + std::to_string(shl) + ")"
                          : casted;
            } else {
                acc = "(" + acc + " | ((" + casted + ") << " +
                      std::to_string(shl) + "))";
            }
        }
        const std::string xtext = print(idx, 0);
        if (xtext.empty()) return "";
        const std::string shift =
            "(uint8_t)((" + acc + ") >> ((" + xtext + ") * 8))";
        if (exact) return shift;
        // Wider-proven index: values in [0,n) match exactly their case, so
        // the shift is exact inside the guard; everything else falls to the
        // chain's final else, printed once. The shift never evaluates out of
        // range (the guard short-circuits), so no oversized-shift UB.
        const std::string etext = print(cur, 21);
        if (etext.empty()) return "";
        return "((" + xtext + ") < " + std::to_string(n) + " ? " + shift +
               " : " + etext + ")";
    }

    // Print bits [loBit, loBit+bits) of an arbitrary-width expression as an
    // unsigned-__int128-typed C expression. Returns "" when the slice cannot
    // be proven — callers fall back to the honest placeholder exactly as
    // before. Sound rules only: Concat navigation follows lane metadata,
    // bitwise ops distribute over slicing (bit-independent lanes), memory
    // reads re-base to byte granularity, arithmetic carries do NOT
    // distribute and are refused. Recursion terminates because every step
    // either shrinks the width under inspection or hands a narrow slice to
    // the existing Extract printing.
    // Prove bits [lo, lo+bits) of e are zero by structure. Constants in
    // concat positions zero-extend to their contextual width, so bits past
    // 64 of an Imm are zero; concat windows navigate the explicit operand
    // width metadata; And windows are zero when either side is. Soundly
    // incomplete — unknown shapes return false.
    bool provablyZeroWindow(const ExprPtr& e, uint64_t lo, uint64_t bits,
                            unsigned depth = 0) const {
        if (!e || bits == 0 || depth > 24) return false;
        switch (e->kind) {
            case Expr::Kind::Imm: {
                const uint64_t v = static_cast<uint64_t>(e->imm);
                if (lo >= 64) return true;
                const uint64_t avail = 64 - lo;
                const uint64_t take = bits < avail ? bits : avail;
                const uint64_t m = take == 64 ? ~0ull : ((1ull << take) - 1);
                return ((v >> lo) & m) == 0;
            }
            case Expr::Kind::Concat: {
                const unsigned whi = concatHiPrintWidth(e);
                const unsigned wlo = concatLoPrintWidth(e);
                if (!whi || !wlo) return false;
                if (lo + bits <= wlo)
                    return provablyZeroWindow(e->rhs, lo, bits, depth + 1);
                if (lo >= wlo)
                    return provablyZeroWindow(e->lhs, lo - wlo, bits, depth + 1);
                const uint64_t loPart = wlo - lo;
                return provablyZeroWindow(e->rhs, lo, loPart, depth + 1) &&
                       provablyZeroWindow(e->lhs, 0, bits - loPart, depth + 1);
            }
            case Expr::Kind::Bin:
                if (e->binOp == BinOp::And)
                    return provablyZeroWindow(e->lhs, lo, bits, depth + 1) ||
                           provablyZeroWindow(e->rhs, lo, bits, depth + 1);
                return false;
            default: return false;
        }
    }

std::string printWideSlice(const ExprPtr& e, unsigned loBit,
                               unsigned bits, int depth = 0) const {
        if (!e || bits == 0 || bits > 128 || depth > 64) return "";
        if (e->kind == Expr::Kind::Imm) {
            const uint64_t v = static_cast<uint64_t>(e->imm);
            uint64_t r = 0;
            if (loBit < 64) {
                const unsigned avail = 64 - loBit;
                const unsigned take = bits < avail ? bits : avail;
                r = (v >> loBit) & (take == 64 ? ~0ull : ((1ull << take) - 1));
            }
            return "0x" + hexDigits(r) + "ull";
        }
        const unsigned w = exprWidth(e);
        if (w == 0 || loBit + bits > w) return "";
        // Concat windows landing entirely inside one operand navigate to
        // that operand regardless of total width: without this the w<=128
        // delegation below prints the whole shift-or assembly and truncates
        // -- exact but enormously verbose for simple lane reads. A failed
        // navigation (unproven operand widths) falls through to the
        // historical handling rather than failing the whole slice.
        if (e->kind == Expr::Kind::Concat) {
            const unsigned whi = concatHiPrintWidth(e);
            const unsigned wlo = concatLoPrintWidth(e);
            if (whi && wlo) {
                if (loBit + bits <= wlo) {
                    if (const std::string s =
                            printWideSlice(e->rhs, loBit, bits, depth + 1);
                        !s.empty())
                        return s;
                } else if (loBit >= wlo) {
                    if (const std::string s =
                            printWideSlice(e->lhs, loBit - wlo, bits, depth + 1);
                        !s.empty())
                        return s;
                }
            }
        }
        if (w <= 128) {
            // Within scalar/vector-container width: the existing Extract
            // printing is exact for every shape it accepts.
            if (loBit == 0 && bits == w && bits == 128)
                return vectorWideText(e);
            return print(Expr::makeExtract(e, loBit, bits), 0);
        }
        switch (e->kind) {
            case Expr::Kind::Concat: {
                const unsigned whi = concatHiPrintWidth(e);
                const unsigned wlo = concatLoPrintWidth(e);
                if (!whi || !wlo) return "";
                if (loBit + bits <= wlo)
                    return printWideSlice(e->rhs, loBit, bits, depth + 1);
                if (loBit >= wlo)
                    return printWideSlice(e->lhs, loBit - wlo, bits, depth + 1);
                // Lane-aligned 128-bit windows covering a contiguous leaf
                // run compress through the lane matchers even when no
                // subtree boundary aligns with the window.
                if (const std::string unit =
                        printConcatWindowUnit(e, loBit, bits, depth);
                    !unit.empty())
                    return unit;
                // Spanning the seam: assemble low and high parts in the
                // 128-bit container. Both parts are strictly smaller than
                // the slice, so recursion terminates.
                const unsigned loBits = wlo - loBit;
                const unsigned hiBits = bits - loBits;
                const std::string loT =
                    printWideSlice(e->rhs, loBit, loBits, depth + 1);
                const std::string hiT =
                    printWideSlice(e->lhs, 0, hiBits, depth + 1);
                if (loT.empty() || hiT.empty()) return "";
                std::string hiPart = "(((unsigned __int128)(" + hiT + "))";
                if (hiBits < 128) hiPart += " & " + u128MaskText(hiBits);
                hiPart += ")";
                std::string loPart = "(((unsigned __int128)(" + loT + "))";
                if (loBits < 128) loPart += " & " + u128MaskText(loBits);
                loPart += ")";
                return "((" + hiPart + " << " + std::to_string(loBits) + ") | " +
                       loPart + ")";
            }
            case Expr::Kind::Bin: {
                if (e->binOp != BinOp::And && e->binOp != BinOp::Or &&
                    e->binOp != BinOp::Xor)
                    return "";
                const unsigned wa = exprWidth(e->lhs);
                const unsigned wb = exprWidth(e->rhs);
                if (!wa || wa != wb || wa != w) return "";
                const std::string a = printWideSlice(e->lhs, loBit, bits, depth + 1);
                const std::string b = printWideSlice(e->rhs, loBit, bits, depth + 1);
                if (a.empty() || b.empty()) return "";
                const char* op = e->binOp == BinOp::And ? "&"
                                 : e->binOp == BinOp::Or ? "|" : "^";
                return "(((" + a + ") " + op + " (" + b + ")) & " +
                       u128MaskText(bits) + ")";
            }
            case Expr::Kind::Un: {
                // Bitwise-not is bit-independent: the slice of ~x is the
                // inverse of the slice of x, masked back to the slice width
                // (inverting the full 128-bit container would otherwise
                // leak high ones past the lane end). Without this, vpandn-
                // class shapes (~a & b) failed distribution at the inverted
                // operand and fell to the lossy concat macro wholesale.
                if (e->unOp != UnOp::BitNot) return "";
                const unsigned wi = exprWidth(e->lhs);
                if (!wi || wi != w) return "";
                const std::string a =
                    printWideSlice(e->lhs, loBit, bits, depth + 1);
                if (a.empty()) return "";
                return "((~((unsigned __int128)(" + a + "))) & " +
                       u128MaskText(bits) + ")";
            }
            case Expr::Kind::Load: {
                // dc_load128 is memcpy-based, so any byte-granular 16-byte
                // window is readable regardless of machine alignment. The
                // byte offset is exact (loBit is byte-granular), so the
                // window starts exactly at the slice's first bit.
                if (loBit % 8 != 0) return "";
                const unsigned byteOff = loBit / 8;
                const std::string addrT = print(e->lhs, 0);
                const bool scalarA = scalarIntText(e->lhs, addrT);
                std::string inner =
                    (scalarA ? "(" : "(uintptr_t)(") + addrT + ")";
                if (byteOff) inner += " + " + std::to_string(byteOff);
                const std::string base = "dc_load128(" + inner + ")";
                if (bits == 128) return base;
                return "((" + base + ") & " + u128MaskText(bits) + ")";
            }
            case Expr::Kind::Extract:
                return printWideSlice(e->lhs, e->loBit + loBit, bits, depth + 1);
            case Expr::Kind::ZeroExt: {
                const unsigned inner = exprWidth(e->lhs);
                if (!inner) return "";
                if (loBit + bits <= inner)
                    return printWideSlice(e->lhs, loBit, bits, depth + 1);
                if (loBit >= inner) return "((unsigned __int128)0)";
                // Spanning: low part from the operand, zero upper bits.
                const unsigned loBits = inner - loBit;
                const std::string loT =
                    printWideSlice(e->lhs, loBit, loBits, depth + 1);
                if (loT.empty()) return "";
                return "(((unsigned __int128)(" + loT + ")) & " +
                       u128MaskText(loBits) + ")";
            }
            case Expr::Kind::Select: {
                const std::string a = printWideSlice(e->rhs, loBit, bits, depth + 1);
                const std::string b = printWideSlice(e->selElse, loBit, bits, depth + 1);
                if (a.empty() || b.empty()) return "";
                return "((" + print(e->lhs, 0) + ") ? (" + a + ") : (" + b + "))";
            }
            case Expr::Kind::Imm: {
                if (bits > 64) return "";
                const uint64_t v = (static_cast<uint64_t>(e->imm) >> loBit) &
                                   (bits == 64 ? ~0ull : ((1ull << bits) - 1));
                std::string t = std::to_string(v);
                return "((unsigned __int128)" + t + "ull)";
            }
            default: return "";
        }
    }

private:
    // Wide/unknown Concat nodes print through the __dc_concat placeholder.
    // Vectorized x64/AArch64 code forms very deep concat chains; recursion
    // through print() is correct but copies the partly-rendered chain at
    // every nesting level, making emission quadratic in the chain depth.
    // This appender produces the exact same spelling while copying each
    // byte only into the final string.
    // Flatten a Concat DAG in bit order (high operand first, then low).
    // Concatenation is associative, but lifters often build unbalanced trees
    // such as ((x,x),x),x for replicated lanes. Widths must be present on
    // every leaf; otherwise the lane layout is unknowable and recognition
    // conservatively fails. Returns false after a small leaf cap as a DAG
    // sharing blow-up guard.
    bool flattenConcatLeavesImpl(
        const ExprPtr& e, unsigned inheritedWidth,
        std::vector<std::pair<ExprPtr, unsigned>>& out,
        unsigned& totalBits) const {
        if (!e) return false;
        if (e->kind == Expr::Kind::Concat) {
            return flattenConcatLeavesImpl(e->lhs, concatHiPrintWidth(e),
                                           out, totalBits) &&
                   flattenConcatLeavesImpl(e->rhs, concatLoPrintWidth(e),
                                           out, totalBits);
        }
        unsigned w = inheritedWidth;
        if (w == 0) w = e->bits ? e->bits : e->width;
        if (w == 0 || out.size() >= 128) return false;
        out.emplace_back(e, w);
        totalBits += w;
        return totalBits <= 128;
    }

    bool flattenConcatLeaves(const ExprPtr& e,
                                    std::vector<std::pair<ExprPtr, unsigned>>& out,
                                    unsigned& totalBits) const {
        return flattenConcatLeavesImpl(e, 0, out, totalBits);
    }

    // Collect the concat leaves lying fully inside bit window
    // [loBit, endBit) of the tree rooted at e, in flatten order (hi lanes
    // first). `base` is the absolute bit position of e's bit 0 within the
    // root coordinate; `width` is e's attributed width. Leaves outside the
    // window are skipped; a leaf straddling the window boundary fails the
    // collection (the window is not lane-aligned).
    bool collectConcatWindowLeaves(
        const ExprPtr& e, unsigned base, unsigned width,
        unsigned loBit, unsigned endBit,
        std::vector<std::pair<ExprPtr, unsigned>>& out) const {
        if (!e || width == 0) return false;
        if (e->kind == Expr::Kind::Concat) {
            const unsigned whi = concatHiPrintWidth(e);
            const unsigned wlo = concatLoPrintWidth(e);
            if (!whi || !wlo) return false;
            return collectConcatWindowLeaves(e->lhs, base + wlo, whi,
                                             loBit, endBit, out) &&
                   collectConcatWindowLeaves(e->rhs, base, wlo,
                                             loBit, endBit, out);
        }
        if (base + width <= loBit || base >= endBit) return true;
        if (base < loBit || base + width > endBit) return false;
        out.emplace_back(e, width);
        return true;
    }

    // A 128-bit window of a wider concat tree often covers exactly a
    // contiguous run of lane leaves even though the lane-wise chain (8-bit
    // accumulation steps) never aligns a subtree boundary with the window
    // — the seam-splitting path then decomposes leaf-by-leaf and the
    // lane-matcher wiring in print() never sees a 128-bit concat unit
    // (the dominant uncompressed-corpus residual). Rebuild the covered
    // leaves into a synthetic 128-bit concat unit and print it through the
    // normal path: the wiring either compresses the lane pattern or falls
    // back to the same exact shift/or text the seam logic would produce.
    std::string printConcatWindowUnit(const ExprPtr& e, unsigned loBit,
                                      unsigned bits, int depth) const {
        if (bits != 128 || depth > 32) return "";
        const unsigned w = exprWidth(e);
        if (w <= 128) return "";
        std::vector<std::pair<ExprPtr, unsigned>> winLeaves;
        if (!collectConcatWindowLeaves(e, 0, w, loBit, loBit + bits,
                                       winLeaves) ||
            winLeaves.size() < 2)
            return "";
        unsigned total = 0;
        const unsigned lw = winLeaves.front().second;
        for (const auto& p : winLeaves) {
            if (p.second != lw) return "";
            total += p.second;
        }
        if (total != 128) return "";
        ExprPtr acc;
        unsigned accW = 0;
        for (const auto& p : winLeaves) {
            if (!acc) {
                acc = p.first;
                accW = p.second;
            } else {
                acc = Expr::makeConcat(acc, p.first, accW, p.second);
                accW += p.second;
            }
        }
        if (!acc) return "";
        const std::string t = print(acc, 0);
        if (t.empty()) return "";
        return "((unsigned __int128)(" + t + "))";
    }

    // Offset-tolerant variant: ymm high-half lane trees extract at
    // lane*width + off uniformly (off = 128 for the high half of a 256-bit
    // compare decomposed into 128-bit concat chunks). The first lane fixes
    // off; subsequent lanes must agree, and the base must unify. The
    // compressed helper then reads the operand slice [off, off+128).
    static bool laneExtractAtStride(const ExprPtr& ein, int lane,
                                    unsigned width, unsigned stride,
                                    ExprPtr& base, int& off) {
        // Lane values survive normalization wrapped in redundant loBit-0
        // truncation layers; strip recursively (value-preserving for the
        // lane width) down to the position-bearing extraction.
        ExprPtr e = ein;
        while (e && e->kind == Expr::Kind::Extract && e->loBit == 0 &&
               e->lhs && e->lhs->kind == Expr::Kind::Extract)
            e = e->lhs;
        if (e && e->kind != Expr::Kind::Extract) {
            // Lane-0 extraction Extract(x, 0, w) folds away entirely when
            // the source carries width metadata exactly equal to w (x64
            // xmm regs are demand-narrowed to 32 bits by passes, so dword
            // lane-0 operand extracts fold to the bare register). The
            // lane value is then the base's own low bits — accepting the
            // bare node as the lane-0 base is sound: the compressed
            // helper slices [0,128) of the base and extracts lanes
            // internally. Nonzero-lane extracts never fold (loBit != 0).
            if (lane != 0) return false;
            if (!base) {
                base = e;
                off = 0;
                return true;
            }
            return off == 0 && sameExpr(base, e);
        }
        if (!e || e->kind != Expr::Kind::Extract || !e->lhs ||
            e->bits != width)
            return false;
        const int thisOff = e->loBit - lane * static_cast<int>(stride);
        if (thisOff < 0 || (thisOff % static_cast<int>(stride)) != 0)
            return false;
        if (!base) {
            base = e->lhs;
            off = thisOff;
            return true;
        }
        return off == thisOff && sameExpr(base, e->lhs);
    }

    static bool laneExtractAt(const ExprPtr& ein, int lane, unsigned width,
                              ExprPtr& base, int& off) {
        return laneExtractAtStride(ein, lane, width, width, base, off);
    }

    // Select conditions of compare lanes survive normalization as
    // Extract(cmp, 0, 1) truncations — the compare yields 0/1 so the
    // truncation is value-preserving; strip it for shape matching.
    static ExprPtr unmaskCond(const ExprPtr& c) {
        // Compare results are 0/1: any low extraction width preserves them.
        // Normalization wraps conditions in redundant truncation layers;
        // strip recursively (each strip is sound for 0/1 values).
        ExprPtr r = c;
        while (r && r->kind == Expr::Kind::Extract && r->loBit == 0)
            r = r->lhs;
        return r;
    }

    static ExprPtr unmaskLane(const ExprPtr& ein, unsigned width) {
        // Lane values survive normalization wrapped in multiple redundant
        // loBit-0 width-w truncation layers (corpus leaves nest 3-4 deep);
        // strip recursively — each strip is value-preserving in the low w
        // bits, so the exposed core is the lane producer either way.
        // Width-changing layers stop the strip (the strict single-strip
        // behavior for them is preserved).
        ExprPtr e = ein;
        while (e && e->kind == Expr::Kind::Extract && e->loBit == 0 &&
               e->bits == width && e->lhs &&
               e->lhs->kind == Expr::Kind::Extract)
            e = e->lhs;
        if (e && e->kind == Expr::Kind::Extract && e->loBit == 0 &&
            e->bits == width)
            return e->lhs;
        return e;
    }

    // Recognize a uniform packed equality compare lifted as per-lane
    // Select(Eq(Extract(a,i*w,w), Extract(b,i*w,w)), -1, 0). The lifter
    // intentionally uses simple IR nodes; recovering the vector operation at
    // emission avoids exponential textual duplication while the helper keeps
    // the bit semantics exact.
    // Lane-operand text for compressed packed helpers: offset-zero trees
    // read the low container; ymm high-half trees slice [off, off+128).
    // Empty when the slice cannot print — callers must not compress then.
    std::string laneVectorText(const ExprPtr& base, int off) const {
        if (off == 0) return vectorWideText(base);
        const std::string ws = printWideSlice(base, off, 128);
        return ws.empty() ? ws : "(unsigned __int128)(" + ws + ")";
    }

    // Diagnostic: depth-limited structural s-expression of an expression
    // DAG. Hash-consing means repeated subexpressions print once via the
    // seen-map. Temporary instrumentation for the residual-lane blocker.
    static void sexprDumpRec(const ExprPtr& e, std::string& out, int depth,
                             std::unordered_map<const Expr*, int>& seen,
                             int& budget) {
        if (!e || budget <= 0) return;
        if (--budget <= 0) { out += "..."; return; }
        if (depth > 14) { out += "_"; return; }
        const Expr* p = e.get();
        if (seen.count(p)) { out += "#ref"; return; }
        seen[p] = 1;
        char buf[160];
        const char* kn = "Koth";
        switch (e->kind) {
            case Expr::Kind::Reg: kn = "Reg"; break;
            case Expr::Kind::Imm: kn = "Imm"; break;
            case Expr::Kind::Bin: kn = "Bin"; break;
            case Expr::Kind::Un: kn = "Un"; break;
            case Expr::Kind::Extract: kn = "Xtr"; break;
            case Expr::Kind::Concat: kn = "Cat"; break;
            case Expr::Kind::Select: kn = "Sel"; break;
            case Expr::Kind::Load: kn = "Ld"; break;
            case Expr::Kind::ZeroExt: kn = "Zxt"; break;
            case Expr::Kind::SignExt: kn = "Sxt"; break;
            case Expr::Kind::Ssa: kn = "Ssa"; break;
            default: break;
        }
        snprintf(buf, sizeof(buf), "(%s w%u lo%u cb%u hi%u/lo%u",
                 kn, (unsigned)e->width, (unsigned)e->loBit,
                 (unsigned)e->bits, (unsigned)e->concatHiBits,
                 (unsigned)e->concatLoBits);
        out += buf;
        if (e->kind == Expr::Kind::Reg) {
            snprintf(buf, sizeof(buf), " r%x", e->reg);
            out += buf;
        }
        if (e->kind == Expr::Kind::Bin) {
            snprintf(buf, sizeof(buf), " op%d", (int)e->binOp);
            out += buf;
        }
        if (e->kind == Expr::Kind::Un) {
            snprintf(buf, sizeof(buf), " uop%d", (int)e->unOp);
            out += buf;
        }
        if (e->lhs) { out += " "; sexprDumpRec(e->lhs, out, depth + 1, seen, budget); }
        if (e->rhs) { out += " "; sexprDumpRec(e->rhs, out, depth + 1, seen, budget); }
        if (e->selElse) { out += " "; sexprDumpRec(e->selElse, out, depth + 1, seen, budget); }
        out += ")";
    }
    static std::string sexprDump(const ExprPtr& e, int budget = 400) {
        std::string out;
        std::unordered_map<const Expr*, int> seen;
        sexprDumpRec(e, out, 0, seen, budget);
        return out;
    }

    // Byte-splat constant operand text for lane helpers: replicates the
    // lane-width value across the full 128-bit container as a pair of
    // concrete 64-bit constants — exact for any lane value, compile-time
    // folded. The compare-against-constant shape (string terminator scans)
    // arises when the constant vector's per-lane extractions fold at
    // construction.
    static std::string splatLaneConstantText(uint64_t val, unsigned w) {
        if (w == 0 || w > 64) return "";
        const uint64_t elemMask = w == 64 ? ~0ull : ((1ull << w) - 1);
        uint64_t rep = 0;
        for (unsigned pos = 0; pos + w <= 64; pos += w)
            rep |= (val & elemMask) << pos;
        char buf[80];
        snprintf(buf, sizeof(buf),
                 "(((unsigned __int128)0x%llxull << 64) | 0x%llxull)",
                 (unsigned long long)rep, (unsigned long long)rep);
        return buf;
    }

    static bool matchPackedEq128(
        const ExprPtr&,
        const std::vector<std::pair<ExprPtr, unsigned>>& leaves,
        ExprPtr& va, ExprPtr& vb, unsigned& laneBits,
        int& laneOffA, int& laneOffB, int& laneImmA, int& laneImmB) {
        if (leaves.empty()) return false;
        int offA = 0, offB = 0;
        // Operand mode tri-state: -2 unset, -1 lane-extraction mode,
        // otherwise the uniform splat-constant value. The compare-
        // against-constant shape (string terminator scans) arises when
        // the constant vector's per-lane extractions fold to immediates
        // at construction, so a per-lane Imm is a splat operand whose
        // uniformity must be verified across all lanes.
        int immA = -2, immB = -2;
        const unsigned w = leaves.front().second;
        if (!(w == 8 || w == 16 || w == 32 || w == 64) ||
            w * leaves.size() != 128)
            return false;
        const uint64_t laneMask = w == 64 ? ~0ull : ((1ull << w) - 1);
        const int lanes = static_cast<int>(leaves.size());
        for (size_t pos = 0; pos < leaves.size(); ++pos) {
            if (leaves[pos].second != w) return false;
            const int lane = lanes - 1 - static_cast<int>(pos);
            ExprPtr core = unmaskLane(leaves[pos].first, w);
            ExprPtr cond = core ? unmaskCond(core->lhs) : nullptr;
            if (!core || core->kind != Expr::Kind::Select || !cond ||
                cond->kind != Expr::Kind::Bin ||
                cond->binOp != BinOp::Eq)
                return false;
            if (!core->rhs || core->rhs->kind != Expr::Kind::Imm ||
                core->rhs->imm != -1 || !core->selElse ||
                core->selElse->kind != Expr::Kind::Imm ||
                core->selElse->imm != 0)
                return false;
            for (int side = 0; side < 2; ++side) {
                const ExprPtr& opnd = side ? cond->rhs : cond->lhs;
                ExprPtr& base = side ? vb : va;
                int& off = side ? offB : offA;
                int& imm = side ? immB : immA;
                if (opnd && opnd->kind == Expr::Kind::Imm) {
                    // Soundness: the byte-comparison helper reproduces the
                    // lane semantics only when the constant is exactly
                    // representable in the lane width — a wider constant
                    // makes the original wide comparison constantly false
                    // (never a per-lane byte compare), so reject it.
                    if ((static_cast<uint64_t>(opnd->imm) & laneMask) !=
                        static_cast<uint64_t>(opnd->imm))
                        return false;
                    const int64_t v = opnd->imm & laneMask;
                    if (imm == -2) imm = static_cast<int>(v);
                    else if (imm == -1 || imm != static_cast<int>(v))
                        return false;
                    continue;
                }
                if (imm != -2 && imm != -1) return false;
                imm = -1;
                if (!laneExtractAt(opnd, lane, w, base, off))
                    return false;
            }
        }
        laneBits = w;
        // Operand offsets need NOT agree: each side slices [off,off+128)
        // independently, and lane correspondence is positional in the
        // tree. Mixed trees (ymm high-half vs memory-lane operand) are
        // the dominant corpus shape. A splat-constant side carries no
        // base; at least one side must be a real lane extraction.
        laneImmA = immA >= 0 ? immA : -1;
        laneImmB = immB >= 0 ? immB : -1;
        if (immA == -1 && !va) return false;
        if (immB == -1 && !vb) return false;
        if (!(va || vb)) return false;
        laneOffA = offA;
        laneOffB = offB;
        return true;
    }

    // Recognize a uniform packed signed-greater compare lifted as
    // per-lane Select(Gt(SignExt(Extract(a,i*w,w),64),
    // SignExt(Extract(b,i*w,w),64)), -1, 0) — the lifter's kind-3 shape
    // (pcmpgtb/w/d/q). Same emission rationale as matchPackedEq128:
    // the helper keeps bit semantics exact while the textual tree
    // collapses. 64-bit lanes compare without the extension wrapper.
    static bool matchPackedGt128(
        const std::vector<std::pair<ExprPtr, unsigned>>& leaves,
        ExprPtr& va, ExprPtr& vb, unsigned& laneBits,
        int& laneOffA, int& laneOffB) {
        if (leaves.empty()) return false;
        int offA = 0, offB = 0;
        const unsigned w = leaves.front().second;
        if (!(w == 8 || w == 16 || w == 32 || w == 64) ||
            w * leaves.size() != 128)
            return false;
        const int lanes = static_cast<int>(leaves.size());
        for (size_t pos = 0; pos < leaves.size(); ++pos) {
            if (leaves[pos].second != w) return false;
            const int lane = lanes - 1 - static_cast<int>(pos);
            ExprPtr core = unmaskLane(leaves[pos].first, w);
            ExprPtr cond = core ? unmaskCond(core->lhs) : nullptr;
            if (!core || core->kind != Expr::Kind::Select || !cond ||
                cond->kind != Expr::Kind::Bin ||
                cond->binOp != BinOp::Gt)
                return false;
            if (!core->rhs || core->rhs->kind != Expr::Kind::Imm ||
                core->rhs->imm != -1 || !core->selElse ||
                core->selElse->kind != Expr::Kind::Imm ||
                core->selElse->imm != 0)
                return false;
            ExprPtr xa = cond->lhs;
            ExprPtr xb = cond->rhs;
            if (w < 64) {
                if (!xa || xa->kind != Expr::Kind::SignExt ||
                    !xb || xb->kind != Expr::Kind::SignExt)
                    return false;
                xa = xa->lhs;
                xb = xb->lhs;
            }
            if (!laneExtractAt(xa, lane, w, va, offA) ||
                !laneExtractAt(xb, lane, w, vb, offB))
                return false;
        }
        laneBits = w;
        // Operand offsets need NOT agree: each side slices [off,off+128)
        // independently, and lane correspondence is positional in the
        // tree. Mixed trees (ymm high-half vs memory-lane operand) are
        // the dominant corpus shape.
        if (!(va && vb)) return false;
        laneOffA = offA;
        laneOffB = offB;
        return true;
    }

    // Recognize a uniform packed min/max lane select: per lane
    // Select(cmp(x,y), x, y) where x/y are the raw lane extracts. Unsigned
    // forms compare LtU/GtU directly on the lanes; signed forms compare
    // sign-extended lanes but keep the raw extracts as the select arms
    // (the lifter's liftSimdMinMax shape). kind: 0 = min-unsigned,
    // 1 = min-signed, 2 = max-unsigned, 3 = max-signed.
    static bool matchPackedMinMax128(
        const std::vector<std::pair<ExprPtr, unsigned>>& leaves,
        ExprPtr& va, ExprPtr& vb, unsigned& laneBits, int& kind,
        int& laneOffA, int& laneOffB) {
        if (leaves.empty()) return false;
        int offA = 0, offB = 0;
        const unsigned w = leaves.front().second;
        if (!(w == 8 || w == 16 || w == 32) || w * leaves.size() != 128)
            return false;
        const int lanes = static_cast<int>(leaves.size());
        kind = -1;
        for (size_t pos = 0; pos < leaves.size(); ++pos) {
            if (leaves[pos].second != w) return false;
            const int lane = lanes - 1 - static_cast<int>(pos);
            ExprPtr core = unmaskLane(leaves[pos].first, w);
            ExprPtr cond = core ? unmaskCond(core->lhs) : nullptr;
            if (!core || core->kind != Expr::Kind::Select || !cond ||
                cond->kind != Expr::Kind::Bin || !core->rhs ||
                !core->selElse)
                return false;
            const BinOp op = cond->binOp;
            int k = -1;
            bool sext = false;
            if (op == BinOp::LtU) k = 0;
            else if (op == BinOp::GtU) k = 2;
            else if (op == BinOp::Lt) { k = 1; sext = true; }
            else if (op == BinOp::Gt) { k = 3; sext = true; }
            else return false;
            if (kind == -1) kind = k;
            if (k != kind) return false;
            ExprPtr cx = cond->lhs;
            ExprPtr cy = cond->rhs;
            if (sext) {
                if (!cx || cx->kind != Expr::Kind::SignExt ||
                    !cy || cy->kind != Expr::Kind::SignExt)
                    return false;
                cx = cx->lhs;
                cy = cy->lhs;
            } else {
                // Compare-widening passes zero-extend the narrow lane
                // extracts to a uniform width: strip the extension (the
                // zero-extended lane value is bit-identical).
                if (cx && cx->kind == Expr::Kind::ZeroExt) cx = cx->lhs;
                if (cy && cy->kind == Expr::Kind::ZeroExt) cy = cy->lhs;
            }
            // The select arms must be the SAME lane extracts the compare
            // reads: min picks x when x<y else y, max picks x when x>y.
            if (!laneExtractAt(cx, lane, w, va, offA) ||
                !laneExtractAt(cy, lane, w, vb, offB))
                return false;
            ExprPtr ax = cx, ay = cy;
            ExprPtr bx = nullptr, by = nullptr;
            // arms: core->rhs must be the va lane, selElse the vb lane.
            if (!sameExpr(core->rhs, cx) || !sameExpr(core->selElse, cy))
                return false;
            (void)ax; (void)ay; (void)bx; (void)by;
        }
        laneBits = w;
        // Operand offsets need NOT agree: each side slices [off,off+128)
        // independently, and lane correspondence is positional in the
        // tree. Mixed trees (ymm high-half vs memory-lane operand) are
        // the dominant corpus shape.
        if (!(va && vb)) return false;
        laneOffA = offA;
        laneOffB = offB;
        return true;
    }


    // Recognize the EVEX writemask merge lane shape: per lane
    // Select(Extract(kv, lane+bitoff, 1), newlane, keep) where keep is the
    // old-vector lane (merge) or zero ({z}). kv unifies across lanes; bit
    // positions and arm extraction offsets are uniform per side. Compressed
    // as dc_kmerge{w}x128 / dc_kzero{w}x128 with the mask pre-shifted by
    // bitoff -- sound for any uniform positions since the helper reproduces
    // exactly the per-lane semantics.
    static bool matchKmerge128(
        const std::vector<std::pair<ExprPtr, unsigned>>& leaves,
        ExprPtr& va, ExprPtr& vb, ExprPtr& kv, unsigned& laneBits,
        int& bitOffOut, int& laneOffA, int& laneOffB, bool& zeroingOut) {
        if (leaves.empty()) return false;
        const unsigned w = leaves.front().second;
        if (!(w == 8 || w == 16 || w == 32 || w == 64) ||
            w * leaves.size() != 128)
            return false;
        const int lanes = static_cast<int>(leaves.size());
        int bitOff = -1;
        int offA = 0, offB = 0;
        bool zeroing = false, modeSet = false;
        ExprPtr kb;
        for (size_t pos = 0; pos < leaves.size(); ++pos) {
            if (leaves[pos].second != w) return false;
            const int lane = lanes - 1 - static_cast<int>(pos);
            ExprPtr core = unmaskLane(leaves[pos].first, w);
            if (!core || core->kind != Expr::Kind::Select || !core->lhs ||
                !core->rhs || !core->selElse)
                return false;
            ExprPtr cond = core->lhs;
            if (!cond || cond->kind != Expr::Kind::Extract ||
                cond->bits != 1 || !cond->lhs)
                return false;
            const int thisBitOff = cond->loBit - lane;
            if (thisBitOff < 0) return false;
            if (bitOff == -1) {
                bitOff = thisBitOff;
                kb = cond->lhs;
            } else {
                if (bitOff != thisBitOff || !sameExpr(kb, cond->lhs))
                    return false;
            }
            if (!laneExtractAt(core->rhs, lane, w, va, offA))
                return false;
            // keep arm: zero ({z}) or the old-vector lane extract (merge)
            ExprPtr keep = core->selElse;
            const bool isZero =
                (keep->kind == Expr::Kind::Imm && keep->imm == 0) ||
                (keep->kind == Expr::Kind::Extract &&
                 keep->lhs && keep->lhs->kind == Expr::Kind::Imm &&
                 keep->lhs->imm == 0);
            if (!modeSet) {
                zeroing = isZero;
                modeSet = true;
            } else if (zeroing != isZero)
                return false;
            if (!isZero &&
                !laneExtractAt(keep, lane, w, vb, offB))
                return false;
        }
        if (!(va && kb) || bitOff < 0) return false;
        if (!zeroing && !vb) return false;
        laneBits = w;
        kv = kb;
        bitOffOut = bitOff;
        laneOffA = offA;
        laneOffB = offB;
        zeroingOut = zeroing;
        return true;
    }

    // Recognize the byte-mask blend lane shape: per lane
    // Select(Extract(mv, lane*w+offM, w), xlane, ylane) -- a nonzero lane
    // test of the mask vector selects x else y (the vpblendvb/pshufb-family
    // blend decomposition). Compressed as dc_bblend{w}x128 with the mask
    // slice [offM, offM+128); the helper tests exactly the same lane bits.
    static bool matchByteBlend128(
        const std::vector<std::pair<ExprPtr, unsigned>>& leaves,
        ExprPtr& va, ExprPtr& vb, ExprPtr& mv, unsigned& laneBits,
        int& laneOffA, int& laneOffB, int& maskOffOut) {
        if (leaves.empty()) return false;
        const unsigned w = leaves.front().second;
        if (!(w == 8 || w == 16 || w == 32 || w == 64) ||
            w * leaves.size() != 128)
            return false;
        const int lanes = static_cast<int>(leaves.size());
        int offA = 0, offB = 0, offM = 0;
        ExprPtr mb;
        for (size_t pos = 0; pos < leaves.size(); ++pos) {
            if (leaves[pos].second != w) return false;
            const int lane = lanes - 1 - static_cast<int>(pos);
            ExprPtr core = unmaskLane(leaves[pos].first, w);
            if (!core || core->kind != Expr::Kind::Select || !core->lhs ||
                !core->rhs || !core->selElse)
                return false;
            if (!laneExtractAt(core->lhs, lane, w, mb, offM))
                return false;
            if (!laneExtractAt(core->rhs, lane, w, va, offA))
                return false;
            if (!laneExtractAt(core->selElse, lane, w, vb, offB))
                return false;
        }
        if (!(va && vb && mb)) return false;
        laneBits = w;
        mv = mb;
        laneOffA = offA;
        laneOffB = offB;
        maskOffOut = offM;
        return true;
    }

    // Recognize a uniform packed lane-wise add/sub: per lane
    // Extract(Bin(Add|Sub, Extract(a,i*w,w), Extract(b,i*w,w)), 0, w) —
    // the lifter's padd*/psub* shape (maskTo wraps the binop for w < 64;
    // 64-bit lanes carry no wrapper, which unmaskLane already tolerates).
    // Lane-wise add/sub needs no sign extension: wrapping arithmetic is
    // width-agnostic, so the helper reproduces the exact bit semantics.
    // Lane-wise packed shift by a uniform immediate: lanes are
    // Shl/Shr/Sar(Extract(v, lane*w+off, w), imm) joined in the standard
    // concat chain. x86 packed shifts exist for w in {16,32,64}; the imm
    // must be < w so per-lane C shifts reproduce the IR semantics exactly
    // (x86 count-clamping never engages for such counts).
    static bool matchPackedShift128(
        const std::vector<std::pair<ExprPtr, unsigned>>& leaves,
        ExprPtr& va, unsigned& laneBits, BinOp& opOut, uint64_t& immOut,
        int& laneOff) {
        if (leaves.empty()) return false;
        int off = 0;
        const unsigned w = leaves.front().second;
        if (!(w == 16 || w == 32 || w == 64) ||
            w * leaves.size() != 128)
            return false;
        const int lanes = static_cast<int>(leaves.size());
        BinOp op = BinOp::Shr;
        uint64_t imm = 0;
        bool first = true;
        for (size_t pos = 0; pos < leaves.size(); ++pos) {
            if (leaves[pos].second != w) return false;
            const int lane = lanes - 1 - static_cast<int>(pos);
            ExprPtr core = unmaskLane(leaves[pos].first, w);
            if (!core || core->kind != Expr::Kind::Bin ||
                (core->binOp != BinOp::Shl && core->binOp != BinOp::Shr &&
                 core->binOp != BinOp::Sar))
                return false;
            if (first) {
                op = core->binOp;
                first = false;
            } else if (core->binOp != op)
                return false;
            // Arithmetic shifts sign-extend the lane into a wider
            // container before shifting (psrad lifter shape); logical
            // shifts zero-extend. Stripping is sound per op: for Sar the
            // low w bits of sext(x)>>n are exactly the w-bit arithmetic
            // shift (n < w enforced below); for Shr/Shl, zext lanes
            // truncate identically. Shl is extension-agnostic entirely.
            ExprPtr sl = core->lhs;
            for (;;) {
                if (!sl || (sl->kind != Expr::Kind::SignExt &&
                            sl->kind != Expr::Kind::ZeroExt) ||
                    !sl->lhs)
                    break;
                if (core->binOp == BinOp::Sar &&
                    sl->kind != Expr::Kind::SignExt)
                    break;
                if (core->binOp == BinOp::Shr &&
                    sl->kind != Expr::Kind::ZeroExt)
                    break;
                sl = sl->lhs;
            }
            if (!laneExtractAt(sl, lane, w, va, off)) return false;
            if (!core->rhs || core->rhs->kind != Expr::Kind::Imm)
                return false;
            if (lane == lanes - 1)
                imm = core->rhs->imm;
            else if (static_cast<uint64_t>(core->rhs->imm) != imm)
                return false;
        }
        if (!(va) || imm >= w) return false;
        opOut = op;
        immOut = imm;
        laneBits = w;
        laneOff = off;
        return true;
    }

    // Widening dword multiply (pmuldq/pmuludq shape): exactly two qword
    // lanes, lane j = Mul(ext(Extract(va, 64j+offA, 32)),
    //                     ext(Extract(vb, 64j+offB, 32))) where ext is
    // SignExt (pmuldq) or ZeroExt (pmuludq), consistent across operands
    // and lanes. The extraction width (32) is half the lane width (64).
    static bool matchWideningMul128(
        const std::vector<std::pair<ExprPtr, unsigned>>& leaves,
        ExprPtr& va, ExprPtr& vb, bool& signedOut, int& laneOffA,
        int& laneOffB) {
        if (leaves.size() != 2 || leaves[0].second != 64 ||
            leaves[1].second != 64)
            return false;
        int offA = 0, offB = 0;
        int signess = -1; // 0 = zext, 1 = sext
        for (size_t pos = 0; pos < 2; ++pos) {
            const int lane = 1 - static_cast<int>(pos);
            ExprPtr core = leaves[pos].first;
            if (!core || core->kind != Expr::Kind::Bin ||
                core->binOp != BinOp::Mul)
                return false;
            ExprPtr ops[2] = {core->lhs, core->rhs};
            for (int side = 0; side < 2; ++side) {
                ExprPtr e = ops[side];
                if (!e) return false;
                ExprPtr inner = e;
                if (e->kind == Expr::Kind::SignExt ||
                    e->kind == Expr::Kind::ZeroExt) {
                    if (!e->lhs) return false;
                    const int s = (e->kind == Expr::Kind::SignExt) ? 1 : 0;
                    if (signess < 0) signess = s;
                    else if (signess != s) return false;
                    inner = e->lhs;
                }
                // Width-narrowing folds extension+extraction entirely on
                // lane-0 operands of proven-32-bit sources (the xmm reg
                // container): the bare node reaches laneExtractAtStride,
                // whose lane-0 acceptance covers it. Soundness: the fold
                // only fires when bits [32,64) are proven zero, so the
                // lane-truncated product the helper computes is exact,
                // and such operands are sign-agnostic (small positive)
                // regardless of the detected family signess.
                ExprPtr& base = side ? vb : va;
                int& off = side ? offB : offA;
                if (!laneExtractAtStride(inner, lane, 32, 64, base, off))
                    return false;
            }
        }
        if (!(va && vb)) return false;
        // signess -1 means NO operand retained an extension wrapper.
        // ZeroExt wrappers fold away on proven-32-bit operands (the
        // extension is identity for zero-extended values); SignExt
        // wrappers cannot fold that way (bit-31 replication is not
        // identity), so their absence proves the unsigned-positive
        // domain — the unsigned helper is exact. Mixed trees (some sext
        // wrappers surviving) still detect signed normally.
        signedOut = (signess == 1);
        laneOffA = offA;
        laneOffB = offB;
        return true;
    }

    // Lane-wise packed low-half multiply (pmullw/pmulld shape): lanes are
    // Mul(ext(Extract(va,lane*w+offA,w)), ext(Extract(vb,lane*w+offB,w)))
    // where ext is an optional SignExt/ZeroExt wrapper — transparent for
    // the lane-truncated low product: (sext a * sext b) mod 2^w ==
    // (a * b) mod 2^w regardless of extension choice. w in {16,32}.
    static bool matchPackedMul128(
        const std::vector<std::pair<ExprPtr, unsigned>>& leaves,
        ExprPtr& va, ExprPtr& vb, unsigned& laneBits, int& laneOffA,
        int& laneOffB) {
        if (leaves.empty()) return false;
        int offA = 0, offB = 0;
        const unsigned w = leaves.front().second;
        if (!(w == 16 || w == 32) || w * leaves.size() != 128)
            return false;
        const int lanes = static_cast<int>(leaves.size());
        for (size_t pos = 0; pos < leaves.size(); ++pos) {
            if (leaves[pos].second != w) return false;
            const int lane = lanes - 1 - static_cast<int>(pos);
            ExprPtr core = unmaskLane(leaves[pos].first, w);
            if (!core || core->kind != Expr::Kind::Bin ||
                core->binOp != BinOp::Mul)
                return false;
            ExprPtr la = core->lhs, lb = core->rhs;
            while (la && (la->kind == Expr::Kind::SignExt ||
                          la->kind == Expr::Kind::ZeroExt) &&
                   la->lhs)
                la = la->lhs;
            while (lb && (lb->kind == Expr::Kind::SignExt ||
                          lb->kind == Expr::Kind::ZeroExt) &&
                   lb->lhs)
                lb = lb->lhs;
            if (!laneExtractAt(la, lane, w, va, offA) ||
                !laneExtractAt(lb, lane, w, vb, offB))
                return false;
        }
        if (!(va && vb)) return false;
        laneBits = w;
        laneOffA = offA;
        laneOffB = offB;
        return true;
    }

    static bool matchPackedAddSub128(
        const std::vector<std::pair<ExprPtr, unsigned>>& leaves,
        ExprPtr& va, ExprPtr& vb, unsigned& laneBits, BinOp& opOut,
        int& laneOffA, int& laneOffB) {
        if (leaves.empty()) return false;
        int offA = 0, offB = 0;
        const unsigned w = leaves.front().second;
        if (!(w == 8 || w == 16 || w == 32 || w == 64) ||
            w * leaves.size() != 128)
            return false;
        const int lanes = static_cast<int>(leaves.size());
        BinOp op = BinOp::Add;
        bool first = true;
        for (size_t pos = 0; pos < leaves.size(); ++pos) {
            if (leaves[pos].second != w) return false;
            const int lane = lanes - 1 - static_cast<int>(pos);
            ExprPtr core = unmaskLane(leaves[pos].first, w);
            if (!core || core->kind != Expr::Kind::Bin ||
                (core->binOp != BinOp::Add && core->binOp != BinOp::Sub))
                return false;
            if (first) {
                op = core->binOp;
                first = false;
            } else if (core->binOp != op)
                return false;
            if (!laneExtractAt(core->lhs, lane, w, va, offA) ||
                !laneExtractAt(core->rhs, lane, w, vb, offB))
                return false;
        }
        opOut = op;
        laneBits = w;
        // Operand offsets need NOT agree: each side slices [off,off+128)
        // independently, and lane correspondence is positional in the
        // tree. Mixed trees (ymm high-half vs memory-lane operand) are
        // the dominant corpus shape.
        if (!(va && vb)) return false;
        laneOffA = offA;
        laneOffB = offB;
        return true;
    }

    // Recognize the EVEX vpcmpb mask-computation or-chain:
    //   Or-nested chain of exactly 16 lane terms, lane i:
    //   Shl(Select(Extract(kmask,i,1), cmp, imm0), i) — lane 0 unshifted.
    // cmp is either bare Eq(x,y) (post boolean-fold) or
    // Select(Eq(x,y),imm1,imm0); x/y are uniform lane extracts.
    // xmm/128-bit zero-masked forms only; prints dc_vpcmpb8x128_msk.
    static bool laneByteOf(const ExprPtr& e, int lane, ExprPtr& base) {
        if (!e || e->kind != Expr::Kind::Extract || !e->lhs ||
            e->loBit != lane * 8 || e->bits != 8)
            return false;
        if (!base) { base = e->lhs; return true; }
        return sameExpr(base, e->lhs);
    }
    bool matchVpcmpbMask128(const ExprPtr& root, ExprPtr& va,
                            ExprPtr& vb, ExprPtr& kmask) const {
        if (!root || root->kind != Expr::Kind::Bin ||
            root->binOp != BinOp::Or)
            return false;
        // Collect terms from the left-nested Or chain.
        std::vector<const Expr*> terms;
        const Expr* cur = root.get();
        while (cur && cur->kind == Expr::Kind::Bin &&
               cur->binOp == BinOp::Or) {
            terms.push_back(cur->rhs.get());
            cur = cur->lhs.get();
        }
        // The lifter accumulates from imm(0): drop the innermost zero leaf
        // when it survives construction-time identity folding.
        if (cur && !(cur->kind == Expr::Kind::Imm && cur->imm == 0))
            terms.push_back(cur);
        // terms are in reverse lane order (innermost = lane 0 last).
        if (terms.size() != 16) return false;
        std::reverse(terms.begin(), terms.end());
        for (int i = 0; i < 16; ++i) {
            // raw pointers borrow from root, which outlives the match
            const Expr* t = terms[static_cast<size_t>(i)];
            if (!t) return false;
            // Strip the lane shift: Shl(x, i) — lane 0 may be unshifted.
            if (t->kind == Expr::Kind::Bin && t->binOp == BinOp::Shl) {
                if (!t->rhs || t->rhs->kind != Expr::Kind::Imm ||
                    t->rhs->imm != i)
                    return false;
                t = t->lhs.get();
            } else if (i != 0) return false;
            // Mask wrapper: Select(Extract(kmask,i,1), cmp, imm0)
            if (!t || t->kind != Expr::Kind::Select || !t->lhs ||
                !t->rhs || !t->selElse)
                return false;
            if (t->selElse->kind != Expr::Kind::Imm || t->selElse->imm != 0)
                return false;
            const ExprPtr& mb = t->lhs;
            if (!mb || mb->kind != Expr::Kind::Extract || !mb->lhs ||
                mb->loBit != i || mb->bits != 1)
                return false;
            if (!kmask) kmask = mb->lhs;
            else if (!sameExpr(kmask, mb->lhs)) return false;
            // cmp: bare Eq(x,y) or Select(Eq(x,y),1,0)
            ExprPtr c = t->rhs;
            if (c->kind == Expr::Kind::Select && c->lhs &&
                c->rhs && c->selElse &&
                c->rhs->kind == Expr::Kind::Imm && c->rhs->imm == 1 &&
                c->selElse->kind == Expr::Kind::Imm && c->selElse->imm == 0)
                c = c->lhs;
            if (!c || c->kind != Expr::Kind::Bin || c->binOp != BinOp::Eq)
                return false;
            if (!laneByteOf(c->lhs, i, va) ||
                !laneByteOf(c->rhs, i, vb))
                return false;
        }
        return va && vb && kmask;
    }

    // Recognize the pshufb lifter shape: per byte-lane
    // Select(Eq(Extract(mb,7,1),0), chain, 0) where chain is the nested
    // 16-way Select(Eq(idx,j), byte_j, rest) variable byte select, idx =
    // Extract(And(mb,0xF),0,8), mb = Extract(ctrl,lane*8,8), byte_j =
    // Extract(table,j*8,8). xmm forms only. Compare constants must run
    // 0..15 outermost-first and the innermost else is imm(0); the K
    // immediate may sit on either side of the Eq and may survive as a
    // width-wrapped Extract(imm,0,w) — both forms tryByteSelectChain
    // already tolerates for the per-leaf print compression.
    static bool matchPshufb128(
        const std::vector<std::pair<ExprPtr, unsigned>>& leaves,
        ExprPtr& vtable, ExprPtr& vctrl) {
        if (leaves.size() != 16) return false;
        const auto immVal = [](const ExprPtr& x, int64_t& v) {
            if (!x) return false;
            if (x->kind == Expr::Kind::Imm) { v = x->imm; return true; }
            if (x->kind == Expr::Kind::Extract && x->loBit == 0 &&
                x->lhs && x->lhs->kind == Expr::Kind::Imm) {
                v = x->lhs->imm & ((1ll << x->bits) - 1);
                return true;
            }
            return false;
        };
        for (size_t pos = 0; pos < leaves.size(); ++pos) {
            if (leaves[pos].second != 8) return false;
            const int lane = 15 - static_cast<int>(pos);
            ExprPtr core = unmaskLane(leaves[pos].first, 8);
            if (!core || core->kind != Expr::Kind::Select || !core->lhs ||
                !core->rhs || !core->selElse)
                return false;
            // Outer wrapper: bit-7-of-control test. The equality may have
            // the zero on either side.
            if (core->lhs->kind != Expr::Kind::Bin ||
                core->lhs->binOp != BinOp::Eq)
                return false;
            int64_t zv = -1;
            ExprPtr bitex;
            if (immVal(core->lhs->rhs, zv) && zv == 0 &&
                core->lhs->lhs &&
                core->lhs->lhs->kind == Expr::Kind::Extract) {
                bitex = core->lhs->lhs;
            } else if (immVal(core->lhs->lhs, zv) && zv == 0 &&
                       core->lhs->rhs &&
                       core->lhs->rhs->kind == Expr::Kind::Extract) {
                bitex = core->lhs->rhs;
            } else {
                return false;
            }
            if (bitex->bits != 1 || !bitex->lhs) return false;
            // ruleExtractCompose flattens the lifter's nested
            // Extract(Extract(ctrl,lane*8,8),7,1) into the single-window
            // Extract(ctrl,lane*8+7,1); accept both forms and derive the
            // control base/byte position from whichever survived.
            ExprPtr ctrlbase;
            if (bitex->loBit == 7 &&
                bitex->lhs->kind == Expr::Kind::Extract &&
                bitex->lhs->loBit == lane * 8 && bitex->lhs->bits == 8) {
                ctrlbase = bitex->lhs->lhs;
            } else if ((bitex->loBit - 7) % 8 == 0 &&
                       static_cast<uint32_t>(bitex->loBit / 8) ==
                           static_cast<uint32_t>(lane)) {
                ctrlbase = bitex->lhs;
            } else {
                return false;
            }
            if (!ctrlbase) return false;
            if (!vctrl) {
                vctrl = ctrlbase;
            } else if (!sameExpr(vctrl, ctrlbase))
                return false;
            if (core->selElse->kind != Expr::Kind::Imm ||
                core->selElse->imm != 0)
                return false;
            // Peel the 16-way chain; the case constant may sit on either
            // side of the Eq in plain or Extract-wrapped immediate form.
            ExprPtr cur = core->rhs;
            ExprPtr idxSeen;
            for (int j = 0; j < 16; ++j) {
                if (!cur || cur->kind != Expr::Kind::Select || !cur->lhs ||
                    !cur->rhs || !cur->selElse)
                    return false;
                ExprPtr cond = cur->lhs;
                if (!cond || cond->kind != Expr::Kind::Bin ||
                    cond->binOp != BinOp::Eq)
                    return false;
                int64_t kv = -1;
                ExprPtr idx;
                if (immVal(cond->rhs, kv) && kv == j) {
                    idx = cond->lhs;
                } else if (immVal(cond->lhs, kv) && kv == j) {
                    idx = cond->rhs;
                } else {
                    return false;
                }
                if (!idxSeen) {
                    // possOnes folding drops the lifter's width wrapper:
                    // Extract(And(mb,0xF),0,8) degenerates to the bare And
                    // because the masked value already fits 8 bits. Strip
                    // the wrapper when it survived, then require the And.
                    ExprPtr core2 = idx;
                    if (core2 && core2->kind == Expr::Kind::Extract &&
                        core2->loBit == 0 && core2->bits == 8 && core2->lhs)
                        core2 = core2->lhs;
                    if (!core2 || core2->kind != Expr::Kind::Bin ||
                        core2->binOp != BinOp::And ||
                        !core2->lhs || !core2->rhs)
                        return false;
                    // The And mask may have the immediate on either side.
                    ExprPtr mside, imside;
                    if (core2->rhs->kind == Expr::Kind::Imm) {
                        imside = core2->rhs;
                        mside = core2->lhs;
                    } else if (core2->lhs->kind == Expr::Kind::Imm) {
                        imside = core2->lhs;
                        mside = core2->rhs;
                    } else {
                        return false;
                    }
                    // The masked operand must be the control byte of this
                    // lane extracted from the same control base.
                    if (imside->imm != 0xF ||
                        mside->kind != Expr::Kind::Extract ||
                        mside->loBit != lane * 8 || mside->bits != 8 ||
                        !sameExpr(mside->lhs, ctrlbase))
                        return false;
                    idxSeen = idx;
                } else if (!sameExpr(idx, idxSeen))
                    return false;
                ExprPtr bytej = cur->rhs;
                if (!bytej || bytej->kind != Expr::Kind::Extract ||
                    bytej->loBit != j * 8 || bytej->bits != 8 || !bytej->lhs)
                    return false;
                if (!vtable) {
                    vtable = bytej->lhs;
                } else if (!sameExpr(vtable, bytej->lhs))
                    return false;
                cur = cur->selElse;
            }
            if (!cur || cur->kind != Expr::Kind::Imm || cur->imm != 0)
                return false;
        }
        return vtable && vctrl;
    }

    // Two-source byte permute (vpermt2b/vpermi2b class, and byte-gather
    // interleaves generally): every lane is a byte-aligned extraction
    // from one of at most two uniform bases, byte index in [0,16) of the
    // base's low 128 bits. Compresses the byte-gather chains that
    // otherwise print one DAG-hoisted temp per lane. Index byte per lane:
    // bit4 selects the second base, bits[0:4] the byte within the base;
    // packed as a u128 constant operand for the helper.
    static bool matchPermt2b128(
        const std::vector<std::pair<ExprPtr, unsigned>>& leaves,
        ExprPtr& va, ExprPtr& vb, uint64_t& idxLo, uint64_t& idxHi,
        unsigned& laneW) {
        if (leaves.empty()) return false;
        const unsigned w = leaves.front().second;
        if (!(w == 8 || w == 16 || w == 32 || w == 64) ||
            w * leaves.size() != 128)
            return false;
        const unsigned lanes = 128 / w;
        ExprPtr bases[2];
        int nbases = 0;
        idxLo = idxHi = 0;
        for (size_t pos = 0; pos < leaves.size(); ++pos) {
            if (leaves[pos].second != w) return false;
            const int lane = static_cast<int>(lanes) - 1 -
                             static_cast<int>(pos);
            // Strip redundant wrapper extractions only when they wrap
            // ANOTHER extraction — unlike unmaskLane, the innermost
            // extraction IS the lane producer here and must survive even
            // at bit position 0 (where it is textually indistinguishable
            // from a wrapper, so the wrapper test is structural: a
            // redundant wrapper always has an extraction operand).
            ExprPtr core = leaves[pos].first;
            while (core && core->kind == Expr::Kind::Extract &&
                   core->loBit == 0 && core->bits == w && core->lhs &&
                   core->lhs->kind == Expr::Kind::Extract)
                core = core->lhs;
            if (!core || core->kind != Expr::Kind::Extract || !core->lhs ||
                core->bits != w ||
                (core->loBit % static_cast<int>(w)) != 0)
                return false;
            const unsigned elemIdx =
                static_cast<unsigned>(core->loBit) / w;
            if (elemIdx >= lanes) return false;
            int bi = -1;
            for (int k = 0; k < nbases; ++k)
                if (sameExpr(bases[k], core->lhs)) {
                    bi = k;
                    break;
                }
            if (bi < 0) {
                if (nbases == 2) return false;
                bi = nbases;
                bases[nbases++] = core->lhs;
            }
            const uint64_t ib =
                static_cast<uint64_t>((bi ? 0x10 : 0) | elemIdx);
            if (lane < 8) idxLo |= ib << (lane * 8);
            else idxHi |= ib << ((lane - 8) * 8);
        }
        // Pure splats (every lane the same element of one base) defer to
        // the splat path, which prints the more readable broadcast form;
        // the permute encoding is exact but obscures the idiom.
        if (nbases == 1) {
            const uint64_t firstByte = idxLo & 0xff;
            bool uniform = true;
            for (unsigned lane = 1; lane < lanes; ++lane) {
                const uint64_t ib =
                    lane < 8 ? (idxLo >> (lane * 8)) & 0xff
                             : (idxHi >> ((lane - 8) * 8)) & 0xff;
                if (ib != firstByte) {
                    uniform = false;
                    break;
                }
            }
            if (uniform) return false;
        }
        va = nbases > 0 ? bases[0] : nullptr;
        vb = nbases > 1 ? bases[1] : nullptr;
        laneW = w;
        return nbases >= 1;
    }

    // pmovmskb bit-gather: bit i of the scalar result = bit 7 of byte
    // lane i of the vector. Lifter shape: an Or-chain accumulated from
    // imm(0) of Shl(ZeroExt(Extract(v, i*8+7, 1), 64), imm(i)) terms;
    // simplification may drop the zero accumulator, the zext wrappers,
    // or the lane-0 shl. Strictly positional: lane i's extraction bit
    // must be exactly i*8+7, and every lane 0..15 must appear exactly
    // once — the compressed helper reproduces the exact bit gather.
    static bool matchMovmskb128(const ExprPtr& e, ExprPtr& base,
                                ExprPtr& baseHi, int& laneCount,
                                int& hiModeOut) {
        if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::Or)
            return false;
        laneCount = 0;
        hiModeOut = 0;
        std::vector<ExprPtr> terms;
        std::vector<ExprPtr> stack;
        stack.push_back(e);
        while (!stack.empty()) {
            ExprPtr cur = stack.back();
            stack.pop_back();
            if (!cur) return false;
            if (cur->kind == Expr::Kind::Bin && cur->binOp == BinOp::Or) {
                stack.push_back(cur->lhs);
                stack.push_back(cur->rhs);
                continue;
            }
            if (cur->kind == Expr::Kind::Imm && cur->imm == 0) continue;
            terms.push_back(cur);
        }
        if (terms.size() != 16 && terms.size() != 32) return false;
        const int lanes = static_cast<int>(terms.size());
        bool seen[32] = {};
        int hiMode = 0;
        for (const ExprPtr& term : terms) {
            ExprPtr core = term;
            int lane = -1;
            if (core->kind == Expr::Kind::Bin &&
                core->binOp == BinOp::Shl && core->rhs &&
                core->rhs->kind == Expr::Kind::Imm) {
                lane = static_cast<int>(core->rhs->imm);
                core = core->lhs;
            } else {
                // shl-by-zero folds away: the bare lane-0 term. Any
                // other unshifted lane would misplace its bit in the
                // result, so only position 7 is acceptable here.
                lane = 0;
            }
            if (lane < 0 || lane >= lanes) return false;
            while (core && core->kind == Expr::Kind::ZeroExt && core->lhs)
                core = core->lhs;
            if (!core || core->kind != Expr::Kind::Extract || !core->lhs ||
                core->bits != 1 || (core->loBit % 8) != 7)
                return false;
            // Position consistency: lanes 0-15 always read positions
            // 7..127 (absolute and half-local coincide). High lanes must
            // be uniformly interpreted within their base group: either
            // all absolute (unified wide base, positions 135..255) or
            // all half-local (companion pseudo, positions 7..127) — mixed
            // coordinates on one base would misread bits in the helper.
            // The result shift amount is the lane truth.
            const uint32_t elem = (core->loBit - 7) / 8;
            if (lane < 16) {
                if (elem != static_cast<uint32_t>(lane)) return false;
            } else {
                const bool absolutePos =
                    elem == static_cast<uint32_t>(lane);
                const bool localPos =
                    elem == static_cast<uint32_t>(lane - 16);
                if (!absolutePos && !localPos) return false;
                if (hiMode == 0) hiMode = absolutePos ? 1 : 2;
                else if ((hiMode == 1) != absolutePos) return false;
            }
            if (seen[lane]) return false;
            seen[lane] = true;
            ExprPtr& which = (lane < 16) ? base : baseHi;
            if (!which) {
                which = core->lhs;
            } else if (!sameExpr(which, core->lhs)) {
                return false;
            }
        }
        // 16-lane form: single base required. 32-lane form: both halves
        // must be present; when they are the same object the extraction
        // is the unified lifter form (positions absolute), otherwise the
        // companion form — both print through the two-half helper.
        if (!base) return false;
        if (lanes == 32 && !baseHi) return false;
        if (lanes == 32 && hiMode == 1 && !sameExpr(base, baseHi))
            return false;
        laneCount = lanes;
        hiModeOut = hiMode;
        return true;
    }

    // vpcmp/EVEX compare-mask gather: the lifter assembles the k-mask
    // bit by bit — bit i is Select(cmp_i, 1, 0) shifted into place,
    // where cmp_i compares the i-th byte lanes of two vectors (or a
    // splat constant). Only the dominant corpus shape: exactly 32 byte
    // lanes, uniform eq/ne predicate. The coordinate/base-group logic
    // mirrors the movemask matcher: low lanes read positions 0..127,
    // high lanes either absolute (unified base) or half-local
    // (companion pseudo), consistently within each vector operand.
    // Returns the per-half bases; a splat-constant b side is reported
    // in immBOut (-1 when both sides are vector lanes).
    // Generalized compare-mask gather: Or-chain of lane terms building a
    // 16- or 32-bit mask, bit i = (masked ? kmask_i : 1) ? cmp_i : 0.
    // Lane cmp is Bin pred(ext(Extract(va,i*8,8)), ext(Extract(vb,i*8,8)))
    // with uniform predicate (Eq/Ne/Lt/Le/Gt/Ge + unsigned variants) or a
    // splat-immediate b side. Masked lanes wrap the cmp in
    // Select(Extract(km,i,1), cmpOrSel, imm0). Coordinate modes mirror
    // matchCmpMask8x256: lanes 0-15 extract from the lo half, 16-31 either
    // absolute positions of the unified wide base (hiMode 1) or
    // half-local positions of the companion pseudo (hiMode 2).
    static bool matchCmpGatherG(const ExprPtr& e, int& lanesOut,
                                ExprPtr& aLo, ExprPtr& aHi, ExprPtr& bLo,
                                ExprPtr& bHi, int& predOut, ExprPtr& kmOut,
                                int& immBOut, int& hiModeAOut,
                                int& hiModeBOut) {
        if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::Or)
            return false;
        std::vector<ExprPtr> terms;
        std::vector<ExprPtr> stack;
        stack.push_back(e);
        while (!stack.empty()) {
            ExprPtr cur = stack.back();
            stack.pop_back();
            if (!cur) return false;
            if (cur->kind == Expr::Kind::Bin && cur->binOp == BinOp::Or) {
                stack.push_back(cur->lhs);
                stack.push_back(cur->rhs);
                continue;
            }
            if (cur->kind == Expr::Kind::Imm && cur->imm == 0) continue;
            terms.push_back(cur);
        }
        const int lanes = static_cast<int>(terms.size());
        if (lanes != 16 && lanes != 32) return false;
        BinOp pred = BinOp::Eq;
        bool predSet = false;
        int masked = -1;  // -1 unset, 0 unmasked, 1 masked
        int immB = -2;
        int aExt = -1, bExt = -1;
        int hiModeA = 0, hiModeB = 0;
        std::vector<bool> seen(static_cast<size_t>(lanes), false);
        for (const ExprPtr& term : terms) {
            ExprPtr core = term;
            int lane = -1;
            if (core->kind == Expr::Kind::Bin &&
                core->binOp == BinOp::Shl && core->rhs &&
                core->rhs->kind == Expr::Kind::Imm) {
                lane = static_cast<int>(core->rhs->imm);
                core = core->lhs;
            } else {
                lane = 0;
            }
            if (lane < 0 || lane >= lanes || seen[lane]) return false;
            seen[lane] = true;
            while (core && core->kind == Expr::Kind::ZeroExt && core->lhs)
                core = core->lhs;
            // Mask conditioning: Select(Extract(km,lane,1), cmpArm, imm0)
            if (core && core->kind == Expr::Kind::Select && core->lhs &&
                core->rhs && core->selElse &&
                core->selElse->kind == Expr::Kind::Imm &&
                core->selElse->imm == 0 &&
                core->lhs->kind == Expr::Kind::Extract &&
                core->lhs->lhs && core->lhs->loBit == lane &&
                core->lhs->bits == 1) {
                if (masked == 0) return false;
                masked = 1;
                if (!kmOut) kmOut = core->lhs->lhs;
                else if (!sameExpr(kmOut, core->lhs->lhs)) return false;
                core = core->rhs;
            } else {
                if (masked == 1) return false;
                masked = 0;
            }
            // Unwrap Select(cmp,1,0) when present.
            if (core && core->kind == Expr::Kind::Select && core->lhs &&
                core->rhs && core->rhs->kind == Expr::Kind::Imm &&
                core->rhs->imm == 1 && core->selElse &&
                core->selElse->kind == Expr::Kind::Imm &&
                core->selElse->imm == 0) {
                core = core->lhs;
            }
            if (!core || core->kind != Expr::Kind::Bin || !core->lhs ||
                !core->rhs)
                return false;
            switch (core->binOp) {
                case BinOp::Eq: case BinOp::Ne:
                case BinOp::Lt: case BinOp::Le:
                case BinOp::Gt: case BinOp::Ge:
                case BinOp::LtU: case BinOp::LeU:
                case BinOp::GtU: case BinOp::GeU:
                    break;
                default:
                    return false;
            }
            if (!predSet) {
                pred = core->binOp;
                predSet = true;
            } else if (core->binOp != pred)
                return false;
            for (int side = 0; side < 2; ++side) {
                ExprPtr op2 = side == 0 ? core->lhs : core->rhs;
                int extKind = 0;
                while (op2 && (op2->kind == Expr::Kind::SignExt ||
                               op2->kind == Expr::Kind::ZeroExt) &&
                       op2->lhs) {
                    const int k = op2->kind == Expr::Kind::SignExt ? 1 : 2;
                    if (extKind == 0) extKind = k;
                    else if (extKind != k) break;
                    op2 = op2->lhs;
                }
                int& extTrack = side == 0 ? aExt : bExt;
                if (extTrack < 0) extTrack = extKind;
                else if (extTrack != extKind) return false;
                ExprPtr& lo = side == 0 ? aLo : bLo;
                ExprPtr& hi = side == 0 ? aHi : bHi;
                int& hm = side == 0 ? hiModeA : hiModeB;
                if (op2 && op2->kind == Expr::Kind::Imm) {
                    if (side != 1 || (op2->imm & ~0xffull) != 0)
                        return false;
                    const int byteVal = static_cast<int>(op2->imm & 0xff);
                    if (immB == -2) immB = byteVal;
                    else if (immB != byteVal) return false;
                    continue;
                }
                if (!op2 || op2->kind != Expr::Kind::Extract ||
                    !op2->lhs || op2->bits != 8 || (op2->loBit % 8) != 0)
                    return false;
                const uint32_t elem = op2->loBit / 8;
                if (lanes == 16) {
                    if (elem != static_cast<uint32_t>(lane)) return false;
                } else if (lane < 16) {
                    if (elem != static_cast<uint32_t>(lane)) return false;
                } else {
                    const bool absolutePos =
                        elem == static_cast<uint32_t>(lane);
                    const bool localPos =
                        elem == static_cast<uint32_t>(lane - 16);
                    if (!absolutePos && !localPos) return false;
                    if (hm == 0) hm = absolutePos ? 1 : 2;
                    else if ((hm == 1) != absolutePos) return false;
                }
                ExprPtr& which = (lanes == 16 || lane < 16) ? lo : hi;
                if (!which) {
                    which = op2->lhs;
                } else if (!sameExpr(which, op2->lhs)) {
                    return false;
                }
            }
        }
        for (int i = 0; i < lanes; ++i)
            if (!seen[i]) return false;
        if (!aLo) return false;
        if (lanes == 32) {
            if (!aHi) return false;
            if (hiModeA == 1 && !sameExpr(aLo, aHi)) return false;
        }
        if (immB < 0) {
            if (!bLo) return false;
            if (lanes == 32) {
                if (!bHi) return false;
                if (hiModeB == 1 && !sameExpr(bLo, bHi)) return false;
            }
            if (aExt != bExt) return false;
        } else {
            if (bLo || bHi) return false;
        }
        int op;
        switch (pred) {
            case BinOp::Eq: op = 0; break;
            case BinOp::Ne: op = 1; break;
            case BinOp::LtU: op = 2; break;
            case BinOp::LeU: op = 3; break;
            case BinOp::GtU: op = 4; break;
            case BinOp::GeU: op = 5; break;
            case BinOp::Lt: op = 6; break;
            case BinOp::Le: op = 7; break;
            case BinOp::Gt: op = 8; break;
            case BinOp::Ge: op = 9; break;
            default: return false;
        }
        lanesOut = lanes;
        predOut = op;
        immBOut = immB < 0 ? -1 : immB;
        hiModeAOut = hiModeA;
        hiModeBOut = hiModeB;
        return true;
    }

    static bool matchCmpMask8x256(const ExprPtr& e, ExprPtr& aLo,
                                  ExprPtr& aHi, ExprPtr& bLo,
                                  ExprPtr& bHi, int& opOut,
                                  int& immBOut, int& hiModeAOut,
                                  int& hiModeBOut) {
        if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::Or)
            return false;
        opOut = -1;
        immBOut = -1;
        hiModeAOut = 0;
        hiModeBOut = 0;
        std::vector<ExprPtr> terms;
        std::vector<ExprPtr> stack;
        stack.push_back(e);
        while (!stack.empty()) {
            ExprPtr cur = stack.back();
            stack.pop_back();
            if (!cur) return false;
            if (cur->kind == Expr::Kind::Bin && cur->binOp == BinOp::Or) {
                stack.push_back(cur->lhs);
                stack.push_back(cur->rhs);
                continue;
            }
            if (cur->kind == Expr::Kind::Imm && cur->imm == 0) continue;
            terms.push_back(cur);
        }
        if (terms.size() != 32) return false;
        bool seen[32] = {};
        int hiModeA = 0, hiModeB = 0;
        BinOp cmpOp = BinOp::Eq;
        bool opSet = false;
        int immB = -2;  // -2 unset; >=0 uniform splat byte value
        int aExt = -1, bExt = -1;  // -1 unset, 0 none, 1 sign, 2 zero
        for (const ExprPtr& term : terms) {
            ExprPtr core = term;
            int lane = -1;
            if (core->kind == Expr::Kind::Bin &&
                core->binOp == BinOp::Shl && core->rhs &&
                core->rhs->kind == Expr::Kind::Imm) {
                lane = static_cast<int>(core->rhs->imm);
                core = core->lhs;
            } else {
                lane = 0;
            }
            if (lane < 0 || lane >= 32) return false;
            // Unwrap the compare: either the lifter's Select(c,1,0) or
            // the simplification-folded bare compare.
            while (core && core->kind == Expr::Kind::ZeroExt && core->lhs)
                core = core->lhs;
            if (core && core->kind == Expr::Kind::Select && core->lhs &&
                core->rhs && core->rhs->kind == Expr::Kind::Imm &&
                core->rhs->imm == 1 && core->selElse &&
                core->selElse->kind == Expr::Kind::Imm &&
                core->selElse->imm == 0) {
                core = core->lhs;
            }
            if (!core || core->kind != Expr::Kind::Bin ||
                (core->binOp != BinOp::Eq && core->binOp != BinOp::Ne) ||
                !core->lhs || !core->rhs)
                return false;
            if (!opSet) {
                cmpOp = core->binOp;
                opSet = true;
            } else if (core->binOp != cmpOp) {
                return false;
            }
            for (int side = 0; side < 2; ++side) {
                ExprPtr op2 = side == 0 ? core->lhs : core->rhs;
                int extKind = 0;
                while (op2 && (op2->kind == Expr::Kind::SignExt ||
                               op2->kind == Expr::Kind::ZeroExt) &&
                       op2->lhs) {
                    const int k = op2->kind == Expr::Kind::SignExt ? 1 : 2;
                    if (extKind == 0) extKind = k;
                    else if (extKind != k) break;
                    op2 = op2->lhs;
                }
                int& extTrack = side == 0 ? aExt : bExt;
                if (extTrack < 0) extTrack = extKind;
                else if (extTrack != extKind) return false;
                ExprPtr& lo = side == 0 ? aLo : bLo;
                ExprPtr& hi = side == 0 ? aHi : bHi;
                int& hm = side == 0 ? hiModeA : hiModeB;
                if (op2 && op2->kind == Expr::Kind::Imm) {
                    // Splat-constant compare operand: only the b side is
                    // accepted (canonicalize operand order below); the
                    // value must truncate to one byte uniformly.
                    if (side != 1 || (op2->imm & ~0xffull) != 0)
                        return false;
                    const int byteVal = static_cast<int>(op2->imm & 0xff);
                    if (immB == -2) immB = byteVal;
                    else if (immB != byteVal) return false;
                    continue;
                }
                if (!op2 || op2->kind != Expr::Kind::Extract ||
                    !op2->lhs || op2->bits != 8 || (op2->loBit % 8) != 0)
                    return false;
                const uint32_t elem = op2->loBit / 8;
                if (lane < 16) {
                    if (elem != static_cast<uint32_t>(lane)) return false;
                } else {
                    const bool absolutePos =
                        elem == static_cast<uint32_t>(lane);
                    const bool localPos =
                        elem == static_cast<uint32_t>(lane - 16);
                    if (!absolutePos && !localPos) return false;
                    if (hm == 0) hm = absolutePos ? 1 : 2;
                    else if ((hm == 1) != absolutePos) return false;
                }
                ExprPtr& which = (lane < 16) ? lo : hi;
                if (!which) {
                    which = op2->lhs;
                } else if (!sameExpr(which, op2->lhs)) {
                    return false;
                }
            }
            if (seen[lane]) return false;
            seen[lane] = true;
        }
        for (int i = 0; i < 32; ++i)
            if (!seen[i]) return false;
        // Operand-shape consistency: a must be vector lanes (the b side
        // may be the splat constant). Extension kinds must agree across
        // the two sides; a nonzero immediate against a sign-extended
        // lane side is only exact below the sign boundary.
        if (!aLo) return false;
        if (!aHi) return false;
        if (hiModeA == 1 && !sameExpr(aLo, aHi)) return false;
        if (immB < 0) {
            if (!bLo || !bHi) return false;
            if (hiModeB == 1 && !sameExpr(bLo, bHi)) return false;
            if (aExt != bExt) return false;
        } else {
            if (bLo || bHi) return false;  // mixed imm/vector b lanes
            if (immB != 0 && aExt == 1 && immB >= 128) return false;
        }
        opOut = cmpOp == BinOp::Eq ? 0 : 1;
        immBOut = immB < 0 ? -1 : immB;
        hiModeAOut = hiModeA;
        hiModeBOut = hiModeB;
        return true;
    }

    // If a Concat tree repeatedly concatenates structurally identical
    // halves, reduce it to the repeated lane expression. SSE/AVX unpack
    // sequences produce exactly this shape when splatting a byte/word/
    // dword/qword across a vector. Width metadata is trusted only when both
    // halves agree; otherwise reduction stops conservatively.
    std::pair<ExprPtr, unsigned> repeatedSplatBase(const ExprPtr& e) const {
        ExprPtr cur = e;
        while (cur && cur->kind == Expr::Kind::Concat && cur->lhs && cur->rhs) {
            const unsigned whi = concatHiPrintWidth(cur);
            const unsigned wlo = concatLoPrintWidth(cur);
            if (whi == 0 || whi != wlo || !sameExpr(cur->lhs, cur->rhs)) break;
            cur = cur->lhs;
        }
        if (!cur) return {nullptr, 0};
        return {cur, cur->bits ? cur->bits : cur->width};
    }

    static std::string u128MaskText(unsigned bits) {
        if (bits >= 128) return "~(unsigned __int128)0";
        // Widths 65..127 are common for the accumulated high half of a
        // nested vector Concat. A 64-bit constant mask would silently drop
        // those upper lanes; the shift must happen in unsigned __int128.
        if (bits > 64)
            return "((((unsigned __int128)1) << " + std::to_string(bits) +
                   ") - 1)";
        if (bits == 64) return "((unsigned __int128)0xffffffffffffffffull)";
        return "((unsigned __int128)0x" + hexDigits((1ull << bits) - 1) + "ull)";
    }

    // Best available lane widths for emission. Explicit Concat metadata is
    // authoritative because it survives rewrites; child bits remain only as
    // the legacy fallback for hand-built/dynamic-width nodes.
    // Print-side operand width for concat width inference when the explicit
    // metadata is absent: Extract/extend nodes carry their width in `bits`;
    // the FMv bit-pattern moves are fixed-width by IR definition (32/64).
    unsigned concatOperandPrintWidth(const ExprPtr& e) const {
        if (!e) return 0;
        if (e->bits) return e->bits;
        // Vector-class registers are definitionally 128-bit containers (xmm
        // vector regs, ymm/zmm lane pseudos, u128-typed temps) — provable
        // through exprWidth. Scalar registers stay dynamic on purpose:
        // their concat field width is not the architectural width.
        if (e->kind == Expr::Kind::Reg && exprWidth(e) == 128) return 128;
        if (e->kind == Expr::Kind::Un) {
            switch (e->unOp) {
                case UnOp::FMvXW:
                case UnOp::FMvWX: return 32;
                case UnOp::FMvXD:
                case UnOp::FMvDX: return 64;
                default: return 0;
            }
        }
        // FP arithmetic results are fixed-width by IR definition: the
        // double-precision ops produce exactly 64 bits, single-precision 32.
        // Comparisons/conversions/classify produce integer results and are
        // deliberately excluded.
        if (e->kind == Expr::Kind::Bin) {
            switch (e->binOp) {
                case BinOp::FAddD: case BinOp::FSubD: case BinOp::FMulD:
                case BinOp::FDivD: case BinOp::FMinD: case BinOp::FMaxD:
                    return 64;
                case BinOp::FAddS: case BinOp::FSubS: case BinOp::FMulS:
                case BinOp::FDivS: case BinOp::FMinS: case BinOp::FMaxS:
                    return 32;
                default: return 0;
            }
        }
        return 0;
    }

    unsigned concatHiPrintWidth(const ExprPtr& expr) const {
        if (!expr || expr->kind != Expr::Kind::Concat) return 0;
        if (const unsigned w = concatHiWidth(expr)) return w;
        return concatOperandPrintWidth(expr->lhs);
    }

    unsigned concatLoPrintWidth(const ExprPtr& expr) const {
        if (!expr || expr->kind != Expr::Kind::Concat) return 0;
        if (const unsigned w = concatLoWidth(expr)) return w;
        return concatOperandPrintWidth(expr->rhs);
    }

    bool concatUsesPlaceholder(const ExprPtr& expr) const {
        if (!expr || expr->kind != Expr::Kind::Concat) return false;
        const unsigned whi = concatHiPrintWidth(expr);
        const unsigned wlo = concatLoPrintWidth(expr);
        return whi == 0 || wlo == 0 || whi + wlo > 64 || wlo >= 64;
    }

    // Expanded print cost of a shared expression DAG, saturated at `cap`.
    // Concat/Extract vector forests share sub-DAGs heavily; memoization keeps
    // the estimate linear even though the unshared printed tree is enormous.
    static int widePrintCost(const ExprPtr& root, int cap) {
        if (!root) return 0;
        std::unordered_map<const Expr*, int> memo;
        std::vector<std::pair<ExprPtr, bool>> stack{{root, false}};
        while (!stack.empty()) {
            const auto [e, expanded] = stack.back();
            stack.pop_back();
            if (!e) continue;
            if (!expanded) {
                if (memo.count(e.get())) continue;
                stack.push_back({e, true});
                if (e->lhs) stack.push_back({e->lhs, false});
                if (e->rhs) stack.push_back({e->rhs, false});
                if (e->selElse) stack.push_back({e->selElse, false});
                for (const auto& arg : e->args)
                    if (arg) stack.push_back({arg, false});
                continue;
            }
            int cost = 1;
            const auto add = [&](const ExprPtr& child) {
                if (!child || cost >= cap) return;
                const auto it = memo.find(child.get());
                cost += it == memo.end() ? cap : it->second;
                if (cost > cap) cost = cap;
            };
            add(e->lhs);
            add(e->rhs);
            add(e->selElse);
            for (const auto& arg : e->args) {
                add(arg);
                if (cost >= cap) break;
            }
            memo[e.get()] = cost;
        }
        const auto it = memo.find(root.get());
        return it == memo.end() ? cap : it->second;
    }

    static bool wideVectorTooComplex(const ExprPtr& e) {
        constexpr int kMaxWidePrintNodes = 160;
        return widePrintCost(e, kMaxWidePrintNodes + 1) > kMaxWidePrintNodes;
    }

    void appendConcatOperand(const ExprPtr& expr, std::string& out) const {
        if (concatUsesPlaceholder(expr)) appendConcatPlaceholder(expr, out);
        else if (bitwiseFpTree(expr)) out += bitPatternText(expr);
        else out += print(expr, 0);
    }

    void appendConcatPlaceholder(const ExprPtr& expr, std::string& out) const {
        // Beyond scalar C's width, retaining the fully expanded lane forest is
        // neither faithful nor usable: sharing makes it exponentially large,
        // while the scalar placeholder cannot represent the wide value anyway.
        // Emit an explicit opaque marker rather than thousands of misleading
        // bit operations. Small/narrow trees keep their detailed expansion.
        if (wideVectorTooComplex(expr)) {
            out += "__dc_wide_vector()";
            return;
        }
        out += "__dc_concat(";
        appendConcatOperand(expr->lhs, out);
        out += ", ";
        appendConcatOperand(expr->rhs, out);
        out += ")";
    }

    const TypeMap* types_ = nullptr;
    const ProgramView* elf_ = nullptr;
    const StructMap* structs_ = nullptr;
    const ScalarObjectMap* scalarObjs_ = nullptr;
    const RegNames* names_ = nullptr;
    const FrameSlots* slots_ = nullptr;
    const ArchInfo& arch_;

    // elem=true collects offsets in int32_t elements: every byte offset must
    // be a multiple of 4 and every scale a multiple of 4, otherwise the
    // collection fails and the caller falls back to the byte form.
    // elemSize 0 collects byte offsets; otherwise offsets must be multiples
    // of elemSize and terms are emitted in elements.
    // log2 of a pointer element size in bytes (8->3, 4->2, 2->1, else 0).
    static int elemShiftOf(int elemSize) {
        return elemSize == 8 ? 3 : elemSize == 4 ? 2 : elemSize == 2 ? 1 : 0;
    }

    bool collectByteAddr(const ExprPtr& e, uint32_t& base, bool& baseSet,
                         std::vector<std::string>& terms, int depth,
                         int elemSize) const {
        if (!e || depth > 16) return false;
        const int elemShift = elemShiftOf(elemSize);
        const auto scaleText = [&](const ExprPtr& x, int64_t scale) {
            const int64_t shown = elemSize ? scale / elemSize : scale;
            if (shown == 1) return "+ (" + print(x, 0, false) + ")";
            return "+ (" + print(x, 0, false) + ") * " + std::to_string(shown);
        };
        switch (e->kind) {
            case Expr::Kind::Reg:
                if (e->reg == arch_.conv.zeroReg) return true;
                if (baseSet) return false;
                base = e->reg;
                baseSet = true;
                return true;
            case Expr::Kind::Imm:
                if (e->imm == INT64_MIN) return false;
                if (elemSize) {
                    if (e->imm % elemSize != 0) return false;
                    const int64_t v = e->imm / elemSize;
                    terms.push_back(v >= 0 ? "+ " + std::to_string(v)
                                           : "- " + std::to_string(-v));
                    return true;
                }
                terms.push_back(e->imm >= 0 ? "+ " + immText(e->imm)
                                            : "- " + immText(-e->imm));
                return true;
            case Expr::Kind::Bin: {
                const BinOp op = e->binOp;
                if (op == BinOp::Add)
                    return collectByteAddr(e->lhs, base, baseSet, terms, depth + 1, elemSize) &&
                           collectByteAddr(e->rhs, base, baseSet, terms, depth + 1, elemSize);
                if (op == BinOp::Sub && e->rhs->kind == Expr::Kind::Imm) {
                    if (!collectByteAddr(e->lhs, base, baseSet, terms, depth + 1, elemSize))
                        return false;
                    int64_t v = e->rhs->imm;
                    if (v == INT64_MIN) return false;
                    if (elemSize) {
                        if (v % elemSize != 0) return false;
                        v /= elemSize;
                    }
                    terms.push_back(v >= 0 ? "- " + (elemSize ? std::to_string(v) : immText(v))
                                           : "+ " + (elemSize ? std::to_string(-v) : immText(-v)));
                    return true;
                }
                if (op == BinOp::Mul &&
                    (e->lhs->kind == Expr::Kind::Imm || e->rhs->kind == Expr::Kind::Imm)) {
                    const ExprPtr& x = e->lhs->kind == Expr::Kind::Imm ? e->rhs : e->lhs;
                    const int64_t scale = e->lhs->kind == Expr::Kind::Imm ? e->lhs->imm : e->rhs->imm;
                    // A pointer-typed scale operand would print `p * k` —
                    // invalid C; bail to the plain dereference form.
                    if (exprPrintsPtr(x)) return false;
                    if (elemSize && (scale % elemSize != 0 || scale / elemSize == 0))
                        return false;
                    terms.push_back(scaleText(x, scale));
                    return true;
                }
                if (op == BinOp::Shl && e->rhs->kind == Expr::Kind::Imm &&
                    e->rhs->imm >= elemShift && e->rhs->imm <= 16 &&
                    !exprPrintsPtr(e->lhs)) {
                    terms.push_back(scaleText(e->lhs, int64_t{1} << e->rhs->imm));
                    return true;
                }
                return false;
            }
            default:
                return false;
        }
    }

    // True when expr is a bare register whose recovered type is exactly t.
    bool regIsType(const ExprPtr& expr, const char* t) const {
        return expr && expr->kind == Expr::Kind::Reg &&
               typeName(types_, expr->reg, arch_) == t;
    }

    // Signed/unsigned machine-word C type names for this arch:
    // int32_t/uint32_t on RV32, int64_t/uint64_t on 64-bit targets.
    const char* signedWordT() const { return wordIntType(arch_); }
    const char* unsignedWordT() const { return wordUintType(arch_); }

    // Conservative C-type predicates over the *printed* expression, used to
    // elide casts that would be identity. Only returns true when the printed
    // form is provably the signed/unsigned word type under the usual
    // arithmetic conversions — anything uncertain stays false so the cast
    // is kept.
    //
    // On 32-bit targets the predicates keep their historical meaning:
    // "signed" accepts every signed-promoting form (int8/16, uint8/16,
    // int32) and "unsigned" accepts exactly uint32_t. On 64-bit targets
    // they tighten to the word type alone: C integer promotion tops out
    // at 32-bit `int`, so a int32_t/narrow operand would perform 32-bit
    // arithmetic where the machine performed 64-bit (e.g. `x >> 40` is
    // defined on RV64 but UB on a 32-bit C type). Keeping the (int64_t)
    // cast on those operands is always correct — only word-typed forms
    // elide it.

    // Raw 64-bit bit pattern of an FP-valued expression: the union pun
    // UnOp::FMvXD prints (double value -> uint64_t pattern). Used both
    // for FMvXD itself and when a bit-slice operand (Extract/Concat) is
    // FP-valued — a numeric cast would convert the double VALUE, not
    // reinterpret its bits.
    std::string fpBitsText(const std::string& arg) const {
        // dc_d64u is the memcpy-pun inverse of dc_u64d, emitted next to it
        // whenever FP code exists. The short helper form replaces the
        // inline union construction (65 chars per use): vector-heavy code
        // bit-accesses FP registers hundreds of times per function and
        // the inline pun dominated output volume.
        return "dc_d64u(" + arg + ")";
    }

    // Operand text for bit-slice ops: FP-valued operands contribute
    // their raw bit pattern; integer operands print normally.
    std::string sliceOperandText(const ExprPtr& e) const {
        const std::string t = print(e, 0);
        if (exprFpValued(e)) return fpBitsText(t);
        // Integer lane trees (not just bitwise and/or/xor) can contain
        // vector-register leaves. Render the whole tree in bit space so
        // forms such as `v1 << 3` do not become invalid double shifts.
        if (bitwiseFpTree(e)) return bitPatternText(e);
        return t;
    }

    // Text for one Concat operand in its semantic lane width. Explicit
    // concat widths truncate/zero-extend the operand in the evaluators;
    // merely printing an over-wide operand and masking the printed text is
    // insufficient because the operand itself may have degraded to the
    // unshifted concat marker. Slice wide operands structurally whenever
    // possible, and keep the historical fallback otherwise.
    std::string concatOperandSliceText(const ExprPtr& e, unsigned bits) const {
        if (bits != 0 && exprWidth(e) > bits) {
            if (const std::string ws = printWideSlice(e, 0, bits);
                !ws.empty())
                return ws;
        }
        return sliceOperandText(e);
    }

    // True when the printed expression is float/double-typed. Mirrors the
    // passes.cpp exprFpResult classification (that copy is TU-private);
    // int-producing FP ops (fcvt-to-int, fmv.x, fclass, compares) return
    // false because they print integer values.
    bool exprFpValued(const ExprPtr& e, int depth = 0) const {
        if (!e || depth > 16) return false;
        switch (e->kind) {
            case Expr::Kind::Reg:
                return arch_.regs.isFp(e->reg);
            case Expr::Kind::FImm:
            case Expr::Kind::Fma:
                return true;
            case Expr::Kind::Load:
                return e->fpSize != 0;
            case Expr::Kind::Bin:
                return isFpBinOp(e->binOp) && !isFpCompare(e->binOp);
            case Expr::Kind::Un:
                if (!isFpUnOp(e->unOp)) return false;
                switch (e->unOp) {
                    case UnOp::FClassS:
                    case UnOp::FClassD:
                    case UnOp::FMvXW:
                    case UnOp::FCvtWS:
                    case UnOp::FCvtWUS:
                    case UnOp::FCvtWD:
                    case UnOp::FCvtWUD:
                        return false;
                    default:
                        return true;
                }
            case Expr::Kind::Select:
                return exprFpValued(e->rhs, depth + 1) &&
                       exprFpValued(e->selElse, depth + 1);
            default:
                return false;
        }
    }

    // Width in bits of the value-carrying low bits of `e`, when `e` is
    // structurally guaranteed to be zero in every bit at or above that
    // width: explicit low-masks (`x & (2^k - 1)`), zero extensions, and
    // width-carrying Extracts all cap the value. Returns 0 when no such
    // guarantee is visible. Used by the SignExt printer to recover the
    // machine width that inaccurate node-width metadata inflates away.
    static int lowBitsWidthOf(const ExprPtr& e, int depth = 0) {
        if (!e || depth > 8) return 0;
        if (e->kind == Expr::Kind::Extract) return e->bits;
        if (e->kind == Expr::Kind::ZeroExt)
            return lowBitsWidthOf(e->lhs, depth + 1);
        if (e->kind == Expr::Kind::Bin && e->binOp == BinOp::And) {
            int w = 0;
            for (const ExprPtr& side : {e->lhs, e->rhs}) {
                if (side && side->kind == Expr::Kind::Imm && side->imm > 0) {
                    const uint64_t m = static_cast<uint64_t>(side->imm);
                    if ((m & (m + 1)) == 0) {  // contiguous low bits set
                        int k = 0;
                        for (uint64_t v = m; v; v >>= 1) ++k;
                        if (w == 0 || k < w) w = k;
                    }
                } else {
                    const int k = lowBitsWidthOf(side, depth + 1);
                    if (k != 0 && (w == 0 || k < w)) w = k;
                }
            }
            return w;
        }
        return 0;
    }

    // Operand-domain width for a bit-count operation. Explicit IR metadata
    // wins; legacy nodes count over the target machine word (the historical
    // evaluator behavior outside x64's dynamic-width interpreter).
    unsigned countDomainWidth(const ExprPtr& e) const {
        const unsigned explicitW = countOpWidth(e);
        if (explicitW != 0) return explicitW > 64 ? 64 : explicitW;
        return wordBits(arch_) == 64 ? 64 : 32;
    }

    // Canonical unsigned operand text truncated to the count domain. The
    // guard must test this truncated value, not the raw operand: a width-16
    // TZCNT with zero low bits is zero even when upper register bits are
    // nonzero.
    static std::string countOperandText(const std::string& arg, unsigned w) {
        if (w >= 64) return "(unsigned long long)(" + arg + ")";
        if (w > 32)
            return "((unsigned long long)(" + arg + ") & 0x" +
                   hexDigits((1ull << w) - 1) + "ull)";
        if (w == 32) return "(unsigned int)(" + arg + ")";
        return "((unsigned int)(" + arg + ") & 0x" +
               hexDigits((1ull << w) - 1) + "u)";
    }

    // Width-exact C rendering of Clz/Ctz/CPop. GCC's narrow builtins are
    // undefined at zero and count in unsigned-int/long-long domains, so
    // narrow machine widths use an explicit zero guard and CLZ shifts the
    // truncated value up to the builtin's top bit.
    static std::string countOpText(UnOp op, const std::string& arg,
                                   unsigned w) {
        if (w == 0 || w > 64) w = 64;
        const std::string v = countOperandText(arg, w);
        const std::string ws = std::to_string(w);
        if (op == UnOp::CPop) {
            return std::string(w <= 32 ? "__builtin_popcount("
                                       : "__builtin_popcountll(") +
                   v + ")";
        }
        const bool lz = op == UnOp::Clz;
        std::string call;
        if (w <= 32) {
            std::string bits = v;
            if (lz && w < 32)
                bits += " << " + std::to_string(32 - w);
            call = std::string(lz ? "__builtin_clz(" : "__builtin_ctz(") +
                   bits + ")";
        } else {
            std::string bits = v;
            if (lz && w < 64)
                bits += " << " + std::to_string(64 - w);
            call = std::string(lz ? "__builtin_clzll(" : "__builtin_ctzll(") +
                   bits + ")";
        }
        return "((" + v + ") ? " + call + " : " + ws + ")";
    }

    // Integer lane operations whose operands are raw bit patterns. Vector
    // lifters use these both for bitwise lanes and for arithmetic/shift
    // lanes; when any leaf is an FP/vector register, every operand must be
    // spelled in integer bit space rather than as a C double.
    static bool integerLaneBinOp(BinOp op) {
        switch (op) {
            case BinOp::Add: case BinOp::Sub: case BinOp::Mul:
            case BinOp::And: case BinOp::Or: case BinOp::Xor:
            case BinOp::Shl: case BinOp::Shr: case BinOp::Sar:
                return true;
            default:
                return false;
        }
    }

    // True when an integer-bit expression tree contains an FP-typed vector
    // register/value leaf. Extract/Concat nodes already print integer bit
    // patterns, so only direct FP-valued leaves count here.
    bool bitwiseFpTree(const ExprPtr& e, int depth = 0) const {
        if (!e || depth > 24) return false;
        if (exprFpValued(e)) return true;
        if (e->kind == Expr::Kind::Bin && integerLaneBinOp(e->binOp))
            return bitwiseFpTree(e->lhs, depth + 1) ||
                   bitwiseFpTree(e->rhs, depth + 1);
        if (e->kind == Expr::Kind::Un && e->unOp == UnOp::BitNot)
            return bitwiseFpTree(e->lhs, depth + 1);
        return false;
    }

    // Render an integer-lane subexpression in uint64_t bit space. Nested
    // lane nodes are handled recursively so an inner dc_u64d bitcast does
    // not become a floating operand of an outer integer operator.
    std::string bitPatternText(const ExprPtr& e, int depth = 0) const {
        if (!e) return "0";
        if (depth <= 24 && e->kind == Expr::Kind::Bin &&
            integerLaneBinOp(e->binOp) && bitwiseFpTree(e, depth + 1)) {
            return "(" + bitPatternText(e->lhs, depth + 1) + " " +
                   binOpSymbol(e->binOp) + " " +
                   bitPatternText(e->rhs, depth + 1) + ")";
        }
        if (depth <= 24 && e->kind == Expr::Kind::Un &&
            e->unOp == UnOp::BitNot && bitwiseFpTree(e, depth + 1))
            return "(~" + bitPatternText(e->lhs, depth + 1) + ")";
        const std::string t = print(e, 0);
        if (exprFpValued(e)) return fpBitsText(t);
        return "((uint64_t)(uintptr_t)(" + t + "))";
    }

    bool exprIsSignedWord(const ExprPtr& e, int depth = 0) const {
        if (!e || depth > 16) return false;
        if (exprFpValued(e)) return false;  // prints float/double, not int
        const bool wide = arch_.addrBits >= 64;
        switch (e->kind) {
            case Expr::Kind::Reg:
                if (e->reg == arch_.conv.zeroReg)
                    return !wide;  // prints "0" — an int literal, not int64_t
                if (wide)
                    return typeName(types_, e->reg, arch_) == signedWordT();
                // int8/16 and uint8/16 all promote to int; uint32 and
                // pointers do not.
                return typeName(types_, e->reg, arch_) != "uint32_t" &&
                       !isPtrType(typeName(types_, e->reg, arch_));
            case Expr::Kind::Imm:
                if (wide) return false;  // literals are int/unsigned, not int64_t
                // Decimal |v| <= 4095 and hex magnitudes <= INT32_MAX print as
                // int; INT32_MIN's magnitude is 0x80000000 (unsigned) and
                // larger values print unsigned.
                return e->imm > std::numeric_limits<int32_t>::min() &&
                       e->imm <= std::numeric_limits<int32_t>::max();
            case Expr::Kind::Load:
                if (wide)
                    // Only a full-word sign-extending load prints int64_t;
                    // narrower loads print 32-bit-or-smaller types.
                    return e->width * 8 == arch_.addrBits && e->signExt;
                // Narrow loads promote to int; only a word zero-extend load
                // stays unsigned.
                return !(e->width == 4 && !e->signExt);
            case Expr::Kind::Un:
                if (e->unOp == UnOp::LogNot)
                    return !wide;  // prints int 0/1
                if (wide && (e->unOp == UnOp::Clz || e->unOp == UnOp::Ctz ||
                             e->unOp == UnOp::CPop || e->unOp == UnOp::Rev8))
                    return false;  // Zbb helpers print 32-bit results
                return exprIsSignedWord(e->lhs, depth + 1);
            case Expr::Kind::Bin: {
                const BinOp op = e->binOp;
                if (isComparison(op) || op == BinOp::MulH ||
                    op == BinOp::MulHU || op == BinOp::MulHSU) {
                    // comparisons print int; MulH* prints (int32_t)
                    return !wide;
                }
                if (op == BinOp::DivU || op == BinOp::RemU || op == BinOp::Shr ||
                    op == BinOp::Clmul || op == BinOp::ClmulH ||
                    op == BinOp::ClmulR)
                    return false;  // unsigned-word/dc_clmul* (uint32_t) forms
                if (wide && (op == BinOp::Div || op == BinOp::Rem ||
                             op == BinOp::Sar))
                    // These print (int64_t)-cast operands -> int64_t result.
                    return true;
                return exprIsSignedWord(e->lhs, depth + 1) &&
                       exprIsSignedWord(e->rhs, depth + 1);
            }
            case Expr::Kind::Select:
                // `c ? a : b` takes the composite type of the arms; both
                // arms being word-signed makes the result word-signed.
                return exprIsSignedWord(e->rhs, depth + 1) &&
                       exprIsSignedWord(e->selElse, depth + 1);
            default:
                return false;
        }
    }

    bool exprIsUnsignedWord(const ExprPtr& e, int depth = 0) const {
        if (!e || depth > 16) return false;
        if (exprFpValued(e)) return false;  // prints float/double, not uint
        const bool wide = arch_.addrBits >= 64;
        switch (e->kind) {
            case Expr::Kind::Reg:
                if (wide)
                    return typeName(types_, e->reg, arch_) == unsignedWordT();
                return typeName(types_, e->reg, arch_) == "uint32_t";
            case Expr::Kind::Imm:
                if (wide) return false;  // literals are not uint64_t-typed
                // Only magnitudes above INT32_MAX print as unsigned literals.
                return e->imm > std::numeric_limits<int32_t>::max() &&
                       e->imm <= std::numeric_limits<uint32_t>::max();
            case Expr::Kind::Load:
                if (wide)
                    return e->width * 8 == arch_.addrBits && !e->signExt;
                return e->width == 4 && !e->signExt;
            case Expr::Kind::Un:
                if (e->unOp == UnOp::LogNot) return false;
                return exprIsUnsignedWord(e->lhs, depth + 1);
            case Expr::Kind::Bin: {
                const BinOp op = e->binOp;
                if (op == BinOp::DivU || op == BinOp::RemU || op == BinOp::Shr)
                    return true;  // (uintN_t)-cast operands -> uintN_t result
                // dc_clmul* helpers return uint32_t — the unsigned word
                // type only on 32-bit targets.
                if (op == BinOp::Clmul || op == BinOp::ClmulH ||
                    op == BinOp::ClmulR)
                    return !wide;
                if (isComparison(op) || op == BinOp::MulH ||
                    op == BinOp::MulHU || op == BinOp::MulHSU)
                    return false;
                // Div/Rem/Sar print with forced signed casts — the result
                // is the signed word type, not unsigned, so they must NOT
                // claim unsigned here or the word-unsigned cast elides a
                // load-bearing cast and an enclosing srl/ltu/divu silently
                // turns signed.
                if (op == BinOp::Div || op == BinOp::Rem || op == BinOp::Sar)
                    return false;
                return exprIsUnsignedWord(e->lhs, depth + 1) &&
                       exprIsUnsignedWord(e->rhs, depth + 1);
            }
            case Expr::Kind::Select:
                // Both arms unsigned-word makes the composite unsigned;
                // mixed arms stay uncertain (cast kept).
                return exprIsUnsignedWord(e->rhs, depth + 1) &&
                       exprIsUnsignedWord(e->selElse, depth + 1);
            default:
                return false;
        }
    }

    // Sign/width casts are only spelled when the operand's recovered type
    // does not already guarantee them — `(uint32_t)(a0)` on a `uint32_t`
    // param is noise, while the same cast on an `int32_t` is load-bearing.
    // On 64-bit targets the cast names the 64-bit word type instead.
    // parentPrec is the precedence of the surrounding operator context: an
    // elided cast must still parenthesize composite operands that would
    // misparse (the kept-cast form self-parenthesizes via `(type)(...)`).
    std::string castUnsignedWord(const ExprPtr& expr, int parentPrec = 100) const {
        if (regIsType(expr, unsignedWordT()) || exprIsUnsignedWord(expr))
            return print(expr, parentPrec);
        return "(" + std::string(unsignedWordT()) + ")(" + print(expr, 0) + ")";
    }
    std::string castSignedWord(const ExprPtr& expr, int parentPrec = 100) const {
        if (regIsType(expr, signedWordT()) || exprIsSignedWord(expr))
            return print(expr, parentPrec);
        return "(" + std::string(signedWordT()) + ")(" + print(expr, 0) + ")";
    }

    // MulH-family operand: widen to 64 bits with the required signedness.
    // The inner 32-bit cast is only spelled when the operand's recovered
    // type does not already guarantee it — `(int64_t)a0` suffices for an
    // `int32_t` param, while a `uint32_t` operand still needs `(int32_t)`
    // to reinterpret its bits before sign extension.
    std::string mulOperand(const ExprPtr& expr, bool signExtend) const {
        const char* innerT = signExtend ? "int32_t" : "uint32_t";
        const char* outerT = signExtend ? "int64_t" : "uint64_t";
        const std::string inner = print(expr, 0);
        if (regIsType(expr, innerT)) return "(" + std::string(outerT) + ")" + inner;
        return "(" + std::string(outerT) + ")(" + innerT + ")(" + inner + ")";
    }
};

// Assignment/initializer into a C float/double local from a non-FP machine
// value is a bit container move, not a numeric conversion. Reinterpret the
// source word bits through the emitted dc_u32f/dc_u64d helpers.
inline std::string fpBitcastAssignRhs(const ExprPtr& value,
                                      const std::string& rhs,
                                      const ExprPrinter& printer,
                                      const std::string& dstTy) {
    if ((dstTy != "double" && dstTy != "float") || !value ||
        printer.printsFpValue(value))
        return rhs;
    if (dstTy == "float")
        return "dc_u32f((uint32_t)(uintptr_t)(" + rhs + "))";
    return "dc_u64d((uint64_t)(uintptr_t)(" + rhs + "))";
}

std::string ptrObjRhs(const std::string& rhs, const std::string& ptrTy);
class ExprPrinter;
std::string reconcilePtrScalarRhs(const ExprPtr& value, const std::string& rhs,
                                  ExprPrinter& printer, const TypeMap* types,
                                  uint32_t dst, const ArchInfo& arch);
std::string returnStmt(const Terminator& term, bool returnsValue,
                       const TypeMap* types, const ProgramView* elf,
                       const StructMap* structs = nullptr,
                       const ScalarObjectMap* scalarObjs = nullptr,
                       const RegNames* names = nullptr,
                       const FrameSlots* slots = nullptr,
                       bool fpReturn = false,
                       const ArchInfo& arch = rv32Arch(),
                       const std::string& expectedRetType = std::string());
bool callReturnsValue(const ProgramView& elf, CalleeTypes* calleeTypes,
                      const ExprPtr& callee);
bool returnsViaCall(const BasicBlock& block, const ProgramView& elf,
                    CalleeTypes* calleeTypes);
bool exprHasLoad(const ExprPtr& e);
std::string paramList(const Signature& sig, const TypeMap* types = nullptr,
                      const RegNames* names = nullptr,
                      const ArchInfo& arch = rv32Arch());
const SigOverride* findOverride(const TypeOverrides* overrides, Addr addr);
std::string signatureText(const Signature& sig, const TypeMap* types,
                          const SigOverride* o, const std::string& name,
                          const Function* fn = nullptr,
                          const RegNames* names = nullptr,
                          const ProgramView* elf = nullptr,
                          CalleeTypes* calleeTypes = nullptr,
                          const ArchInfo& arch = rv32Arch(),
                          const DwarfTypes* dwarfTypes = nullptr);
std::string canonicalFunctionName(const ProgramView& elf, const ElfSymbol& sym);
// Sanitized function-symbol names of one image, so canonicalFunctionName
// answers its collision question without rescanning every symbol per call.
// Valid only while the view's symbol tables are unchanged; install it with
// FunctionNameIndexScope on each thread that prints names for that view.
struct FunctionNameIndex {
    struct Entry {
        Addr value = 0;
        bool multiple = false;  // name used at more than one address
    };
    const ProgramView* elf = nullptr;
    std::unordered_map<std::string, Entry> names;
};
FunctionNameIndex buildFunctionNameIndex(const ProgramView& elf);
class FunctionNameIndexScope {
public:
    explicit FunctionNameIndexScope(const FunctionNameIndex* index);
    ~FunctionNameIndexScope();
    FunctionNameIndexScope(const FunctionNameIndexScope&) = delete;
    FunctionNameIndexScope& operator=(const FunctionNameIndexScope&) = delete;
private:
    const FunctionNameIndex* prev_;
};
std::string canonicalObjectName(const ProgramView& elf, const ElfSymbol& sym);
std::string functionNameAt(const ProgramView& elf, Addr addr);
std::string ptrObjRhs(const std::string& rhs, const std::string& ptrTy);
bool constAddrOf(const ExprPtr& e, Addr& out, int depth = 0,
                 const ArchInfo& arch = rv32Arch());
const ElfExternal* externCalleeSym(const ProgramView& elf, const ExprPtr& callee,
                                   const ArchInfo& arch = rv32Arch());
std::string callText(const ProgramView& elf, const ExprPtr& callee, int argCount,
                     int fpArgCount,
                     const TypeMap* types = nullptr, CalleeTypes* calleeTypes = nullptr,
                     const std::vector<ExprPtr>* args = nullptr,
                     const StructMap* structs = nullptr,
                     const ScalarObjectMap* scalarObjs = nullptr,
                     const RegNames* names = nullptr,
                     const FrameSlots* slots = nullptr,
                     const ArchInfo& arch = rv32Arch());
std::string retCallText(const ProgramView& elf, CalleeTypes* calleeTypes,
                        Addr target, int argCount, int fpArgCount,
                        const TypeMap* types,
                        const std::vector<ExprPtr>* args,
                        const StructMap* structs,
                        const ScalarObjectMap* scalarObjs,
                        const RegNames* names, const FrameSlots* slots,
                        bool fpReturn = false,
                        const ArchInfo& arch = rv32Arch(),
                        const std::string& expectedRetType = std::string());
std::string condCallText(const ProgramView& elf, CalleeTypes* calleeTypes,
                         Addr target, int argCount, int fpArgCount,
                         const TypeMap* types,
                         const StructMap* structs,
                         const ScalarObjectMap* scalarObjs,
                         const RegNames* names, const FrameSlots* slots,
                         bool fpReturn = false,
                         const ArchInfo& arch = rv32Arch(),
                         const std::string& expectedRetType = std::string());
bool voidTailCallNeedsA0(const Function& fn, const ProgramView& elf,
                         CalleeTypes* calleeTypes);
std::string ptrObjAssignRhs(const ExprPtr& value, const std::string& rhs,
                            const TypeMap* types, uint32_t dst,
                            const ArchInfo& arch = rv32Arch());
std::string ptrArithIntDstRhs(const ExprPtr& value, const std::string& rhs,
                              ExprPrinter& printer, const TypeMap* types,
                              uint32_t dst,
                              const ArchInfo& arch = rv32Arch());

// RV32A atomic operation names: architectural mnemonic for comments and
// the emitted dc_* helper name. Pseudocode only — the helpers implement
// the single-hart reservation model documented in emitProgram.
const char* atomicOpName(AtomicOp op, uint32_t width = 4);
const char* atomicHelperName(AtomicOp op, uint32_t width = 4);
std::string stmtText(const Stmt& stmt, const ProgramView& elf, const TypeMap* types = nullptr,
                     CalleeTypes* calleeTypes = nullptr, const StructMap* structs = nullptr,
                     const ScalarObjectMap* scalarObjs = nullptr,
                     const RegNames* names = nullptr,
                     const FrameSlots* slots = nullptr,
                     const ArchInfo& arch = rv32Arch());

// Arity of a direct callee, recovered from its own lifted IR. Only the
// heuristic argument pass runs on the callee (no known-arity override), so
// recursive and mutually recursive calls terminate. Returns {int arity,
// FP arity}: integer and FP argument registers form independent ABI
// sequences, so a callee's params split into a-count and fa-count.
// Per-scan recursive arity memo entry. `contextDependent` means the value
// may depend on scan entry order, an unanalyzable callee's caller-local
// fallback, or a cyclic in-progress recursion hit; such values remain valid
// in the originating scan but must never be reused across scans.
struct ArityMemoEntry {
    std::pair<int, int> arity{0, 0};
    bool contextDependent = false;
    // True only when the value came from a real template analysis rather
    // than a fallback (unanalyzable callee, failed build, or cyclic
    // in-progress hit). precomputeProgramArities publishes analyzed entries
    // exclusively: fallback values encode caller-local watermarks and must
    // never become cross-scan facts.
    bool analyzed = false;
};
using ArityMemo = std::unordered_map<Addr, ArityMemoEntry>;

// Returns true when any direct callee arity consumed during the scan was
// context-dependent. This is deliberately conservative: imprecision only
// loses cross-scan memoization, never changes the scan's own result.
bool refineCallArgCounts(Function& fn, const ProgramView& elf,
                         ArityMemo& cache,
                         CallArityCache& shared,
                         const ArchInfo& arch = rv32Arch());
ArityMemoEntry knownArities(
    const ProgramView& elf, const ExprPtr& callee, int fbInt, int fbFp,
    ArityMemo& cache,
    CallArityCache& shared,
    const ArchInfo& arch = rv32Arch());

// Serial fixed-order whole-program arity precomputation. Without it, cyclic
// (context-dependent) callees are re-analyzed on every per-function scan —
// a static binary recomputes each function dozens of times. Scanning every
// program function once in address order with one shared memo yields values
// that are deterministic by construction (fixed order, single-threaded),
// so every completed entry becomes a publishable cross-scan fact and the
// parallel refinement passes degrade to cheap table lookups. Cyclic-region
// values can differ from the incidental entry order a parallel scan would
// have used, but those values were never principled — only deterministic.
void precomputeProgramArities(const std::vector<Addr>& addrs,
                              const ProgramView& elf,
                              CallArityCache& shared,
                              const ArchInfo& arch);
bool refineCallArgCounts(Function& fn, const ProgramView& elf,
                         ArityMemo& cache,
                         CallArityCache& shared,
                         const ArchInfo& arch);
void prepareCallsWithCache(Function& fn, const ProgramView& elf,
                           CallArityCache& cache,
                           const ArchInfo& arch = rv32Arch());

// ---------------------------------------------------------------------------
// Control-flow structuring (M6): if/else and while loops with break/continue.
// Recursive region emission over dominators/postdominators and natural loops;
// any construct that does not form a clean single-entry region falls back to
// the label/goto form, so output is always emitted and semantics preserved.
// ---------------------------------------------------------------------------

ExprPtr negateCond(const ExprPtr& e);
ExprPtr tidyCond(const ExprPtr& e);
ExprPtr negateCond(const ExprPtr& e);
}  // namespace detail

// Compare-chain switch recovery: defined in src/emit.cpp, called by
// emitFunction in src/emit/emit_emit.cpp. Not part of the public API.
void recoverCompareSwitches(Function& fn, const ArchInfo& arch = rv32Arch());

// IR path-emulation jump recovery: consumes resolveIndirectTargets Jump
// sites (indexed slot->target pairs) into isSwitch terminators. Defined
// in src/emit.cpp, called by emitFunction. Not part of the public API.
void recoverIrPathSwitches(Function& fn, const ProgramView& elf,
                           const ArchInfo& arch = rv32Arch());

// Indirect-call target annotation: runs resolveIndirectTargets once more
// on the final IR and records each proven Call site's target set on
// Stmt::callTargets so stmtText can render `/* targets: ... */`. Must run
// after every IR transform (the engine's Stmt* keys and the stored sets
// must describe the emitted IR). Defined in src/emit/emit_recover.cpp,
// called by emitFunction. Not part of the public API.
void annotateIndirectCallTargets(Function& fn, const ProgramView& elf,
                                 const ArchInfo& arch = rv32Arch());

// Vtable devirtualization annotation: for every Call whose callee
// register resolves to a word load at a constant offset from a
// vtable-slot pointer, records the decoded slot's target, "<Class>::
// vfunc<slot>"/demangled-method spelling, and the proven flag on
// Stmt::vcallTargets for stmtText's `/* vcall: ... */` /
// `/* vcall?: ... */` display. Two proofs: (a) constant-object vptr —
// Imm vptr constant or image-read vptr word (read-only bytes = proven,
// writable bytes = candidate); (b) this-param vptr — `*(*this + off)`
// where this function is itself a decoded vtable method target, always
// candidate tier (dynamic type may override the slot); secondary
// vptrs at `this + K` match sibling vtables whose offset-to-top equals
// -K, also candidate; and a proven vptr Store reaching the vptr load
// upgrades the site to proven (vptr-store promotion — the stored word
// may be an Imm constant or a word loaded from read-only image data).
// Thunk slot
// targets resolve through to the real method: single- or
// multi-block bodies of pure `reg +/- const` argument self-adjustments
// (this-pointer and other arg registers) ending in a direct tail jump
// or a jalr whose target is an Imm constant, a constant-address loaded
// function/vtable-slot word, or a this-relative virtual dispatch
// resolvable against the owner vtable's group. Register
// resolution is same-block reaching defs plus certified cross-block
// single definitions on a clean CFG (PathEmu::certifyReg analogue).
// Must run after every IR transform, next to
// annotateIndirectCallTargets. `vtables` is dc::collectVtables output
// over the image's scanRtti inventory; empty means the pass is a no-op.
// Defined in src/emit/emit_recover.cpp, called by
// emitFunction/emitProgram. Not part of the public API.
struct VtableInfo;
void annotateVtableCalls(Function& fn, const ProgramView& elf,
                         const std::vector<VtableInfo>& vtables,
                         const ArchInfo& arch = rv32Arch());

}  // namespace dc
