#pragma once

#include "dc/elf.hpp"
#include "dc/ir.hpp"

#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {

// User-supplied signature override (--type FUNC=SIG), keyed by function
// address. Fields left unset keep the inferred signature.
struct SigOverride {
    bool returnsValue = true;    // false prints `void name(...)`
    bool hasRetType = false;     // retType applies when set
    std::string retType;
    bool hasParams = false;      // params replaces the whole parameter list
    std::vector<std::string> params;  // type names; params print as a0, a1, ...
    bool variadic = false;       // append `...` to the parameter list
};

using TypeOverrides = std::unordered_map<Addr, SigOverride>;

// DWARF-derived aggregate layout for one parameter register: the real
// struct name plus member names/offsets/widths. The emitter merges these
// into its recovered StructMap so accesses print `p->x` instead of
// `((struct S_a0 *)p)->f_0`. Keyed fnAddr -> ABI register -> override.
struct StructMemberOverride {
    std::string name;
    int64_t offset = 0;
    int width = 0;
    std::string type;  // canonical emitter type for declarations
    // DWARF bitfield member: absolute LSB-first bit offset within the
    // containing struct (-1 = ordinary byte member) and width in bits.
    int64_t bitOffset = -1;
    int bitSize = 0;
};
struct StructOverride {
    std::string name;
    std::vector<StructMemberOverride> members;
};
using StructOverrides =
    std::unordered_map<Addr, std::unordered_map<uint32_t, StructOverride>>;

// DWARF-derived parameter names: fnAddr -> ABI register -> printed name.
// When present, every read/write of that register prints the source name
// (`s`, `n`, ...) instead of the ABI name (`a0`, `a1`, ...).
using RegNames = std::unordered_map<uint32_t, std::string>;
using FnRegNames = std::unordered_map<Addr, RegNames>;

// DWARF-derived stack-slot names: fnAddr -> slots. A slot's `fbreg` is
// the DW_OP_fbreg offset relative to the frame base (s0 for RV32 GCC);
// loads/stores through `s0 - N` print the source variable name instead
// of raw pointer arithmetic. `isParam` marks formal_parameter home
// slots — they reuse the parameter's printed name and need no separate
// declaration.
struct FrameSlot {
    int64_t fbreg = 0;
    std::string name;
    std::string type;
    int width = 0;
    bool isParam = false;
    // By-value aggregate local: member accesses at fbreg+offset print
    // `name.member`; the slot itself declares `struct <name> <var>;`.
    std::string structName;
    std::vector<StructMemberOverride> structMembers;
    int structSize = 0;
};
using FrameSlots = std::vector<FrameSlot>;
using FnFrameSlots = std::unordered_map<Addr, FrameSlots>;

// A named data object whose every absolute-addressed access is a single
// load/store of exactly the object's size at its base — emitted as a scalar
// (`int32_t g_acc;`) instead of a byte array, so references print `g_acc`
// rather than `*(int32_t *)(&g_acc)`. Keyed by object address.
struct ScalarObject {
    std::string type;
    std::string name;
    uint32_t width = 0;
    // Typed-array form: every absolute access uses one element width at
    // offsets that are multiples of it, so the object is declared
    // `type name[count]` and aligned offsets print `name + k`.
    bool isArray = false;
    uint32_t elemWidth = 0;
    uint32_t count = 0;
};
using ScalarObjectMap = std::unordered_map<Addr, ScalarObject>;

// Per-address access record for STT_OBJECT typing: every absolute access
// width, plus the signExt flag of each Load access (empty when the address
// is only stored to — stores carry no sign information).
struct ObjectAccessInfo {
    std::set<uint32_t> widths;
    std::set<bool> loadSignExt;
};
// Absolute-address access records keyed by access address. Merged from
// pre-fold captures (foldConstDataLoads erases the immediates) and the
// post-simplify IR scan so read-only-data objects still recover their type.
using ObjectAccessWidths = std::unordered_map<Addr, ObjectAccessInfo>;

// DWARF-derived source locations: fnAddr -> {file, line} from
// DW_AT_decl_file/decl_line resolved through the .debug_line file table.
// Printed in the per-function header comment when present.
struct SourceLoc {
    std::string file;
    int line = 0;
};
using FnSourceLocs = std::unordered_map<Addr, SourceLoc>;

// DWARF line-program rows for goto-target labels: fnAddr -> sorted
// (address, file, line) marks. A label at block address A prints the line
// of the last row at or before A.
struct LineMark {
    Addr addr = 0;
    std::string file;
    int line = 0;
};
using FnLineMarks = std::unordered_map<Addr, std::vector<LineMark>>;

// DWARF DW_TAG_inlined_subroutine instance clipped to one function:
// machine-address span(s) where an inlined callee's code was emitted,
// the resolved callee name/signature, and the call-site source location.
// Used to annotate emitted regions (`/* inlined: name */` comments) —
// best-effort, since the IR carries no per-statement addresses.
struct InlineMark {
    Addr lowPc = 0;
    Addr highPc = 0;  // exclusive end of the primary span; 0 = unbounded
    // Extra discontiguous spans (DW_AT_ranges), [begin, end) pairs.
    std::vector<std::pair<Addr, Addr>> ranges;
    std::string name;        // resolved callee name ("" = unknown)
    std::string retType;     // canonical return type ("" = unknown/void)
    std::string callFile;    // call-site file ("" = unknown)
    int callLine = 0;        // call-site line (0 = unknown)
    std::string declFile;    // callee declaration file ("" = unknown)
    int declLine = 0;
    // Entry addresses of every span (lowPc plus each range begin), for
    // "inlined code starts here" annotation points.
    std::vector<Addr> entries() const;
    // True when `addr` lies inside any span.
    bool contains(Addr addr) const;
};
using FnInlineMarks = std::unordered_map<Addr, std::vector<InlineMark>>;

// Analyst/db comments keyed by function entry address: each string is
// emitted verbatim as a `//` line between the `/* name @ 0xADDR */` header
// comment and the signature. Newlines inside a comment are folded to
// spaces by the emitter. Populated by the --db-decompile bridge from the
// .reproj comments table (comment kind is not distinguished — pre/post/
// eol all print above the function in phase 1).
using FnComments = std::unordered_map<Addr, std::vector<std::string>>;

// One classified token of emitted C text, for bidirectional token mapping
// (C token -> machine address / symbol / variable / type). Coordinates are
// 1-based line numbers and 0-based byte columns; `colEnd` is exclusive and
// every span lies on a single line. Whitespace runs (spaces/tabs/CR) are
// emitted as Kind::Text; the '\n' characters themselves carry no span.
//
// Provenance fields:
//   insnAddr — the machine instruction address the token denotes when the
//              printed text honestly encodes one: `L_<hex>`/`L_cont_<hex>`
//              goto labels and label definitions (the block's start
//              address), `sub_<hex>`/`str_<hex>` address-derived names, and
//              `/* name @ 0x<addr> */` header comments. 0 = no address info
//              (the IR has no per-statement instruction addresses yet).
//   symbolId / varId / typeId — reserved for resolved symbol, variable, and
//              type identities. Always 0 for now; populated once the IR
//              carries provenance (Phase 0 follow-up).
struct TokenSpan {
    enum class Kind {
        Text,        // whitespace runs
        Keyword,     // C keywords and qualifiers (if/for/return/struct/...)
        Type,        // builtin/typedef type names (int32_t, uint8_t, void, ...)
        Identifier,  // other identifiers (variables, tags, member names)
        Function,    // identifier immediately followed by '('
        Constant,    // numeric literals, char and string literals
        Comment,     // // and /* */ comments
        Punct        // operators and punctuation
    };

    int line = 0;
    int colStart = 0;
    int colEnd = 0;
    Kind kind = Kind::Text;
    Addr insnAddr = 0;
    uint32_t symbolId = 0;
    uint32_t varId = 0;
    uint32_t typeId = 0;
};

// Emitted C text plus its token-level annotation. `text` is exactly what the
// emitter produced before — byte-identical to the historical std::string
// return. The implicit conversion keeps string-typed call sites (tests,
// string concatenation) working unchanged; new code should use `.text`.
struct EmitDocument {
    std::string text;
    std::vector<TokenSpan> spans;

    operator const std::string&() const { return text; }
};

EmitDocument emitFunction(
    Function& fn, const ProgramView& elf, bool structure = true,
    const std::unordered_map<Addr, std::string>* callReturns = nullptr,
    const std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>>* callParams = nullptr,
    const TypeOverrides* typeOverrides = nullptr,
    const ScalarObjectMap* scalarObjects = nullptr,
    const StructOverrides* structOverrides = nullptr,
    const FnRegNames* regNames = nullptr,
    const FnFrameSlots* frameSlots = nullptr,
    const FnSourceLocs* sourceLocs = nullptr,
    const FnLineMarks* lineMarks = nullptr,
    // Defaults to rv32Arch(); when the default is left in place the
    // view's ProgramView::arch() descriptor is used instead, so RV64
    // images emit 64-bit types/address masking without an explicit arg.
    const ArchInfo& arch = rv32Arch(),
    const FnComments* comments = nullptr,
    const FnInlineMarks* inlineMarks = nullptr);
EmitDocument emitProgram(std::vector<Function>& functions, const ProgramView& elf, bool structure = true,
                        const TypeOverrides* typeOverrides = nullptr,
                        const StructOverrides* structOverrides = nullptr,
                        const FnRegNames* regNames = nullptr,
                        const FnFrameSlots* frameSlots = nullptr,
                        const FnSourceLocs* sourceLocs = nullptr,
                        const FnLineMarks* lineMarks = nullptr,
                        const ObjectAccessWidths* preFoldAccesses = nullptr,
                        // Same view-derived default as emitFunction.
                        const ArchInfo& arch = rv32Arch(),
                        const FnComments* comments = nullptr,
                        const FnInlineMarks* inlineMarks = nullptr);

// Finalizes call-site argument counts (heuristic pass + known callee signatures)
// and trims the lifted argument lists to match. Run before simplifyFunction so
// dead-assignment elimination sees the final arities, and before any signature
// is printed so prototypes and definitions agree.
void prepareCalls(Function& fn, const ProgramView& elf,
                 const ArchInfo& arch = rv32Arch());

// Formatting helpers shared with the IR/CFG dumpers.
std::string formatExpr(const ExprPtr& expr, const ArchInfo& arch = rv32Arch());
std::string formatStmt(const Stmt& stmt, const ArchInfo& arch = rv32Arch());

// Maps an arbitrary identifier to a safe C identifier (keywords suffixed).
std::string sanitizeName(std::string name);

}  // namespace dc
