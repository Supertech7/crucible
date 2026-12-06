#pragma once

#include "dc/elf.hpp"
#include "dc/ir.hpp"

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace dc {

// dc/rust.hpp — fingerprint result. Forward-declared so this header stays
// light; emitFunction/emitProgram only pass the pointer through to
// inferRegTypes, which reads `isRust`.
struct RustFingerprint;
// dc/dwarf.hpp — DWARF aggregate type lattice (DwarfTypes::tf + byName).
// Forward-declared for the same reason: the emitter only resolves type
// spellings against it (dwarfTypeSpelling), never walks DIEs.
struct DwarfTypes;
// dc/ehframe.hpp — parsed .eh_frame/.gcc_except_table landing-pad
// tables. Forward-declared: emit only queries call-site coverage per
// function to annotate throwing call statements.
struct EhFrameInfo;
// dc/vtable.hpp — collectVtables() output over a scanRtti inventory.
// Forward-declared: emit only reads addressPoint/method slots to
// annotate proven virtual-call sites (`/* vcall: ... */` comments).
struct VtableInfo;
// dc/passes.hpp — aliasLite() result counters. Forward-declared: only a
// pointer is passed through emitProgram's optional stats out-param.
struct AliasStats;
// Shared arity-analysis cache, defined below. Forward-declared because
// emitProgram can optionally reuse facts from the caller's build phase.
struct CallArityCache;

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

// Source-location annotation for one emitted statement/terminator line.
// Recorded while the emitter appends statement text: `offset` is the byte
// offset of the statement's first character (after indentation) in
// EmitDocument::text; `line`/`colStart`/`colEnd` are the derived 1-based
// line and 0-based column span of that statement's FIRST emitted line
// (colEnd exclusive). `insnAddr` is the machine instruction address the
// statement was emitted from (0 marks are never recorded, so every entry
// has nonzero insnAddr). `file`/`srcLine` carry the DWARF line-program
// location covering insnAddr when FnLineMarks were supplied (file empty /
// srcLine 0 = no coverage or no debug info). Multi-line statements mark
// only their first line; structural lines (`}`, `case:`, declarations,
// labels) are unannotated — labels keep their per-token insnAddr
// provenance instead.
struct SourceSpan {
    size_t offset = 0;    // byte offset into EmitDocument::text
    int line = 0;         // 1-based emitted line (filled by finalize)
    int colStart = 0;     // 0-based column of first statement char
    int colEnd = 0;       // exclusive; end of the first emitted line
    Addr insnAddr = 0;    // machine address the statement came from
    std::string file;     // DWARF source file ("" = unknown)
    int srcLine = 0;      // DWARF source line (0 = unknown)
};

// Emitted C text plus its token-level annotation. `text` is exactly what the
// emitter produced before — byte-identical to the historical std::string
// return. The implicit conversion keeps string-typed call sites (tests,
// string concatenation) working unchanged; new code should use `.text`.
struct EmitDocument {
    std::string text;
    std::vector<TokenSpan> spans;
    // Statement-level source mapping in emitted-text order (sorted by
    // offset, hence by line/col). One entry per emitted statement or
    // terminator line that had a nonzero Stmt/Terminator::insnAddr.
    std::vector<SourceSpan> sources;

    operator const std::string&() const { return text; }

    // Source annotation covering emitted position (line, col): the last
    // SourceSpan starting at or before `col` on `line`, or nullptr when
    // the position is not inside an annotated statement (structural
    // lines, declarations, label lines, positions before the statement).
    const SourceSpan* sourceAt(int line, int col) const;
    // Convenience wrapper: the SourceSpan covering a token's start.
    const SourceSpan* lineForToken(const TokenSpan& span) const {
        return sourceAt(span.line, span.colStart);
    }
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
    const FnInlineMarks* inlineMarks = nullptr,
    // Rust toolchain fingerprint (PipelineContext::langInfo.rust): when
    // isRust, inferRegTypes names pointer-niche Option types. nullptr
    // keeps the default integer/pointer lattice.
    const RustFingerprint* rustFp = nullptr,
    // DWARF aggregate lattice (DwarfInfo::types): type spellings that
    // name a known tag (`Point *`, `struct Point`, `union U **`) print
    // in canonical `struct Point *` form. nullptr keeps spellings
    // verbatim — output is byte-identical to runs without DWARF types.
    const DwarfTypes* dwarfTypes = nullptr,
    // Parsed .eh_frame/.gcc_except_table tables (EhFrameInfo): call
    // statements whose instruction address falls inside an LSDA
    // call-site range get a `/* may throw -> 0x<pad> */` comment naming
    // the landing pad. nullptr (or no covering FDE/call site) prints
    // nothing extra — output is byte-identical.
    const EhFrameInfo* ehInfo = nullptr,
    // Discovered vtables (dc::collectVtables over a scanRtti inventory):
    // indirect calls proven to load a slot of a known vtable address
    // point get a `/* vcall: Class::vfuncN */` comment; calls whose
    // vptr word comes from writable image memory get the candidate form
    // `/* vcall?: Class::vfuncN? */`. nullptr skips the annotation
    // entirely — output is byte-identical.
    const std::vector<VtableInfo>* vtables = nullptr);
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
                        const FnInlineMarks* inlineMarks = nullptr,
                        // Same Rust-fingerprint passthrough as emitFunction.
                        const RustFingerprint* rustFp = nullptr,
                        // Same DWARF type-lattice passthrough as emitFunction.
                        const DwarfTypes* dwarfTypes = nullptr,
                        // Same .eh_frame landing-pad passthrough as emitFunction.
                        const EhFrameInfo* ehInfo = nullptr,
                        // Worker count for the per-function emitter
                        // construction/emit loops (emitProgram's whole-program
                        // passes stay sequential). 1 = serial; results are
                        // collected per index and concatenated in function
                        // order, so output is byte-identical for any jobs.
                        unsigned jobs = 1,
                        // Optional out-param: accumulates the aliasLite()
                        // pass counters (proven must-facts, resolved-alias
                        // load dedups, escapes, non-convergence). nullptr
                        // skips nothing — the pass always runs.
                        AliasStats* aliasStats = nullptr,
                        // Same vtable-annotation passthrough as
                        // emitFunction: virtual-call sites get a
                        // `/* vcall: ... */` / `/* vcall?: ... */`
                        // comment. nullptr = no-op.
                        const std::vector<VtableInfo>* vtables = nullptr,
                        // Optional diagnostic callback for long-running
                        // whole-program emission. Invoked with stable
                        // phase/function messages; may be called from
                        // emitter worker threads, so consumers must
                        // synchronize. nullptr emits no diagnostics.
                        std::function<void(std::string_view)> progress = nullptr,
                        // Optional cache carrying already proven arity facts
                        // from the caller's initial per-function build phase
                        // into whole-program emission. The cache must belong
                        // to the same ProgramView/architecture and outlive
                        // this synchronous call. nullptr uses a local cache.
                        CallArityCache* sharedArityCache = nullptr);

// Shared arity-analysis facts used by prepareCalls' recursive refinement.
// Mutable per-scan arity/cycle state remains local to each scan. This object
// shares immutable lifted callees decoded from one ProgramView plus arity
// results separately proven independent of scan entry order, caller-local
// fallback watermarks, and cyclic recursion. Create one per binary/emission
// pipeline when repeatedly preparing many functions. Access is internally
// synchronized.
struct CallArityCache {
    std::mutex mu;
    std::unordered_map<Addr, std::shared_ptr<const Function>> calleeTemplates;
    // Successful arity analyses proven independent of scan entry order,
    // caller-local fallback watermarks, and cyclic recursion. Entries are
    // published only after the analysis taint rules in emit_print.cpp
    // establish that determinism; they are never merely successful lookups.
    std::unordered_map<Addr, std::pair<int, int>> deterministicArities;
    // Exact refinement outcomes keyed by the exact pre-scan call-state
    // token stream. Unlike internal scan memos, these are only the final
    // arity mutations for the prepared function itself. Reapplying them is
    // sound even for cyclic call graphs: the first scan already paid for and
    // resolved that exact scan state, while immutable program input makes a
    // repeated identical state deterministic. The key is an exact token
    // stream, not a hash, so collisions cannot affect semantics.
    struct RefineOutcome {
        std::vector<std::pair<int, int>> siteArities;
    };
    std::map<std::vector<uint64_t>, RefineOutcome> refineOutcomes;
};

// Finalizes call-site argument counts (heuristic pass + known callee signatures)
// and trims the lifted argument lists to match. Run before simplifyFunction so
// dead-assignment elimination sees the final arities, and before any signature
// is printed so prototypes and definitions agree. `sharedCache` may amortize
// pristine callee decoding across repeated calls for the same ProgramView.
void prepareCalls(Function& fn, const ProgramView& elf,
                 const ArchInfo& arch = rv32Arch(),
                 CallArityCache* sharedCache = nullptr);

namespace detail {
// Serial fixed-order whole-program arity precomputation. Without it, cyclic
// (context-dependent) callees are re-analyzed on every per-function scan —
// a static binary recomputes each function dozens of times. Scanning every
// program function once in address order with one shared memo yields values
// that are deterministic by construction (fixed order, single-threaded),
// so every completed entry becomes a publishable cross-scan fact and the
// parallel refinement passes degrade to cheap table lookups. Run before the
// parallel build/refinement phases of a pipeline.
void precomputeProgramArities(const std::vector<Addr>& addrs,
                              const ProgramView& elf,
                              CallArityCache& shared,
                              const ArchInfo& arch = rv32Arch());
}  // namespace detail

// Formatting helpers shared with the IR/CFG dumpers.
std::string formatExpr(const ExprPtr& expr, const ArchInfo& arch = rv32Arch());
std::string formatStmt(const Stmt& stmt, const ArchInfo& arch = rv32Arch());

// Maps an arbitrary identifier to a safe C identifier (keywords suffixed).
std::string sanitizeName(std::string name);

}  // namespace dc
