#pragma once

// dc_sleigh — compiled .sla spec DECODER (second increment over
// dc/sla.hpp, which only inventories the packed container).
//
// WHAT THIS IS
// ------------
// A faithful port of Ghidra's SleighLanguage/SymbolTable decode path
// (Ghidra/Framework/SoftwareModeling/.../sleigh/{SleighLanguage,
// symbol/*,template/*,pattern/*,expression/*,Constructor,
// DecisionNode,PcodeEmit}.java) onto the SlaFile tree produced by
// parseSla(). It decodes:
//
//   * the symbol table: scopes, typed symbol headers, and every symbol
//     content element (value/name/varlist/valuemap/varnode/context/
//     operand/start/end/next2/epsilon/userop/subtable),
//   * constructors: operand lists, print pieces, context ops/commits,
//     and construct templates — the packed p-code representation:
//     op_tpl elements carrying a PcodeOp ordinal (PcodeOp.java fixed
//     constants 0..74, NOT per-language indices — PackedDecode.
//     readOpcode validates against PcodeOp.PCODE_MAX) plus varnode_tpl
//     inputs/outputs built from const_tpl (real/handle/jump/spaceid)
//     and handle_tpl pieces,
//   * decision trees: subtable_sym -> decision nodes (bit tests over
//     instruction or context bits) -> pair(id,disjoint pattern) ->
//     constructor,
//   * pattern expressions (tokenfield/contextfield/intb/operand_exp/
//     start/end/next2 + and/or/xor/add/sub/mul/div/lshift/rshift/minus/
//     not) as an evaluable AST.
//
// INSTRUCTION DECODE (decodeSlaInstruction)
// ----------------------------------------
// Ports SleighInstructionPrototype.resolve + resolveHandles +
// PcodeEmit.build/dump for the subset that has no external state:
//   * decision-tree walk, terminal DisjointPattern matching
//     (PatternBlock mask/value words, big-endian instruction bytes),
//     operand pattern-expression evaluation (TokenField/ContextField/
//     OperandValue/ConstantValue/binary/unary/start/end/next2),
//   * ConstructState tree with absolute offsets and minimum lengths,
//   * FixedHandle resolution per symbol kind,
//   * p-code emission: MULTIEQUAL(60) build directives recurse into
//     subtable operands, PTRADD(65) labels resolve to op-index deltas,
//     dynamic (pointer) varnodes expand to LOAD/STORE pairs exactly
//     like PcodeEmit.dump, J_* ConstTpls resolve against the decode
//     context (pc, next1/next2, flow addrs, context bits).
//
// HONEST BOUNDARIES (diagnostics, never guessed semantics)
// -------------------------------------------------------
//   * INDIRECT(61) delay-slot directives, PTRSUB(66) cross-builds,
//     p-code overrides, named template sections used as semantics,
//     userop calls, and context 'commit' flow effects are decoded
//     structurally but NOT executed — they surface as diagnostics.
//   * Context is caller-supplied (SlaInsnInput::contextWords); with no
//     context the context bits read as zero, matching a fresh decode.
//   * J_FLOWREF/J_FLOWDEST need flow analysis the .sla file does not
//     carry; callers may supply addresses, else pc is used.
//   * Space identity = the packed ATTRIB_SPACE / ATTRIB_INDEX unique
//     number (PackedDecode.buildAddrSpaceArray indexes spaces by
//     AddressSpace.getUnique(); const space is always unique 0).
//   * The lift (liftSlaPcode) maps the resolved varnode space/offset/
//     size triple onto synthetic IR register ids; it covers the same
//     p-code op subset as the .slaspec lift and reports the rest as
//     diagnostics — it does NOT reuse the PExpr/PStmt AST because the
//     .sla varnode model (space+offset+size handles) does not align
//     with constructor variables.
//
// LIFT OP COVERAGE (liftSlaPcode / liftExpr, PcodeOp ordinals)
// ---------------------------------------------------------
//   Emitted as IR:  COPY(1), LOAD(2), STORE(3), BRANCH(4),
//     CBRANCH(5), BRANCHIND(6), CALL(7), CALLIND(8), RETURN(10),
//     INT_EQUAL..INT_LESSEQUAL(11-16), INT_ZEXT/SEXT(17-18),
//     INT_ADD/SUB/CARRY/SCARRY/SBORROW(19-23), INT_2COMP(24)=neg,
//     INT_NEGATE(25)=bitwise ~, INT_XOR/AND/OR(26-28),
//     INT_LEFT/RIGHT/SRIGHT(29-31), INT_MULT/DIV/SDIV/REM/SREM
//     (32-36), BOOL_NEGATE/XOR/AND/OR(37-40), FLOAT_EQUAL/
//     NOTEQUAL/LESS/LESSEQUAL(41-44), FLOAT_NAN(46)=unary isNaN,
//     FLOAT_ADD/DIV/MULT/SUB(47-50), FLOAT_NEG/ABS/SQRT(51-53),
//     FLOAT_INT2FLOAT/FLOAT2FLOAT/TRUNC(54-56), PIECE(62),
//     SUBPIECE(63), CAST(64)=reinterpret at output width
//     (wide->narrow Extract, narrow->wide ZeroExt, equal copy),
//     SEGMENTOP(67)=offset pointer + non-fatal segment diagnostic
//     (names the space/segment when constant),
//     INSERT(70)=Extract/Concat bit-field write, ZPULL(71)=Extract +
//     ZeroExt, POPCOUNT(72), LZCOUNT(73), SPULL(74)=Extract + SignExt.
//   Honest diagnostics (cx.failed): CALLOTHER(9, userop name in the
//     message), FLOAT_CEIL/FLOOR/ROUND(57-59, no IR rounding op),
//     CPOOLREF(68, needs the class-file CPoolRecord DB), NEW(69,
//     allocation marker with no IR allocation op), and anything
//     unlisted. MULTIEQUAL(60)/INDIRECT(61)/PTRADD(65)/PTRSUB(66) are
//     emission-time directives consumed by Emit::build; if one ever
//     reaches the lifter it fails with a "consumed at emit time"
//     diagnostic rather than a generic unsupported-op message.

#include "dc/arch_backend.hpp"
#include "dc/result.hpp"
#include "dc/sla.hpp"
#include "dc/sleigh.hpp"   // SleighPspec (attached .pspec program model)

#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc::sleigh {

// ---------------------------------------------------------------------------
// Pattern-expression AST (expression/* + PatternExpression.decodeExpression)
// ---------------------------------------------------------------------------

enum class SlaPatKind : uint8_t {
    IntB,          // intb: constant value
    TokenField,    // tokenfield: instruction-bit field extract
    ContextField,  // contextfield: context-bit field extract
    Operand,       // operand_exp: (table sym, ctor idx, operand idx)
    StartIns,      // start_exp: instruction start address
    EndIns,        // end_exp: next-instruction address
    Next2Ins,      // next2_exp: second-next address
    Plus, Sub, Mult, LShift, RShift,
    And, Or, Xor, Div,
    Minus, Not,    // unary
};

struct SlaPatExpr {
    SlaPatKind kind = SlaPatKind::IntB;
    int64_t val = 0;                 // IntB
    // TokenField / ContextField
    bool bigendian = false;          // TokenField only
    bool signbit = false;
    int bitstart = 0, bitend = 0;
    int bytestart = 0, byteend = 0;
    int shift = 0;
    // Operand
    int32_t operandIndex = -1;       // ATTRIB_INDEX (operand slot)
    uint32_t tableSym = 0;           // ATTRIB_TABLE (subtable symbol id)
    uint32_t ctorIndex = 0;          // ATTRIB_CT (constructor index)
    std::unique_ptr<SlaPatExpr> left;
    std::unique_ptr<SlaPatExpr> right;
    std::unique_ptr<SlaPatExpr> unary;
};

// ---------------------------------------------------------------------------
// p-code templates (template/*)
// ---------------------------------------------------------------------------

// ConstTpl type codes (ConstTpl.java REAL/HANDLE/J_*/SPACEID).
enum class SlaConstType : uint8_t {
    Real = 0, Handle = 1,
    JStart = 2, JNext = 3, JNext2 = 4,
    JCurSpace = 5, JCurSpaceSize = 6,
    SpaceId = 7, JRelative = 8,
    JFlowRef = 9, JFlowRefSize = 10,
    JFlowDest = 11, JFlowDestSize = 12,
};

// ConstTpl.V_* handle selectors.
enum SlaHandleSelect : int32_t {
    kSelSpace = 0, kSelOffset = 1, kSelSize = 2, kSelOffsetPlus = 3,
};

struct SlaConstTpl {
    SlaConstType type = SlaConstType::Real;
    uint64_t real = 0;          // Real / JRelative value / HANDLE plus
    int32_t handleIndex = -1;   // Handle: operand-state index
    int32_t select = -1;        // Handle: V_* selector
    int64_t spaceUnique = -1;   // SpaceId: packed space unique number
};

struct SlaHandleTpl {
    SlaConstTpl space, size, ptrspace, ptroffset, ptrsize;
    SlaConstTpl tempSpace, tempOffset;
};

struct SlaVarnodeTpl {
    SlaConstTpl space, offset, size;
};

struct SlaOpTpl {
    int opcode = -1;                    // PcodeOp ordinal (0..74)
    bool hasOutput = false;
    SlaVarnodeTpl output;
    std::vector<SlaVarnodeTpl> inputs;
};

struct SlaConstructTpl {
    int numLabels = 0;
    int sectionId = -1;                 // -1 = main template
    bool hasResult = false;
    SlaHandleTpl result;
    std::vector<SlaOpTpl> ops;
};

// ---------------------------------------------------------------------------
// Constructors / patterns / decision trees
// ---------------------------------------------------------------------------

// One print-list piece: literal text or an operand reference. Ghidra
// encodes operand refs as "\n" + ('A'+index) inside a string list; we
// keep them typed.
struct SlaPrintPiece {
    bool isOperand = false;
    std::string text;      // literal (isOperand == false)
    int operand = -1;      // operand index (isOperand == true)
};

enum class SlaCtxChangeKind : uint8_t { ContextOp, Commit };

struct SlaContextChange {
    SlaCtxChangeKind kind = SlaCtxChangeKind::ContextOp;
    // ContextOp
    int32_t wordIndex = 0;             // ATTRIB_I
    int32_t shift = 0;                 // ATTRIB_SHIFT
    uint32_t mask = 0;                 // ATTRIB_MASK
    std::unique_ptr<SlaPatExpr> expr;  // value expression
    // Commit
    uint32_t symId = 0;                // ATTRIB_ID (symbol id)
    int32_t commitWord = 0;            // ATTRIB_NUMBER
    uint32_t commitMask = 0;
};

struct SlaConstructor {
    uint32_t parentSym = 0;            // ATTRIB_PARENT (subtable sym id)
    int32_t firstWhitespace = -1;      // ATTRIB_FIRST
    int32_t minLength = 0;             // ATTRIB_LENGTH
    int32_t sourceIndex = 0;           // ATTRIB_SOURCE
    int32_t line = 0;                  // ATTRIB_LINE
    std::vector<uint32_t> operands;    // 'oper' symbol ids, in order
    std::vector<SlaPrintPiece> print;  // print + opprint pieces
    std::vector<SlaContextChange> ctx; // context_op + commit
    bool hasTempl = false;
    SlaConstructTpl templ;             // main construct_tpl
    // Named sections (ATTRIB_SECTION >= 0), indexed by section id.
    std::vector<std::pair<int, SlaConstructTpl>> named;
};

// PatternBlock (pattern/PatternBlock.java): mask/value word vectors.
struct SlaPatternBlock {
    int32_t offset = 0;      // ATTRIB_OFF (bytes)
    int32_t nonzero = 0;     // ATTRIB_NONZERO
    std::vector<uint32_t> mask;
    std::vector<uint32_t> val;
};

// DisjointPattern: instruct_pat / context_pat / combine_pat.
// Or-patterns never appear inside decision pairs (decodeDisjoint only
// yields these three); an or_pat element is a decode diagnostic.
struct SlaDisjointPattern {
    enum class Kind : uint8_t { Instruct, Context, Combine } kind =
        Kind::Instruct;
    SlaPatternBlock instr;
    SlaPatternBlock ctx;
    bool hasInstr = false, hasCtx = false;
};

struct SlaDecisionNode {
    bool contextDecision = false;      // ATTRIB_CONTEXT
    int32_t startbit = 0;              // ATTRIB_STARTBIT
    int32_t bitsize = 0;               // ATTRIB_SIZE
    struct Pair {
        int32_t ctorIndex = -1;        // ATTRIB_ID (constructor index)
        std::unique_ptr<SlaDisjointPattern> pattern;
    };
    std::vector<Pair> pairs;
    std::vector<std::unique_ptr<SlaDecisionNode>> children;
};

// ---------------------------------------------------------------------------
// Symbols (symbol/*)
// ---------------------------------------------------------------------------

enum class SlaSymKind : uint8_t {
    Epsilon, Value, ValueMap, Name, Varnode, Context, VarnodeList,
    Operand, Start, End, Next2, Subtable, Userop,
};

struct SlaDecSymbol {
    uint32_t id = 0;
    uint32_t scopeId = 0;
    std::string name;
    SlaSymKind kind = SlaSymKind::Epsilon;
    uint32_t contentElem = 0;          // packed element id of the body

    // PatternValue-ish expression (value/valuemap/name/varlist/context
    // patval, operand localexp).
    std::unique_ptr<SlaPatExpr> patExpr;
    std::unique_ptr<SlaPatExpr> defExpr;   // OperandSymbol only

    // VarnodeSymbol fixed varnode.
    int64_t vnSpaceUnique = -1;
    uint64_t vnOffset = 0;
    int64_t vnSize = 0;

    // ValueMapSymbol / NameSymbol / VarnodeListSymbol tables.
    std::vector<int64_t> valueTable;
    std::vector<std::string> nameTable;    // "" = null entry
    std::vector<int32_t> varlist;          // varnode sym ids, -1 = null

    // ContextSymbol.
    uint32_t contextVarnodeSym = 0;
    int32_t lowBit = 0, highBit = 0;
    bool flow = false;

    // OperandSymbol.
    int32_t hand = -1;                // ATTRIB_INDEX (ctor operand slot)
    int32_t reloffset = 0;            // ATTRIB_OFF
    int32_t offsetbase = -1;          // ATTRIB_BASE (-1 = own offset)
    int32_t minlen = 0;               // ATTRIB_MINLEN
    uint32_t subsym = 0;              // ATTRIB_SUBSYM (TripleSymbol id)
    bool codeaddr = false;            // ATTRIB_CODE (bool)

    // UseropSymbol.
    int32_t useropIndex = -1;         // ATTRIB_INDEX

    // SubtableSymbol.
    std::vector<SlaConstructor> ctors;
    bool hasDecision = false;
    SlaDecisionNode decision;
};

// ---------------------------------------------------------------------------
// Decoded spec
// ---------------------------------------------------------------------------

// Space kinds mirror Ghidra AddressSpace types derived from the packed
// element: const (implicit slot 0), other (space_other, skipped),
// ram/register (ELEM_SPACE, delay>0 => ram), unique (ELEM_SPACE_UNIQUE).
enum class SlaSpaceKind : uint8_t { Const, Other, Ram, Register, Unique };

struct SlaDecodedSpaceInfo {
    int64_t unique = -1;
    std::string name;
    SlaSpaceKind kind = SlaSpaceKind::Other;
    int64_t indexAttr = 0;       // ATTRIB_INDEX payload
    int64_t sizeBytes = 0;       // ATTRIB_SIZE
    int32_t wordSize = 1;        // ATTRIB_WORDSIZE
    int32_t delay = -1;          // ATTRIB_DELAY
};

struct SlaDecodedSpec {
    // Spaces: slot for unique==0 is the implicit const space; OTHER is
    // unique==1 when present. Lookup by unique number.
    std::vector<SlaDecodedSpaceInfo> spaces;
    std::unordered_map<int64_t, size_t> spaceByUnique;

    std::vector<SlaDecSymbol> symbols;              // by packed id order
    std::unordered_map<uint32_t, size_t> symById;
    std::vector<std::pair<uint32_t, uint32_t>> scopes;  // (id,parent)

    const SlaDecSymbol* rootSubtable = nullptr;     // "instruction" in scope 0
    std::vector<std::string> useropNames;        // indexed by userop idx

    bool bigEndian = false;
    uint64_t align = 1;
    uint64_t uniqBase = 0;
    uint64_t uniqMask = 0;
    uint64_t numSections = 0;
    int64_t specVersion = -1;
    std::string defaultSpace;

    // Optional .pspec processor-spec data (Ghidra's .ldefs
    // `processorspec`, or a same-basename sibling .pspec). The .sla
    // container carries no program-model metadata, so decodeSlaSpec
    // leaves this empty; the loader attaches it AFTER decode and
    // BEFORE the first slaArchInfo()/SlaBackend use (the per-spec
    // register-file cache in sla_decode.cpp is built lazily on first
    // use and reads pspec register renames at that point).
    //
    // APPLIED subset (see dc/sleigh.hpp "PSPEC" section for the full
    // field list):
    //   * <register rename>: the .sla varnode-sym name keeps its IR
    //     id; regName()/ArchInfo print the pspec rename (Ghidra's
    //     RegisterBuilder.renameRegister — the program-model display
    //     name; the .sla symbol table itself is unchanged).
    //   * <programcounter>: resolved to the register-space varnode it
    //     names (exact .sla name, then a pspec rename target, then an
    //     alias — Ghidra resolves against program-model registers and
    //     is document-order sensitive; we are order-insensitive and
    //     match either spelling). p-code writes to that varnode
    //     (matched size-agnostically on space+offset, so sub-register
    //     views like PCL/PCH count) surface as a NON-FATAL lift
    //     diagnostic: the IR has no program-counter-write semantics.
    //   * <data_space>: preferred over spec.defaultSpace when
    //     resolving the "ordinary data space" for LOAD/STORE space
    //     qualification (Ghidra's defaultDataSpace).
    //   * <register alias>: name-resolution aid only (the program-
    //     counter lookup above); aliases do not merge varnodes.
    //   * <default_symbols>/<default_memory_blocks> (v10): resolved
    //     into per-spec views at first use (slaPspecSymbolAt /
    //     slaPspecBlockAt below) and consulted by the mnemonic
    //     renderer: a fixed-address operand whose (space,offset)
    //     exactly matches a symbol prints " /* NAME */"; failing that,
    //     an address inside a declared block prints " /* in NAME */".
    //     Ghidra resolves these into the program symbol table at load
    //     time — our pipeline has no pspec->symbol-table channel yet
    //     (that wiring lives in src/, outside this library), so the
    //     applied surface is disassembly annotation + the query API.
    //     entry="true" symbols are exposed via SlaPspecSymbolEnt::entry
    //     for that future wiring; function discovery itself does not
    //     consult them.
    // RECORDED, NOT APPLIED: hidden/volatile/group/vector_lane_sizes
    // (Ghidra's TYPE_HIDDEN is a listing-layer flag; our IR still
    // needs stable names for the registers).
    bool hasPspec = false;
    SleighPspec pspec;

    // Internal resolved-view caches (pspec symbol/block table and the
    // register file), owned by this spec instance. They used to live in
    // address-keyed global maps: a new spec reusing a destroyed spec's
    // address inherited the stale view (wrong pspec annotations /
    // register names). shared_ptr<void> keeps the concrete cache types
    // private to sla_decode.cpp; the pointed-to objects are immutable
    // after publication (SlaRegFile mutates only under its own mutex).
    mutable std::shared_ptr<void> pspecViewCache;
    mutable std::shared_ptr<void> regFileCache;

    const SlaDecSymbol* symbol(uint32_t id) const;
    const SlaDecodedSpaceInfo* space(int64_t unique) const;
    // PcodeOp ordinal -> mnemonic (PcodeOp.getMnemonic table, 0..74).
    static const char* pcodeOpName(int opcode);
};

// Decode the packed element tree of a parsed .sla into SlaDecodedSpec.
// Structural only — never executes patterns. Unknown/future element or
// attribute ids inside known structures are skipped-with-count via the
// SlaFile histograms; malformed KNOWN structures fail with a diagnostic.
Result<SlaDecodedSpec> decodeSlaSpec(const SlaFile& file);

// ---------------------------------------------------------------------------
// Instruction decode
// ---------------------------------------------------------------------------

// Everything decodeSlaInstruction needs that is not in the spec.
struct SlaInsnInput {
    std::span<const uint8_t> bytes;   // stream at pc (may be short; reads
                                      // past the end yield 0 like Ghidra's
                                      // MemBuffer on undefined memory)
    Addr pc = 0;
    Addr next1 = 0;        // pc + length once known; 0 -> computed
    Addr next2 = 0;        // 0 -> computed as next1 + length (approx)
    Addr flowRef = 0;      // J_FLOWREF; 0 -> pc + length
    Addr flowDest = 0;     // J_FLOWDEST; 0 -> pc
    int64_t curSpaceUnique = -1;  // -1 -> spec default space / first ram
    // Context bits as 4-byte words (SleighParserContext.context).
    // Empty -> all context reads return 0 (fresh decode).
    std::vector<uint32_t> contextWords;
};

// A concrete varnode: space unique number + offset + size (bytes).
struct SlaVarNode {
    int64_t spaceUnique = -1;
    uint64_t offset = 0;
    int32_t size = 0;
    bool operator==(const SlaVarNode& o) const {
        return spaceUnique == o.spaceUnique && offset == o.offset &&
               size == o.size;
    }
};

struct SlaResolvedOp {
    int opcode = -1;
    bool hasOutput = false;
    SlaVarNode out;
    std::vector<SlaVarNode> in;
};

// One operand of the mnemonic constructor, for diagnostics/printing.
struct SlaInsnOperandInfo {
    std::string name;        // symbol name
    bool isSubtable = false; // resolved via a subtable decision tree
    std::string text;        // rendered operand text (best effort)
};

struct SlaDecodedInsn {
    uint32_t length = 0;                    // bytes consumed
    const SlaDecSymbol* rootSymbol = nullptr;  // "instruction" subtable
    const SlaConstructor* ctor = nullptr;   // mnemonic constructor
    std::vector<const SlaConstructor*> ctorPath;  // resolved ctor chain
    std::vector<SlaInsnOperandInfo> operands;     // mnemonic operands
    std::vector<SlaResolvedOp> ops;              // flat p-code, emit order
    std::vector<std::string> diagnostics;        // skipped constructs
    std::string mnemonic;                        // rendered (best effort)
};

// Resolve + emit p-code for one instruction. Mirrors
// SleighInstructionPrototype.resolve/resolveHandles + PcodeEmit.build.
Result<SlaDecodedInsn> decodeSlaInstruction(const SlaDecodedSpec& spec,
                                            const SlaInsnInput& in);

// Render "mnemonic op0 op1 ..." for a decoded instruction (Constructor.
// print pieces; operand text best-effort — hex for values, names for
// symbols, recursion for subtables).
std::string formatSlaInsn(const SlaDecodedSpec& spec,
                          const SlaDecodedInsn& insn);

// ---------------------------------------------------------------------------
// .pspec program-model queries: default_symbols / default_memory_blocks
// (v10)
// ---------------------------------------------------------------------------
//
// Resolved views over the pspec's address-keyed data, built lazily per
// spec (same cache discipline as the register file: the pspec must be
// attached BEFORE the first decode/format/lift use, and — like the
// register-file cache — a spec object's ADDRESS is the cache key, so a
// spec must not be destroyed and another spec allocated at the same
// address while views are still cached; keep decoded specs alive for
// the process lifetime or accept the shared limitation). Address
// resolution:
//   * "[<space>:]<hex>" attributes resolve the space NAME against the
//     .sla space table ("csreg:0x000" -> the space named "csreg");
//     unqualified attributes ("FFFA", "0x200") resolve against the
//     spec's data space — <data_space>, else defaultSpace, else the
//     first ram/register space (same rule as LOAD/STORE qualification).
//   * Non-constant forms ("next" and friends) and space names absent
//     from the .sla are dropped at build time.
// Symbol matching is EXACT (space+offset): pspec `size` is recorded
// but not used for containment — on real specs (RISC-V csreg) sizes
// are element widths, not address spans, so range matching would
// mislabel neighbours.

struct SlaPspecSymbolEnt {
    int64_t spaceUnique = -1;
    uint64_t offset = 0;
    uint64_t size = 0;          // parsed pspec size attr (0 = absent)
    std::string name;
    bool entry = false;         // pspec entry="true" (code_ptr etc.)
    std::string type;           // raw pspec type attr ("code_ptr", ...)
};

struct SlaPspecBlockEnt {
    int64_t spaceUnique = -1;
    uint64_t start = 0;
    uint64_t length = 0;
    std::string name;
    bool initialized = false;
    std::string mode;           // raw pspec mode attr ("ram", "r-x", ...)
    bool overlay = false;
};

// Exact-match symbol lookup: the default symbol sitting at exactly
// (spaceUnique, offset). nullptr when the spec has no pspec, no symbol
// resolved there, or the space is not a real .sla space.
const SlaPspecSymbolEnt* slaPspecSymbolAt(const SlaDecodedSpec& spec,
                                        int64_t spaceUnique,
                                        uint64_t offset);

// Containment lookup: the first memory block with
// start <= offset < start+length in `spaceUnique`. Blocks are checked
// in pspec document order within a space. nullptr when none contains
// the address (or the spec has no pspec).
const SlaPspecBlockEnt* slaPspecBlockAt(const SlaDecodedSpec& spec,
                                      int64_t spaceUnique,
                                      uint64_t offset);

// ---------------------------------------------------------------------------
// Lift: resolved p-code -> dc IR (subset; diagnostics on the rest)
// ---------------------------------------------------------------------------

// IR register-id bases for .sla varnodes. Per-spec persistent ids for
// architectural varnodes (register spaces + fixed varnodes), per-
// instruction synthetic ids for unique-space temporaries.
constexpr uint32_t kSlaRegIdBase = 0xA000;    // + registry index
constexpr uint32_t kSlaTempRegBase = 0xB000;  // + per-insn temp index
constexpr uint32_t kSlaOperandImmBase = 0xC000;

struct SlaLiftResult {
    LiftedInsn insn;
    std::vector<std::string> diagnostics;
    bool ok = false;   // false -> caller should use opaque marker
};

// Translate the resolved flat p-code of a decoded instruction into dc
// IR. Space semantics: const-space varnodes -> Imm; unique-space ->
// synthetic temp regs; register/other named spaces -> persistent
// synthetic reg ids (one per distinct space+offset+size, named after
// the matching varnode_sym symbol when one exists). LOAD/STORE carry a
// leading const-space space-id varnode (offset = AddressSpace unique);
// accesses in ordinary data space (ram kind or the spec's resolved
// default space) lift silently, while const/register/other/unique/
// special/missing spaces produce a named non-fatal diagnostic — the
// IR has a single flat address space.
// Branch targets: non-const-space varnodes -> absolute Addr targets;
// const-space label-relative targets are diagnostics (the IR Jump
// needs an address and op-index deltas are not addresses).
SlaLiftResult liftSlaPcode(const SlaDecodedSpec& spec,
                          const SlaDecodedInsn& insn,
                          Addr pc, uint32_t insnLen);

// Build the IArchBackend-facing ArchInfo for a decoded spec: addrBits
// from the file, plus one RegisterInfo per NAMED register-space
// varnode_sym (id = kSlaRegIdBase + symbol order — the same ids
// liftSlaPcode's registry assigns, so regName() prints the .sla symbol
// name, e.g. "a0"/"ra"/"A"/"PC"). Unnamed varnodes still get synthetic
// ids at lift time and keep the tmpN spelling. conv is intentionally
// empty: a compiled .sla carries no calling-convention data.
ArchInfo slaArchInfo(const SlaDecodedSpec& spec);

// IArchBackend adapter over a decoded .sla spec (decode -> cache ->
// liftDecoded re-decodes from DecodedInsn::bytes, same contract as
// SleighBackend). spec must outlive the backend.
class SlaBackend : public IArchBackend {
public:
    explicit SlaBackend(const SlaDecodedSpec& spec) : spec_(&spec) {
        arch_ = slaArchInfo(spec);
    }
    ArchId archId() const override { return ArchId::SLEIGH; }
    const ArchInfo& archInfo() const override { return arch_; }
    size_t maxInsnBytes() const override { return 64; }
    size_t minInsnBytes() const override { return 1; }

    Result<DecodedInsn> decode(std::span<const uint8_t> bytes,
                               Addr pc) const override;
    std::string formatInsn(const Insn& insn,
                           const InsnSymResolver* = nullptr) const override;
    LiftedInsn lift(const Insn& insn) const override;
    std::string formatDecoded(const DecodedInsn& decoded,
                              const InsnSymResolver* = nullptr) const override;
    LiftedInsn liftDecoded(const DecodedInsn& decoded) const override;
    Result<LiftedInsn> liftDecodedResult(const DecodedInsn& decoded) const;

private:
    const SlaDecodedSpec* spec_;
    ArchInfo arch_;
    struct CacheEntry { std::vector<uint8_t> bytes; };
    void remember(Addr pc, const DecodedInsn& d) const;
    const CacheEntry* find(const Insn& insn) const;
    mutable std::mutex cacheMu_;
    mutable std::unordered_map<Addr, CacheEntry> cache_;
    // Mutable decode cache: resolved p-code per byte-vector hash is NOT
    // cached (decode is deterministic; liftDecoded re-runs it).
};

std::unique_ptr<IArchBackend> makeSlaBackend(const SlaDecodedSpec& spec);

}  // namespace dc::sleigh
