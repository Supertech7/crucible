#pragma once

// dc_sleigh — SLEIGH-to-IR bridge, Phase-7 v1 (BUILD_PLAN).
//
// WHAT THIS IS (v2)
// -----------------
// A bounded parser for a documented SUBSET of the Ghidra .slaspec format,
// plus a constructor-style pattern matcher that turns raw instruction
// bytes into (mnemonic, named field operands), plus a STRUCTURAL parse
// of `define constructor` p-code bodies and a minimal p-code -> IR
// translator covering the common integer/memory/control ops.
//
// WHAT v2 PARSES (the "dc-sleigh v2" grammar)
// ------------------------------------------
//   # comment                    (also // comments; ; NOT supported)
//   .include "file.sinc"         (top-level; resolved relative to the
//                                 including file's directory, depth <= 16,
//                                 include cycles rejected; requires the
//                                 parseSleighSpecFile /
//                                 parseSleighSpecWithDir entry points —
//                                 plain parseSleighSpec(text) rejects
//                                 includes because it has no base dir)
//   define endian   = little|big
//   define alignment = <positive int>
//   define addrsize = 32|64       (optional; default 32)
//   define <NAME>   = <constexpr> (macro constant; NAME must not collide
//                                 with a grammar keyword. constexpr is a
//                                 + - * / % << >> & | ^ expression over
//                                 decimal/0x/0b integers, earlier macro
//                                 names, and parentheses. Usable in
//                                 pattern 'fix' values, constructor
//                                 immediates, and 'local' sizes.)
//   @define <NAME>  = <constexpr> (same as 'define <NAME> = ...'; the
//                                 multi-line @define operand-type block
//                                 form is NOT supported)
//   define token <name> offset=<n> size=<n> { ...fields... }
//   define pattern <name> { token = <name>; fix <field> = <value>;
//                           field <field>; reg <field>; }
//   define constructor <name> { <p-code statements> }
//   define space <name> [type=...] [size=n] [wordsize=n] [default] ;
//   define <space> offset=<n> size=<n> [ name name ... ] ;   (registers)
//   define context <varnode> <field>=(<lo>,<hi>) [signed|noflow|hex|dec] ;
//   define bitrange <name>=<reg>[<loBit>,<sizeBits>] ... ;
//   define pcodeop <name> [<name> ...] ;
//   attach variables <fieldlist> <registerlist> ;
//   attach names <fieldlist> [ "display" ... ] ;
//   attach values <fieldlist> [ <int> ... ] ;
//
// Makefile-style preprocessor directives (v5, see "PREPROCESSOR" below):
//   @define <NAME> [=] <value>     (@define FOO "bar" / @define N = 4)
//   @undef <NAME>
//   @ifdef <NAME> / @ifndef <NAME> / @if <expr> / @elif <expr>
//   @else / @endif
//   @include "file.sinc"           (same as '.include')
//   $(NAME)                        macro expansion inside any line
//
// The space/register/context/attach statements follow the REAL Ghidra
// .slaspec grammar (verified against slghparse.y): they are
// semicolon-terminated, may span multiple physical lines (bracketed
// name lists and context field lists wrap), and `define register` is
// really `define <spaceNamedRegister> ...`. See the "Address
// spaces / registers / context" section below for details.
//
// Token field list syntax (one field per line inside the braces; braces
// may also appear inline):
//   <fieldname> : <width> [= <value>]
// Fields are declared MOST-SIGNIFICANT-BIT FIRST (the real .slaspec
// convention): the first field occupies the top `width` bits of the
// token's size*8 bits. Widths must sum exactly to size*8.
// Optional `= <value>` makes the field a fixed-bit constraint checked
// at parse time against the token layout (value must fit in width).
//
// Pattern body items, one per line:
//   token = <token name>          (exactly one, required)
//   fix   <field> = <value>       (repeatable; value = int or macro name)
//   field <field>                 (repeatable; operand extracted in order)
//   reg   <field>                 (repeatable; marks an operand field as a
//                                  REGISTER reference for the p-code
//                                  lifter instead of an immediate scalar;
//                                  must also appear as a 'field' operand)
// Numbers: decimal, 0x-hex, 0b-binary. Names: [A-Za-z_][A-Za-z0-9_.]*.
//
// CONSTRUCTOR / P-CODE SUBSET
// ---------------------------
// `define constructor <name> { ... }` bodies are ';'-separated statements
// (one or more per line). Supported statement forms:
//   local <name> : <nbytes> [= <expr>]     local variable declaration
//   with <var> <expr>                      value-propagation hint (v5):
//                                          parsed + resolved like an
//                                          assignment but emits NO IR —
//                                          'with' is only a hint to the
//                                          SLEIGH compiler's value
//                                          propagation, never a data op
//   <var> = <atom-or-op-call>              assignment (Copy when atom)
//   <OP>(<dst>, <args...>)                 call form for value ops
//   STORE(<addr>, <val>)                   memory write
//   BRANCH(<target>)                       unconditional branch
//   BRANCHIND(<target>)                    indirect branch (same lift as
//                                          BRANCH: Imm -> Jump, else
//                                          IndirectJump)
//   CBRANCH(<cond>, <target>)              conditional branch ->
//                                          TermKind::CondJump (target must
//                                          be a constant; non-constant
//                                          targets are a lift diagnostic —
//                                          the IR has no conditional
//                                          indirect terminator)
//   CALL(<target>[, <args...>])            call marker
//   CALLIND(<target>[, <args...>])         indirect call marker
//   CCALL(<cond>, <target>[, <args...>])   conditional call marker —
//   CCALLIND(<cond>, <target>[, ...])      `if (cond) call target(args)`;
//                                          control ALWAYS falls through
//                                          (no new CFG edge). cond ->
//                                          expr (Copy-wrapped), target ->
//                                          storeVal (PArg: Imm = direct
//                                          call, else indirect).
//   RETURN(<value>)                        return marker
// <atom> is a number, an identifier, or a parenthesized nested op call.
// Op names are the standard p-code spellings. Mapped ops (see POp below):
//   COPY LOAD STORE
//   INT_ADD INT_SUB INT_MULT INT_DIV INT_SDIV INT_REM INT_SREM
//   INT_NEGATE INT_NOT INT_2COMP INT_AND INT_OR INT_XOR
//   INT_EQUAL INT_NOTEQUAL INT_LESS INT_SLESS INT_LESSEQUAL INT_SLESSEQUAL
//   INT_ZEXT INT_SEXT INT_LEFT INT_RIGHT INT_SRIGHT
//   INT_CARRY INT_SCARRY INT_SBORROW
//   POPCOUNT LZCOUNT PIECE SUBPIECE
//   INT2FLOAT FLOAT2FLOAT TRUNC
//   FLOAT_ADD FLOAT_SUB FLOAT_MULT FLOAT_DIV FLOAT_NEG FLOAT_ABS
//   FLOAT_SQRT FLOAT_EQUAL FLOAT_NOTEQUAL FLOAT_LESS FLOAT_LESSEQUAL
//   FLOAT_NAN
//   FMV_XW FMV_WX   (dc-sleigh subset extensions — see POp note)
//   FMV_DX          (dc-sleigh subset extension — 64-bit int->double
//                    bit move; see POp note)
//   FMV_XD          (dc-sleigh subset extension — double->int64 bit
//                    move; see POp note)
//   FLOAT_RINT FLOAT_RINTZ FLOAT_RINTP FLOAT_RINTM
//                  (dc-sleigh subset extensions — FP-domain
//                    round-to-integral; see POp note)
//   FLOAT_SGNJ FLOAT_SGNJN FLOAT_SGNJX
//                  (dc-sleigh subset extensions — copysign family)
//   INT_MULH INT_MULHU INT_REV8
//                  (dc-sleigh subset extensions — 32-bit product-high
//                    and byte-reverse; see POp note)
//   BOOL_AND BOOL_OR BOOL_XOR BOOL_NEGATE
//   BRANCH BRANCHIND CBRANCH CALL CALLIND CCALL CCALLIND RETURN
// Everything else parses into POp::Unknown and fails at lift time with a
// diagnostic — never a silent miscompile. Deliberately unmapped (no
// matching dc IR op): FLOAT_CEIL FLOAT_FLOOR FLOAT_ROUND (no S-width
// round UnOps; the double-only extensions are FLOAT_RINT*),
// MULTIEQUAL/CALLOTHER/CPOOLREF/NEW/INDIRECT
// (internal analysis ops, not spec-level), CPUI_*/PUSHDATA, and the
// space-qualified LOAD/STORE ('space:offset' varnode) forms.
// A constructor is bound to the pattern of the SAME NAME (matched after
// the whole spec is parsed, so order does not matter). Constructors
// without a same-named pattern are a parse error.
//
// Identifier resolution order inside a constructor (documented, matches
// the task contract): constructor variables first — operand vars
// (pattern fields, reg- or imm-typed), then 'local' decls, then implicit
// temps created by assignment LHS — then macro constants (@define /
// define NAME = ...), then other constructors (recorded as POp::UserOp,
// rejected at lift time), else a line-numbered parse error.
// v10 exception: the identifier `pc` resolves to a built-in
// PVarKind::Pc pseudo-varnode (the address of the instruction being
// lifted) when no ctor var, macro, or 'define register' varnode of
// that name exists — real SLEIGH specs spell the program counter
// register `pc`, and giving it Imm(insnAddr) semantics lets
// pc-relative branch targets (`CBRANCH(c, pc + off)`) fold to a
// constant CondJump target. `pc` is read-only; assigning to it is a
// parse/lift error.
//
// WHAT v2 STILL REJECTS (clean error, never a crash)
// -------------------------------------------------
// Real .slaspec/.sinc constructs outside the subset above: multi-token
// (prefix) ISAs and token offset != 0, the REAL five-section SLEIGH
// constructor syntax (table headers, display/bitpattern/disassembly
// sections, `name: token is ...` patterns, `with <table>: <pattern>
// { ... }` scoping blocks, `macro name(args) { ... }` parameterized
// macros, `export`/`build` actions, token `(...)` size syntax and
// `field = (lo,hi)` declarations), constructor arguments other than
// bare field names, delayed slots, endianness-per-field overrides,
// .sla binary specs (a compiled "sla"+version-byte blob, an ELF
// object, or any NUL-containing input is rejected up front by
// binarySpecReason with a named diagnostic instead of garbage
// line-numbered parse errors — NOTE: the compiled-.sla READER lives in
// dc/sla.hpp (container + packed element/attribute inventory only; p-code
// decode is not implemented)), every p-code op not listed above
// (FLOAT_CEIL/FLOOR/ROUND, CPUI_*, CALLOTHER, MULTIEQUAL, etc. parse as
// Unknown -> lift diagnostic), space-qualified LOAD/STORE
// ('space:offset' varnode) forms, and 'define pcodeop'-declared user
// operations (recorded; lift diagnostic).
// The imaginary `define register <name>
// {...}` / `define register <name> : ...` forms are NOT valid SLEIGH
// and are rejected like any other unsupported define.
//
// PREPROCESSOR (v5)
// -----------------
// A line-oriented pass runs over the flattened (post-.include) line
// stream before parsing. Symbol table = the @define/`define NAME =`
// names seen SO FAR (single pass, declaration order). Supported:
//   @define NAME [=] VALUE    VALUE is the rest of the line (quoted
//                             strings allowed); a VALUE that parses as
//                             a constexpr ALSO enters spec.macros.
//   @undef NAME               removes NAME from the pp table (and from
//                             spec.macros).
//   @ifdef NAME / @ifndef NAME / @if EXPR / @elif EXPR / @else /
//   @endif                    nested conditionals; dead-branch lines are
//                             dropped before parsing. @if forms:
//                             `NAME == VALUE`, `NAME != VALUE`
//                             (values may be quoted; compared with one
//                             layer of quotes stripped), bare `NAME`
//                             (true iff defined and value is not ""/0),
//                             `!NAME`.
//   @include "f"              expanded by IncludeLoader exactly like
//                             '.include' — NOTE: include expansion
//                             happens during loading, BEFORE conditional
//                             evaluation, so an @include inside a dead
//                             @ifdef branch is still loaded (documented
//                             limitation; conditional includes are out
//                             of scope).
//   $(NAME)                   expanded to the @define/`define NAME =`
//                             value with one layer of surrounding
//                             quotes stripped; may nest (rescanned);
//                             undefined names and unterminated $( are
//                             line-numbered errors. Applied to every
//                             active line, including constructor bodies.
// Anything else starting with '@' is a clean "unsupported directive"
// error naming the line — directives are never silently skipped.
//
// BITRANGE / PCODEOP / ATTACH NAMES+VALUES / WITH (v5)
// -------------------------------------------------
//   define bitrange name=reg[loBit,sizeBits] ... ;
//     Records SleighSpec::bitranges. Per the Ghidra doc, a bit range
//     that falls on BYTE boundaries (loBit%8==0 && sizeBits%8==0) IS a
//     normal overlapping varnode: such entries are synthesized into
//     SleighSpec::registers (space/offset/size of the base register)
//     before constructor finalization, so they resolve everywhere a
//     register does. NON-byte-aligned entries become PVarKind::BitRange
//     vars and are LOWERED at lift time (v7): reads produce
//     Extract(base, loBit, sizeBits); writes produce a
//     read-modify-write Concat/Extract sequence on the base register
//     (the IR has no bit-insert op — see the v7 conventions below).
//   define pcodeop name ... ;  Records SleighSpec::pcodeops. A
//     constructor call `name(args)` whose name matches gets
//     POp::UserOp (was POp::Unknown): lift diagnostics can now say
//     "user-defined p-code operation 'name'" instead of "unsupported".
//   attach names [fields] [ "str" ... ] ;   field -> display-string
//     table (SleighSpec::attachNames). attach values [fields] [ints] ;
//     field -> constant-value table (SleighSpec::attachValues). Both
//     are parsed and recorded positionally; unused by lift.
//   with <var> <expr> ;        inside constructors: PStmtKind::With,
//     resolved like an assignment (var must resolve; implicit temp if
//     new) but the lifter emits NOTHING for it — documented hint-only.
//
// MATCHING MODEL
// --------------
// Patterns are tried in DECLARATION ORDER; the first pattern whose token
// has enough bytes available AND whose `fix` constraints all hold wins.
// (Real SLEIGH resolves constructor conflicts by specificity ranking;
// v2 relies on spec authors ordering specific patterns first — the same
// rule Ghidra specs effectively follow.)
//
// DECODE PATH
// -----------
// SleighBackend implements IArchBackend (libs/dc_arch). The Insn
// carrier is populated as follows (documented contract, mirrors the
// dc_x86 approach for shapes Insn cannot hold):
//   insn.pc      = instruction address
//   insn.length  = consumed bytes (token size)
//   insn.word    = first min(4,length) bytes little-endian, zero-padded
//   insn.id      = InsnId::Invalid (InsnId is the RISC-V enum)
//   insn.rd/rs1/rs2/imm/funct3/funct7 = raw field value when a matched
//                  operand field carries that name (0 otherwise)
//   insn.bytes (DecodedInsn) = exact raw encoding consumed
// formatDecoded()/liftDecoded() re-run the pattern match on
// DecodedInsn::bytes, so they see the full operand list; the Insn-only
// lift()/formatInsn() go through a pc-keyed decode cache exactly like
// the x86-64 backend.
//
// LIFTING STATUS: decode + disassembly work end-to-end. liftDecoded()
// runs the p-code translator when the matched pattern has a same-named
// `define constructor`; supported ops produce real Stmt/Expr IR (see
// POp below). Unsupported/unknown p-code ops, unresolved identifiers at
// lift time, and patterns WITHOUT a constructor all fall back to the
// opaque `Syscall kSleighUnsupported` marker + Fall — visible as a side
// effect, never a silent miscompile. Use liftDecodedResult() for the
// diagnostic-carrying variant.
//
// TRANSLATED P-CODE -> IR CONVENTIONS (v2/v3, documented approximations)
// -----------------------------------------------------------------
//   * Operand fields are values extracted from the token. Fields listed
//     in a pattern's 'reg' items become register references. v7 INDEXED
//     SEMANTICS: when the field has an 'attach variables' binding, the
//     register list is a VALUE TABLE shared by every attached field
//     (real SLEIGH — e.g. x86 `attach variables [ r32 reg32 base index ]
//     [ EAX ECX ... ]`); the field's decoded value selects the register
//     at that position. An out-of-range value, a '_' gap, or an
//     attached name that does not resolve to a register is a lift
//     DIAGNOSTIC — never a guess at a neighbouring register. Without an
//     attach binding the operand resolves to a register by name match
//     (field name == register name), else a synthetic id
//     (kSleighOperandRegBase + operand index) with addrBits/8 size.
//     Bound operand vars take the register's declared sizeBytes.
//     (v6 note: the CallingConv is filled from a parsed .cspec — see
//     the CSPEC section below; specs without one keep it empty.)
//     All other operand fields become Imm constants of their extracted
//     value. There is no automatic sign/zero extension of field values —
//     specs that need it must spell INT_SEXT/INT_ZEXT in the
//     constructor; the extension width is the DESTINATION var's
//     sizeBytes*8 (so a 16-bit register destination yields a 16-bit
//     ZEXT/SEXT).
//   * Constructor bodies may also name registers directly (e.g.
//     `r0 = INT_ADD(r1, r2)`): an identifier matching a defined
//     register becomes a PVarKind::Register var bound to that
//     register's IR id. Resolution order: ctor vars -> macro constants
//     -> registers -> other constructors (UserOp) -> error.
//   * 'local'/'temp' vars become synthetic register ids in private
//     ranges (kSleighLocalRegBase / kSleighTempRegBase + var index).
//     Ids are reused across instructions — safe because p-code temps
//     are written before read within one constructor and never carry
//     state across instructions.
//   * LOAD produces Expr::makeLoad(addr, width=dst var size in bytes,
//     signExt=false); STORE produces Stmt::makeStore(addr, val,
//     width=val var size, or addrBits/8 for non-var values). Register
//     operand widths therefore size memory accesses correctly (e.g. a
//     2-byte register operand -> 2-byte LOAD/STORE). FP-FILE TAGGING
//     (v14): when the load's destination var (or the store's value var)
//     resolves to an "fp"-space register (SleighSpec::registerIsFp),
//     the access is tagged fpSize=width (4 or 8) so it prints
//     `*(float|double*)` and exprFpResult recognizes it — this is how
//     lfd/fsd-class FP loads/stores of double-VALUED registers lift.
//     Integer-space vars are unaffected.
//   * INT_DIV/INT_REM map to unsigned DivU/RemU; INT_SDIV/INT_SREM to
//     signed Div/Rem (p-code convention). INT_LESS/LESSEQUAL unsigned,
//     INT_SLESS/SLESSEQUAL signed. EDGE SEMANTICS (deliberate): p-code
//     leaves division-by-zero, INT_MIN/-1, and shift counts >= operand
//     width ARCHITECTURE-DEFINED. The translator emits the plain dc IR
//     BinOp (Div/DivU/Rem/RemU/Shl/Shr/Sar) with NO guard or masking —
//     runtime behavior is whatever the dc IR consumer implements (the
//     emitter's C-like semantics), identical to how dc_arm/dc_x86 lift
//     their own divide/shift instructions. Comparisons keep p-code
//     sign conventions (S-prefixed = signed).
//   * INT_ZEXT/INT_SEXT target width = destination var size*8 bits;
//     INT_LEFT/INT_RIGHT/INT_SRIGHT -> Shl/Shr/Sar.
//   * INT_NEGATE -> BitNot (~v0) and INT_2COMP -> Neg (-v0), matching
//     the Ghidra p-code reference (INT_NOT, a non-standard spelling,
//     is accepted as a BitNot alias).
//   * INT_CARRY -> Flag(CarryAdd), INT_SCARRY -> Flag(OverflowAdd),
//     INT_SBORROW -> Flag(OverflowSub): the IR Flag node yields the
//     1-bit carry/overflow result. NOTE: p-code computes the carry at
//     the DESTINATION varnode's width; the IR Flag ops have no explicit
//     width and evaluate at the operand width — an approximation that
//     only differs for varnodes narrower/wider than their operands.
//   * POPCOUNT -> CPop, LZCOUNT -> Clz (UnOp). Both are
//     architecture-defined at input 0 (p-code: count is the varnode
//     width; dc IR: whatever the consumer's clz/popcount does — the
//     RISC-V-derived helpers return the operand width).
//   * PIECE(hi, lo) -> Concat(hi, lo): input0 is the MOST significant
//     piece per the p-code reference. SUBPIECE(v, n) ->
//     Extract(v, loBit = n*8, width = dst var size*8): n is the count of
//     least-significant BYTES to drop and MUST be an Imm constant (the
//     p-code spec requires a constant); non-constant n is a lift
//     diagnostic. Endianness needs no special handling: the decode path
//     already normalizes the token to an integer value, and SUBPIECE
//     drops low-order bytes of that value.
//   * FLOAT_* width rule: FLOAT_ADD/SUB/MULT/DIV/NEG/ABS/SQRT/EQUAL/
//     NOTEQUAL/LESS/LESSEQUAL/NAN take their precision from the FIRST
//     OPERAND varnode's declared sizeBytes (4 -> *S single, 8 -> *D
//     double); when the operand is not a named var the destination
//     var's sizeBytes is used instead. Any other width (x87 10/12/16-
//     byte extended, or 0) is a lift diagnostic. FLOAT values are raw
//     IEEE-754 bit patterns in ordinary Reg nodes — the IR has no
//     separate FP register file for sleigh vars.
//       - FLOAT_NEG -> Xor with the sign-bit mask; FLOAT_ABS -> And
//         with the exponent/mantissa mask (exact on IEEE-754 bits,
//         NaN payloads preserved — matches p-code "opposite sign" /
//         "absolute value" semantics).
//       - FLOAT_NOTEQUAL -> Or(FLt(a,b), FLt(b,a)): p-code returns
//         FALSE when either input is NaN; the ordered-less-than pair
//         reproduces that exactly (FEq alone cannot express it).
//       - FLOAT_NAN -> Ne(And(FClass(x), 0x300), 0): the IR FClass
//         RISC-V-style bitmask sets bits 8/9 for sNaN/qNaN.
//       - FLOAT_CEIL/FLOOR/ROUND stay Unknown (p-code ROUND's
//         tie-breaking is not the ties-to-even FRoundD; CEIL/FLOOR
//         lack *S variants). The double-only dc-sleigh extensions
//         FLOAT_RINT/FLOAT_RINTZ/FLOAT_RINTP/FLOAT_RINTM cover the
//         round-to-integral family for double-valued FP registers.
//       - BIT-MODEL FP REGS (v13): SLEIGH varnodes are untyped, so a
//         spec that keeps IEEE-754 BIT PATTERNS in ordinary registers
//         (e.g. MIPS32 $f0..$f31) must reinterpret them around every
//         FLOAT_* op: FLOAT_*(FMV_WX(fa), FMV_WX(fb)) yields a
//         float-valued result that FMV_XW(...) turns back into bits.
//         FMV_WX/FMV_XW are dc-sleigh extensions (POp::FmvWX/FmvXW),
//         NOT real p-code ops. FLOAT_* width is still taken from the
//         destination varnode (4 for a single-precision f-reg), so the
//         FMV_WX-wrapped args fall back to dstSizeBytes correctly.
//         Loads/stores and register<->register moves need NO wrapper:
//         a 32-bit LOAD/STORE/COPY on raw IEEE bits is already exact.
//   * INT2FLOAT(d, s): signed int -> float. dst size 4 -> FCvtSW
//     (int32->f32), 8 -> FCvtDW (int32->f64). The integer side is
//     assumed 32-bit: a Var operand wider than 4 bytes is a lift
//     diagnostic (the IR has no int64->float conversion).
//     FLOAT2FLOAT(d, s): source width from s's varnode size (fallback:
//     dst width -> Copy); 4->8 = FCvtDS, 8->4 = FCvtSD. v14: an
//     optional second Imm arg gives the destination width explicitly
//     in bytes — FLOAT2FLOAT(x, 4) narrows to single even when the
//     enclosing dst is 8 bytes (needed for single-precision ops on a
//     double-valued FP register file, and the width is visible to
//     argSizeBytes so FLOAT_* ops pick the *S variants). The fused
//     form FLOAT2FLOAT(LOAD(addr)) performs an FP-TYPED load at the
//     source precision (the non-dst width: 4-byte load + FCvtDS when
//     dst is 8) — models lfs-class single loads into a
//     double-valued register where a plain LOAD would read the full
//     register width.
//     TRUNC(d, s): float -> signed int, round toward zero — FCvtWS
//     (f32) / FCvtWD (f64), matching the IR's fcvtz semantics exactly.
//     The IR result is always 32-bit; a destination varnode wider than
//     4 bytes is a lift diagnostic.
//   * BRANCH(t): Imm target -> TermKind::Jump{target=imm}; otherwise
//     IndirectJump{targetExpr}. BRANCHIND(t) uses the same mapping
//     (a constant offset is a valid direct target). CBRANCH(cond, t):
//     cond -> TermKind::CondJump{cond, target, fallthrough=pc+len};
//     the target must evaluate to an Imm — the IR has no conditional
//     indirect terminator, so anything else is a lift diagnostic.
//     Since v10 the `pc` pseudo-varnode lowers to Imm(insnAddr), so
//     pc-relative targets written as ordinary p-code arithmetic
//     (`pc + off`, `(pc + 4) + (simm << 2)`, ...) constant-fold
//     through makeBin/makeUn's Imm folding and DO produce real
//     CondJump edges. Arithmetic is folded at the IR's 32-bit wrap
//     width — exact for addrsize=32 specs, an approximation for
//     addrsize=64 (documented).
//   * Statements after a terminator are still emitted; the LAST
//     terminator-kind statement wins. Multi-exit constructors are out
//     of scope for v2.
//   * CALL args: only trailing explicit args are forwarded; p-code
//     CALLARGS-style varargs are not modeled.
//   * NON-BYTE-ALIGNED BITRANGE varnodes (v7): a read of a
//     PVarKind::BitRange var lowers to
//     Extract(Reg(base), bitLoBit, bitSizeBits) — the same Extract the
//     SUBPIECE mapping uses, but at BIT granularity. A write
//     (`bitrange = expr`) lowers to a read-modify-write on the base
//     register because the IR has no bit-insert op:
//       base' = Concat( Concat( Extract(base, lo+size, hiBits),
//                              Extract(expr, 0, size) ),
//                       Extract(base, 0, lo) )
//     with zero-width slices omitted (Concat is binary hi:lo). The
//     inserted value is truncated to `size` bits via Extract; bits
//     above `size` in `expr` are dropped (documented approximation —
//     p-code bitrange writes are defined only over the range width).
//     Unresolvable base registers or out-of-range bit offsets are lift
//     diagnostics, never silent miscompiles.
//
// REGISTER/ABI MODEL (v3)
// -----------------------
// Specs WITH 'define space'/'define register' declarations get a real
// register model: SleighSpec::spaces/registers/contexts record the
// declarations, ArchInfo::regs is populated with one RegisterInfo per
// varnode (id = kSleighRegIdBase + declaration index), and bound operand
// vars / direct register references lift to those ids. Registers
// declared in a register-type space NAMED "fp" are marked isFp=true
// (they print/behave as the double-precision FP file — see
// SleighSpec::registerIsFp); every other varnode stays isFp=false —
// SLEIGH varnodes otherwise carry no type info in this subset. The CallingConv stays
// empty UNLESS a .cspec was loaded with the spec (v6 — see the CSPEC
// section): .cspec files (argument registers, stack pointer, return
// register) are a separate Ghidra artifact, parsed by
// parseSleighCspec / the *WithCspec entry points.
// Specs WITHOUT register declarations behave exactly as v2: empty
// RegisterFile, synthetic operand/local/temp ids.
//
// ROADMAP (next slices)
// ---------------------
//  1. Remaining p-code ops (FLOAT_CEIL/FLOOR/ROUND need new IR ops,
//     CPUI_*, CALLOTHER, MULTIEQUAL, PUSHDATA) + per-space LOAD/STORE
//     addressing ('space:offset' varnode syntax in constructors).
//  2. Constructor argument lists + context (size=) matching so real
//     Ghidra .slaspec/.sinc files parse unmodified; .cspec calling
//     conventions to fill ArchInfo::conv.
//  3. .sla binary cache (compiled specs) so real Ghidra specs for
//     MIPS32/PPC/TriCore/Xtensa can be consumed without re-parsing.
//  4. Constructor specificity ordering + multi-token (prefix) ISAs,
//     top-level 'with' blocks / parameterized 'macro' definitions /
//     the real five-section constructor syntax, 'define pcodeop'
//     semantics, lift use of 'attach names'/'attach values' tables,
//     and stack-passed <addr> pentry support in CallingConv.

#include "dc/arch_backend.hpp"
#include "dc/result.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace dc::sleigh {

// One field of a token: `width` bits ending at LSB position `lsb`.
// `fixed` (when hasFixed) constrains the extracted value to `fixedValue`.
struct FieldDef {
    std::string name;
    uint32_t width = 0;
    uint32_t lsb = 0;
    bool hasFixed = false;
    uint64_t fixedValue = 0;
};

// `define token` — a bit-layout template of `sizeBytes` bytes placed at
// `offset` (v1 requires offset == 0 for the instruction token; other
// offsets are rejected).
struct TokenDef {
    std::string name;
    uint32_t offset = 0;
    uint32_t sizeBytes = 0;
    std::vector<FieldDef> fields;  // declaration order = MSB-first layout

    const FieldDef* field(std::string_view name) const;
    // Extract one field's value from a raw token word (raw is already
    // endian-normalized to a uint64).
    uint64_t extract(uint64_t raw, const FieldDef& f) const;
};

// Delay-slot mode for one pattern — a dc-sleigh SUBSET EXTENSION (real
// SLEIGH has no such pattern item; delay slots there are a .sla-level
// constructor concern). Meaningful only when SleighSpec::delaySlotBytes
// != 0. Declared with the pattern item `delay always|likely|none`.
enum class SleighDelayMode : uint8_t {
    Unspecified,  // -> Always when the spec enables delay slots
    Always,       // delay slot always executes (beq, j, jal, jr ra, ...)
    Likely,       // branch-likely: delay slot nullified when not taken
    None,         // explicit opt-out: no delay slot for this pattern
};

// `define pattern` — one constructor: a mnemonic, the token it matches,
// fixed field constraints, and the operand fields extracted in order.
struct InsnPattern {
    std::string name;
    std::string tokenName;
    size_t line = 0;  // source line of 'define pattern' (diagnostics)
    std::string file; // source file label ("" for in-memory text)
    SleighDelayMode delaySlot = SleighDelayMode::Unspecified;
    // (field name, required value) constraints checked against the
    // token's extracted field values.
    std::vector<std::pair<std::string, uint64_t>> fixes;
    // Operand fields, in declaration order — the decoded operand list.
    std::vector<std::string> operandFields;
    // Subset of operandFields marked `reg <field>`: register references
    // for the p-code lifter (synthetic reg ids) instead of immediates.
    std::vector<std::string> regFields;
    // `regpair <name> <field> <bias>` items (subset extension): an
    // extra register view of an already-extracted INDEXED operand
    // field — same attach table, index = decoded value + bias. Needed
    // for pair-register operands like MIPS32 dmfc1/dmtc1, where one
    // constructor writes/reads GPR[rt] AND GPR[rt+1] but only rt is an
    // encoded field. `name` becomes a second constructor variable
    // (never a decoded operand).
    struct RegPairOperand {
        std::string name;    // ctor variable name
        std::string field;   // operandFields entry to alias
        int64_t bias = 0;    // added to the decoded index
    };
    std::vector<RegPairOperand> regPairs;
};

// A successful pattern match against instruction bytes.
struct SleighDecode {
    const InsnPattern* pattern = nullptr;
    const TokenDef* token = nullptr;
    uint64_t raw = 0;          // endian-normalized token word
    uint32_t insnBytes = 0;    // bytes consumed (= token->sizeBytes)
    std::vector<std::pair<std::string, uint64_t>> operands;
};

// ---------------------------------------------------------------------------
// Address spaces / registers / context (v3 register model)
// ---------------------------------------------------------------------------
//
// Grammar (verified against Ghidra's slghparse.y/slghscan.l — the REAL
// .slaspec syntax; these are ";"-terminated statements that may span
// multiple lines, NOT "define ... { }" blocks):
//
//   define space <name>
//       [type=(ram_space|register_space|const_space|unique_space|...)]
//       [size=<bytes>] [wordsize=<bytes>] [default] ;
//
//   define <spaceName> offset=<bytes> size=<bytes> <namelist> ;
//       — declares varnodes ("registers") inside a previously-defined
//         space. `register` in "define register ..." is the SPACE NAME,
//         not a keyword: specs write `define space register ...` first,
//         then `define register offset=0 size=4 [ r0 r1 ... ];`.
//         <namelist> is either a single name or `[ name name ... ]`
//         (may span lines); "_" entries are gaps that still consume an
//         offset slot; each subsequent name sits `size` bytes further.
//         Overlapping/repeated names are legal (x86 eflags/rflags).
//
//   define context <varnode>
//       <field> = (<lowbit>,<highbit>) [signed] [noflow] [hex|dec] ... ;
//       — declares context bits packed in one varnode (usually a
//         register). (low,high) is an INCLUSIVE bit range. The named
//         varnode's register is flagged isContext.
//
//   attach variables <fieldlist> <registerlist> ;
//       — maps constructor operand/field names to register VALUE
//         TABLES (the real SLEIGH operand->register binding): the
//         register list is shared by every listed field and the
//         field's decoded integer value selects the entry at that
//         position ('_' = gap). Recorded on SleighSpec::varAttach;
//         applied when a pattern's 'reg <field>' operand (or an
//         attach-bound field) is resolved — see the v7 notes below.
//
// 'define bitrange', 'define pcodeop', 'attach names'/'attach values',
// top-level 'with' blocks, parameterized 'macro name(args) { }'
// definitions, and the real five-section constructor syntax are parsed
// only to the extent documented in the v5 notes above (or rejected with
// a line-numbered diagnostic).

enum class SpaceType : uint8_t {
    Ram,        // type=ram_space (or short form ram)
    Register,   // type=register_space (or short form register)
    Const,      // type=const_space / const
    Unique,     // type=unique_space / unique
    Other,      // any other recorded *_space type
};

struct SleighSpace {
    std::string name;
    SpaceType type = SpaceType::Other;
    std::string typeName;        // raw type= spelling ("" = unspecified)
    uint32_t addrSizeBytes = 0;  // size= attr (bytes needed to address the
                                 // space); 0 = unspecified -> addrBits/8
    uint32_t wordSizeBytes = 1;  // wordsize= attr (bytes per addressed unit)
    bool isDefault = false;
    size_t line = 0;
    std::string file;
};

// One named varnode ("register") inside a space. `offset` is a BYTE
// offset within the space; consecutive names in one define statement
// step by `sizeBytes`.
struct SleighRegister {
    std::string name;
    std::string space;        // owning SleighSpace::name
    uint64_t offset = 0;      // byte offset within the space
    uint32_t sizeBytes = 0;   // declared varnode size
    bool isContext = false;   // named as the varnode of a 'define context'
    uint32_t irId = 0;        // stable IR register id (kSleighRegIdBase+n)
    size_t line = 0;
    std::string file;
};

// One context bit-field inside a 'define context' statement.
struct SleighContextField {
    std::string name;
    uint32_t lowBit = 0;    // inclusive low bit index
    uint32_t highBit = 0;   // inclusive high bit index
    bool signExt = false;   // 'signed' qualifier
    bool flow = true;       // 'noflow' clears this
    bool hex = true;        // 'dec' clears this
};

struct SleighContextDef {
    std::string registerName;  // varnode holding the context bits
    std::vector<SleighContextField> fields;
    size_t line = 0;
    std::string file;
};

// `define bitrange <name> = <reg>[<loBit>,<sizeBits>] ... ;` — a named
// sub-range of an existing register (usually a status flag). `loBit` is
// the least-significant-bit index within the base register and
// `sizeBits` the range width in bits (Ghidra doc 4.5). Byte-aligned
// ranges are synthesized into `registers`; the rest are recorded only.
struct SleighBitRange {
    std::string name;
    std::string registerName;  // base SleighRegister::name
    uint32_t loBit = 0;
    uint32_t sizeBits = 0;
    size_t line = 0;
    std::string file;
};

// `attach variables <fieldlist> <registerlist> ;` — REAL SLEIGH
// semantics (verified against Ghidra specs like x86's ia.sinc and the
// sleigh_context doc): the register list is a VALUE TABLE shared by
// EVERY field in the field list; the field's decoded integer value
// selects the register at that position ('_' entries are gaps that
// still occupy a slot). One SleighAttachVariables record is stored per
// field, each carrying the whole shared table.
struct SleighAttachVariables {
    std::string field;
    std::vector<std::string> regs;  // shared value->register table
    size_t line = 0;
    std::string file;
};

// `attach names <fieldlist> [ "display" ... ] ;` — per-field table of
// display strings (positional: field value i -> names[i]). "_"/short
// lists leave later values unspecified (stored as empty strings).
struct SleighAttachNames {
    std::string field;
    std::vector<std::string> names;
    size_t line = 0;
    std::string file;
};

// `attach values <fieldlist> [ <int> ... ] ;` — per-field table of
// constant values (positional; ints may be macro names / signed).
struct SleighAttachValues {
    std::string field;
    std::vector<int64_t> values;
    size_t line = 0;
    std::string file;
};

// ---------------------------------------------------------------------------
// p-code constructor AST (structural parse — see header doc for the
// statement grammar and the identifier resolution order)
// ---------------------------------------------------------------------------

// p-code operation codes covered by the v2 subset. POp::Unknown keeps
// the original spelling in PExpr::opName so lift-time diagnostics can
// name it; POp::UserOp marks an identifier that resolved to another
// constructor (real SLEIGH "user-defined op" — rejected at lift time).
enum class POp : uint32_t {
    Unknown,
    Copy, Load, Store,
    IntAdd, IntSub, IntMult, IntDiv, IntSDiv, IntRem, IntSRem,
    // NOTE: p-code INT_NEGATE is BITWISE NOT (~v0) and INT_2COMP is
    // arithmetic negation (-v0) — verified against the Ghidra p-code
    // reference. This matches the IR names (BitNot vs Neg); v2 had them
    // backwards relative to Ghidra semantics and was fixed in v4.
    // INT_NOT is not a real p-code op; it is accepted as an alias for
    // the same BitNot mapping.
    IntNegate, IntNot, Int2Comp,
    IntAnd, IntOr, IntXor,
    IntEqual, IntNotEqual,
    IntLess, IntSLess, IntLessEqual, IntSLessEqual,
    IntZExt, IntSExt, IntLeft, IntRight, IntSRight,
    IntCarry, IntSCarry, IntSBorrow,
    PopCount, LZCount,
    Piece, SubPiece,
    Int2Float, Float2Float, Trunc,
    FloatAdd, FloatSub, FloatMult, FloatDiv,
    FloatNeg, FloatAbs, FloatSqrt,
    // dc-sleigh SUBSET EXTENSIONS (not real p-code ops): min/max and
    // fp-classify on float-VALUED operands, mapped to the IR's
    // FMin*/FMax* BinOps and FClass* UnOps (same 4->*S / 8->*D width
    // rule as the other FLOAT_* ops).  MIPS32r6 fmin/fmax are IEEE
    // 754-2008 minNum/maxNum — a NaN operand yields the OTHER operand,
    // matching the IR helpers; the only divergence is the both-NaN
    // case (hardware returns the fs NaN payload, IR yields the
    // canonical NaN) — a documented approximation.
    //   FLOAT_MIN(a,b) -> BinOp::FMinS/FMinD
    //   FLOAT_MAX(a,b) -> BinOp::FMaxS/FMaxD
    //   FLOAT_CLASS(a) -> UnOp::FClassS/FClassD (int32 bitmask result)
    FloatMin, FloatMax, FloatClass,
    FloatEqual, FloatNotEqual, FloatLess, FloatLessEqual, FloatNan,
    // dc-sleigh SUBSET EXTENSIONS (not real p-code ops): raw IEEE-754
    // bit-reinterpret moves between the integer and floating-point
    // "views" of a 32/64-bit value. Real SLEIGH expresses these as a
    // plain COPY between differently-typed varnodes/spaces; this
    // subset's varnodes carry no type, so specs spell them explicitly:
    //   FMV_XW(x) -> UnOp::FMvXW  (float bits -> int32/64 bits)
    //   FMV_WX(x) -> UnOp::FMvWX  (int32/64 bits -> float)
    // Used to feed bit-pattern FP registers into FLOAT_* ops (whose
    // operands are float-VALUED) and back. Unary, no width rule.
    FmvXW, FmvWX,
    // dc-sleigh SUBSET EXTENSIONS (not real p-code ops): IEEE-754
    // copysign on float-VALUED operands, mapped to the IR's
    // FSGnj*/FSGnjn*/FSGnjx* BinOps (width rule like FLOAT_*: 4 -> *S,
    // 8 -> *D). Needed by specs whose FP registers hold double VALUES
    // (the "fp" register space — see registerIsFp): bit-pattern
    // Xor/And cannot express fneg/fabs there.
    //   FLOAT_SGNJ(a,b)  -> copysign(a, b)
    //   FLOAT_SGNJN(a,b) -> copysign(a, -b)
    //   FLOAT_SGNJX(a,b) -> copysign(a, sign(a) XOR sign(b))
    FloatSgnj, FloatSgnjn, FloatSgnjx,
    // dc-sleigh SUBSET EXTENSION (not a real p-code op): fused
    // multiply-add, mapped to the IR's ternary Fma node.
    //   FLOAT_FMA(fmaOp, a, b, c) -> Expr::makeFma(fmaOp, w, a, b, c)
    // fmaOp is an Imm literal in 0..3 (the IR's encoding:
    // 0=a*b+c, 1=a*b-c, 2=c-a*b, 3=-(a*b+c) — see ir.hpp); a/b are the
    // multiplicands, c the addend. Width w is taken from the SECOND
    // argument's varnode size (4 -> single/fmaf, 8 -> double/fma), same
    // rule as the FLOAT_* ops; arg0 is the variant selector, not an
    // operand.
    FloatFma,
    // dc-sleigh SUBSET EXTENSION (not a real p-code op): ternary
    // select, mapped to the IR's Select node.
    //   SELECT(cond, then, else) -> Expr::makeSelect(cond, then, else)
    // cond is any int-valued 0/1 expression (fcc flag, INT_EQUAL, an
    // INT_AND'd bit test, ...); then/else may be integer- or
    // float-valued — the IR Select carries no width tag, each arm's
    // own expression determines its precision. Needed by specs whose
    // FP registers are float-valued (the "fp" space) for conditional
    // moves/selects (MIPS movf/movt/movz/movn, r6 sel/seleqz/selnez)
    // that real SLEIGH expresses with if/else constructor syntax this
    // subset does not have.
    Select,
    // dc-sleigh SUBSET EXTENSIONS (not real p-code ops): 64-bit raw
    // IEEE-754 bit move and FP-domain round-to-integral ops, mapped to
    // the IR's FMvDX / FTruncD / FCeilD / FFloorD / FRoundD UnOps.
    //   FMV_DX(x)     -> UnOp::FMvDX   (int64 bits -> double bits,
    //                    fmv.d.x raw reinterpret — NO numeric convert)
    //   FLOAT_RINT(x) -> UnOp::FRoundD (round to nearest, ties-to-even
    //                    = C nearbyint/rint; the FPSCR RN default)
    //   FLOAT_RINTZ(x)-> UnOp::FTruncD (round toward zero = C trunc)
    //   FLOAT_RINTP(x)-> UnOp::FCeilD  (round toward +inf = C ceil)
    //   FLOAT_RINTM(x)-> UnOp::FFloorD (round toward -inf = C floor)
    // All are unary and DOUBLE-ONLY: the operand varnode must be 8
    // bytes (the IR has no *S round variants and FMvDX is the 64-bit
    // move); any other width is a lift diagnostic. The real p-code
    // FLOAT_CEIL/FLOAT_FLOOR/FLOAT_ROUND stay unmapped (FLOAT_ROUND's
    // tie-breaking is not the FPSCR-RN ties-to-even FRoundD models;
    // CEIL/FLOOR remain Unknown for lack of *S variants).
    FmvDX, FloatRint, FloatRintZ, FloatRintP, FloatRintM,
    BoolAnd, BoolOr, BoolXor, BoolNegate,
    Branch, Call, CallInd, Return,
    UserOp,
    // dc-sleigh SUBSET EXTENSIONS (appended; not real p-code ops):
    // 32-bit integer ops the v2 subset lacked:
    //   INT_MULH(a,b)  -> BinOp::MulH   (signed x signed, high 32)
    //   INT_MULHU(a,b) -> BinOp::MulHU  (unsigned x unsigned, high 32)
    //   INT_REV8(a)    -> UnOp::Rev8    (32-bit byte reverse / bswap)
    // Needed by the PPC spec (mulhw/mulhwu product-high, lwbrx/stwbrx
    // byte-reversed memory accesses).
    IntMulH, IntMulHU, IntRev8,
    // dc-sleigh SUBSET EXTENSION (appended; not a real p-code op):
    // the FMV_DX inverse — raw IEEE-754 double bit pattern -> int64.
    //   FMV_XD(x) -> UnOp::FMvXD  (double bits -> int64 raw reinterpret
    //                    — NO numeric convert; result is int-valued)
    // Unary, double-only operand (8-byte varnode), no width rule —
    // mirrors FMV_DX. Needed by the MIPS32 spec's dmfc1/dmtc1/
    // mfhc1/mthc1 64-bit GPR<->FPR moves.
    FmvXD,
};

struct PExpr;
using PExprPtr = std::shared_ptr<const PExpr>;

// One p-code operand: an immediate, a constructor variable (resolved to
// an index into ConstructorDef::vars), or a nested op call.
struct PArg {
    enum class Kind : uint8_t { Imm, Var, Expr, UserOp, Bad } kind =
        Kind::Imm;
    int64_t imm = 0;        // Kind::Imm
    int32_t var = -1;       // Kind::Var -> ConstructorDef::vars index
    PExprPtr expr;          // Kind::Expr -> nested op call
    std::string name;       // original text (diagnostics / UserOp)
};

// One p-code expression: `OP(arg, ...)` or, for op==Copy with a single
// arg, a bare atom (var/imm/nested expr).
struct PExpr {
    POp op = POp::Unknown;
    std::string opName;      // original op spelling (diagnostics)
    std::vector<PArg> args;
};

enum class PStmtKind : uint8_t {
    LocalDecl,  // optional init -> Assign at that program point
    With,       // `with <var> <expr>` propagation hint: resolved like
                // Assign but emits NO IR (see header doc)
    Assign,     // dst = expr
    Store,      // STORE(addrExpr, valArg)
    Branch,     // BRANCH / BRANCHIND (target)
    CBranch,    // CBRANCH(cond, target): cond -> expr (Copy-wrapped),
                // target -> storeVal (PArg, must be Imm at lift)
    Call,       // CALL / CALLIND (callee + callArgs)
    CCode,      // CCALL / CCALLIND(cond, target[, args...]): cond -> expr
                // (Copy-wrapped), target -> storeVal (PArg, Imm = direct
                // call else indirect), callArgs -> trailing args
    Return,     // RETURN(value)
};

struct PStmt {
    PStmtKind kind = PStmtKind::Assign;
    std::string dstName;     // Assign/LocalDecl: var name (resolved post-parse)
    int32_t dst = -1;        // resolved ConstructorDef::vars index
    PExpr expr;              // Assign rhs / Branch / Call callee / Return value
    PArg storeVal;           // Store only: value operand
    std::vector<PArg> callArgs;  // Call only: trailing args
    uint32_t localSize = 0;  // LocalDecl only: declared size in bytes
    size_t line = 0;
    std::string file;
};

// A variable visible inside one constructor body.
enum class PVarKind : uint8_t {
    OperandReg,  // pattern 'reg' field -> register (real or synthetic id)
    OperandImm,  // other pattern operand field -> Imm of extracted value
    Local,       // 'local name : nbytes' declaration
    Temp,        // implicit temp created by an assignment LHS
    Register,    // direct reference to a 'define register' varnode
                 // (constructor used the register name as an identifier)
    BitRange,    // NON-byte-aligned 'define bitrange' name: recorded
                 // with the base register index + bit offsets; lift
                 // lowers reads to Extract(base, loBit, sizeBits) and
                 // writes to a read-modify-write Concat/Extract
                 // sequence on the base register (v7). Byte-aligned
                 // bitranges never reach this kind — they are
                 // synthesized into `registers`.
    Pc,          // built-in 'pc' pseudo-varnode: reads lower to
                 // Imm(current instruction address) so pc-relative
                 // branch targets constant-fold through the usual
                 // makeBin/makeUn Imm folding (v10). NOT a register:
                 // writes are a lift diagnostic.
};

struct PCtorVar {
    std::string name;
    PVarKind kind = PVarKind::Temp;
    uint32_t sizeBytes = 4;   // Local: declared; Register/OperandReg bound
                              // to a SleighRegister: its sizeBytes;
                              // unbound OperandReg/Temp: addrBits/8;
                              // OperandImm: max(1, ceil(fieldWidth/8))
    int32_t operandIndex = -1;  // Operand*: index into pattern.operandFields
    std::string fieldName;       // Operand*: token field name (value lookup)
    int32_t regIndex = -1;       // OperandReg/Register/BitRange: index
                                 // into SleighSpec::registers
                                 // (-1 = synthetic / none / indexed)
    // OperandReg only, v7: non-empty => the operand's DECODED field
    // value indexes this table of spec.registers indices (one entry
    // per 'attach variables' register-list slot; -1 = '_' gap or a
    // name that did not resolve to a register). Empty => fixed
    // name/attach binding via regIndex or the synthetic id.
    std::vector<int32_t> regIndexTable;
    // OperandReg only, subset extension ('regpair' pattern items):
    // bias added to the decoded field value before indexing
    // regIndexTable — MIPS32 dmfc1/dmtc1's GPR[rt+1] pair half. 0 for
    // ordinary operands.
    int64_t regIndexBias = 0;
    // PVarKind::BitRange only: bit offset + width within the base
    // register named by regIndex.
    uint32_t bitLoBit = 0;
    uint32_t bitSizeBits = 0;
};

// `define constructor <name> { ... }` — bound post-parse to the pattern
// of the same name (ConstructorDef::pattern).
struct ConstructorDef {
    std::string name;
    size_t line = 0;
    std::string file;
    std::vector<PCtorVar> vars;    // operands first, then locals, then temps
    std::vector<PStmt> stmts;
    const InsnPattern* pattern = nullptr;  // set during final validation
};

// Synthetic register-id bases for sleigh vars (see header doc). These
// sit above the FP range (0x4000+) and below nothing architectural —
// Reg nodes with these ids print as pseudo-registers.
constexpr uint32_t kSleighOperandRegBase = 0x7000;  // + operand index
constexpr uint32_t kSleighLocalRegBase = 0x7800;    // + vars index
constexpr uint32_t kSleighTempRegBase = 0x8000;     // + vars index
// IR ids assigned to 'define register' varnodes, in declaration order.
// Above all synthetic bases; registered in ArchInfo::regs.
constexpr uint32_t kSleighRegIdBase = 0x9000;

// One <prototype> inside <default_proto> of a .cspec (see the CSPEC
// section below for the covered XML subset).
struct SleighCspecProto {
    std::string name;        // <prototype name="..."> (e.g. "__cdecl")
    std::string extrapop;    // raw extrapop attribute ("0", "unknown", ...)
    int64_t stackshift = 0;  // stackshift attribute (bytes)
    // Register NAMES in document order, resolved lazily by archInfo().
    std::vector<std::string> intInputs;   // <input> general-purpose regs
    std::vector<std::string> fpInputs;    // <input> float-storage regs
    std::vector<std::string> intOutputs;  // <output> general-purpose regs
    std::vector<std::string> fpOutputs;   // <output> float-storage regs
    std::vector<std::string> killedByCall;  // <killedbycall> reg names
    std::vector<std::string> unaffected;    // <unaffected> reg names
    // <input> pentries with an <addr space="stack" offset="N"/> child
    // and NO <register> child: stack-passed parameter offsets in
    // document order (v7, recorded only — conv has no stack model).
    std::vector<int64_t> stackArgs;
    size_t line = 0;         // 1-based XML line of <prototype>
};

// Parsed .cspec. `hasCspec` on SleighSpec distinguishes "no .cspec was
// loaded" from "a .cspec with no usable entries was loaded".
struct SleighCspec {
    // <data_organization> (0 = attribute absent).
    uint32_t pointerSizeBytes = 0;
    uint32_t machineAlignment = 0;
    uint32_t defaultAlignment = 0;
    uint32_t defaultPointerAlignment = 0;
    // <funcptr align="N"/> (0 = absent).
    uint32_t funcptrAlign = 0;
    // <stackpointer>: register NAME + space name (growth attrs recorded).
    std::string stackPointerReg;
    std::string stackPointerSpace;
    bool stackGrowsPositive = false;    // growth="positive"
    bool stackReverseJustify = false;   // reversejustify="true"
    // <returnaddress>: varnode child. returnAddressIsRegister selects
    // the <register name> form (-> conv.linkRegister); otherwise the
    // raw (space,offset,size) triple is recorded for diagnostics only.
    bool hasReturnAddress = false;
    bool returnAddressIsRegister = false;
    std::string returnAddressReg;
    std::string returnAddressSpace;
    uint64_t returnAddressOffset = 0;
    uint32_t returnAddressSize = 0;
    std::vector<SleighCspecProto> protos;
};

// Parsed .slaspec subset. Immutable after parseSleighSpec() returns;
// share via const SleighSpec& (the backend does not copy it).
struct SleighPspec;  // defined in the PSPEC section below
struct SleighSpec {
    bool bigEndian = false;
    uint32_t alignment = 1;
    uint32_t addrBits = 32;
    // `define delay_slot = <bytes>` (v11): the architecture executes the
    // instruction AFTER a control-flow insn before transferring control
    // (MIPS32 delay slots). 0 = disabled (default; every pre-v11 spec).
    // When nonzero it must be >= the largest token size so one delay
    // insn always fits; it also extends maxInsnBytes()'s fetch window
    // so decode() can capture the delay insn's bytes. Per-pattern
    // annulment (branch-likely) is declared by the `delay` pattern item.
    uint32_t delaySlotBytes = 0;
    std::vector<TokenDef> tokens;
    std::vector<InsnPattern> patterns;
    std::vector<ConstructorDef> constructors;
    // Macro constants from 'define <NAME> = <constexpr>' / '@define'.
    std::unordered_map<std::string, uint64_t> macros;
    // Register model (v3): spaces, varnodes, context defs, and the
    // 'attach variables' operand->register bindings. Empty for specs
    // without register declarations (synthetic-id fallback applies).
    std::vector<SleighSpace> spaces;
    std::vector<SleighRegister> registers;
    std::vector<SleighContextDef> contexts;
    // 'define bitrange' declarations (v5). Byte-aligned entries are
    // ALSO synthesized into `registers` during parse.
    std::vector<SleighBitRange> bitranges;
    // 'define pcodeop <name>' user-operation declarations (v5).
    std::vector<std::string> pcodeops;
    // 'attach variables' field->shared-register-table bindings (v7;
    // the field's decoded VALUE indexes the table — see
    // SleighAttachVariables). Recorded one entry per field.
    std::vector<SleighAttachVariables> varAttach;
    // 'attach names' / 'attach values' field->table bindings (v5;
    // recorded positionally, unused by lift).
    std::vector<SleighAttachNames> attachNames;
    std::vector<SleighAttachValues> attachValues;
    // .cspec compiler spec (v6): populated only by the *WithCspec /
    // parseSleighSpecFile entry points that load a .cspec — plain
    // parseSleighSpec*/parseSleighSpecFile-without-cspec leave
    // hasCspec=false and archInfo().conv empty as before.
    bool hasCspec = false;
    SleighCspec cspec;
    // Optional .pspec processor-spec data (v9): attached post-parse
    // when the spec was loaded through .ldefs/.pspec or a sibling
    // .pspec file (see the PSPEC section below for the applied
    // subset). shared_ptr because SleighPspec is declared later in
    // this header; null = no pspec.
    std::shared_ptr<SleighPspec> pspec;

    const TokenDef* tokenByName(std::string_view name) const;
    const InsnPattern* patternByName(std::string_view name) const;
    const ConstructorDef* constructorByName(std::string_view name) const;
    const SleighSpace* spaceByName(std::string_view name) const;
    // First register with this name, preferring register-type spaces,
    // then declaration order. nullptr when absent.
    const SleighRegister* registerByName(std::string_view name) const;
    // Index into `registers` (same preference order), -1 when absent.
    int32_t registerIndexByName(std::string_view name) const;
    // First 'define bitrange' entry with this name, nullptr when absent.
    const SleighBitRange* bitrangeByName(std::string_view name) const;
    // True when `name` was declared by 'define pcodeop'.
    bool pcodeopByName(std::string_view name) const;
    // True when registers[regIndex] is an FP-file varnode: declared in a
    // register-type space NAMED "fp" (the dc-sleigh FP-register-file
    // convention — see the FLOAT width/FP-load notes in the header).
    // archInfo() marks such registers isFp (they behave as the
    // double-precision FP file — see the FLOAT width/FP-load notes in
    // the header), and
    // the lifter tags LOADs into / STOREs out of them fpSize so FP
    // accesses print `*(float|double*)`. Integer register spaces
    // ("register", "cop1"-style names that are not exactly "fp") are
    // unaffected.
    bool registerIsFp(size_t regIndex) const;

    // Match instruction bytes against the pattern table. `bytes` is the
    // remaining stream at pc; patterns whose token needs more bytes than
    // available are skipped. Returns false when nothing matches.
    // First match in declaration order wins (see file header).
    bool decode(std::span<const uint8_t> bytes, SleighDecode& out) const;

    // Render "mnemonic f0=v0 f1=v1 ..." (decimal values). Deterministic
    // format used by formatDecoded(); e.g. "add rd=5 rs=3 rt=2".
    std::string format(const SleighDecode& d) const;

    // Build the IArchBackend-facing descriptor: addrBits from the spec,
    // RegisterFile from 'define register' varnodes. When hasCspec is
    // set, CallingConv is filled from the FIRST <prototype>: int/fp
    // argument registers in <input> order, retReg/fpRetReg from the
    // first <output> register of each class, stackPointer from
    // <stackpointer>, linkRegister from a <register>-form
    // <returnaddress>, and callerSaved/calleeSaved from
    // <killedbycall>/<unaffected>. Register names that do not resolve
    // to a 'define register' varnode are dropped; intRegCount/fpRegCount
    // stay 0 because sleigh IR ids are sparse (kSleighRegIdBase+n), not
    // a contiguous 1..N file.
    ArchInfo archInfo() const;
};

// ---------------------------------------------------------------------------
// .cspec compiler-spec support (v6)
// ---------------------------------------------------------------------------
//
// Real Ghidra .cspec files are XML documents with a <compiler_spec>
// root — NOT the ';'-terminated define grammar of .slaspec (the
// "define <rax> RAX" text form never existed; pairing between a
// .slaspec and its .cspec is done by .ldefs compiler entries or by
// same-basename convention). This parser covers the SUBSET that maps
// onto dc::ArchInfo::conv:
//
//   PARSED:
//     <?xml ...?> prolog, <!-- --> comments, <![CDATA[ ]]> sections
//     (skipped as text), <!DOCTYPE ...> (skipped)
//     <data_organization>: <pointer_size>, <machine_alignment>,
//       <default_alignment>, <default_pointer_alignment> values.
//       <pointer_size> is cross-checked against the spec's addrsize
//       when a cspec is merged (parseSleighSpecWithCspec /
//       parseSleighSpecFileWithCspec): a mismatch fails the parse —
//       it almost always means the wrong .cspec was paired.
//     <stackpointer register="R" space="S" [growth] [reversejustify]/>
//     <returnaddress>: a single varnode child — <register name="R"/>
//       (recorded as the link/return-address register) or
//       <varnode space="S" offset="O" size="N"/> (recorded as a raw
//       triple; the IR CallingConv cannot name stack slots, so only
//       the register form reaches conv.linkRegister)
//     <funcptr align="N"/>  (recorded only)
//     <default_proto><prototype name="..." extrapop="..." stackshift="N">
//       <input> / <output>: the ordered <pentry> list. For each pentry
//       the FIRST <register name="R"/> child is taken (later varnode
//       children — <addr>, <varnode>, join-piece <addr space="join"
//       piece1 piece2> — are ignored), EXCEPT <addr offset="N"
//       space="S"/> which is recorded on SleighCspecProto::stackArgs
//       (v7 — stack-passed params; CallingConv has no stack-slot
//       model, so recorded only). A pentry is classified FLOAT
//       when storage="float" OR metatype="float" OR extension="float";
//       storage="hiddenret" pentries (the hidden struct-return pointer,
//       e.g. AArch64 x8) are SKIPPED entirely; everything else is a
//       general-purpose entry. Register names are kept as STRINGS and
//       resolved to IR ids by SleighSpec::archInfo() via
//       registerByName — names not declared by the .slaspec are
//       silently dropped from conv (documented; real specs declare
//       every register the cspec names).
//       <unaffected> / <killedbycall>: <register name> children ->
//       calleeSaved / callerSaved id sets (varnode children skipped).
//     </prototype></default_proto>
//     Multiple <prototype> elements are all recorded; archInfo() uses
//     the FIRST one (Ghidra treats default_proto as the default model).
//
//   IGNORED (skipped, never an error): every other element —
//   <global>, <prefersplit>, <callfixup> (incl. its CDATA pcode),
//   <readonly>, <properties>, <typemap>, <prototype> children other
//   than input/output/unaffected/killedbycall, and all data_organization
//   children other than the four recorded attributes.
//
//   REJECTED (clean line-numbered error): non-XML input, missing
//   <compiler_spec> root, malformed tags/attributes, unclosed
//   elements, text that is not well-formed XML.
//
// The cspec carries no endianness/address-size info (that lives in the
// .slaspec/.pspec), so it never overrides spec.bigEndian/addrBits.

// Parse the dc-sleigh v2 grammar from an in-memory string. `.include`
// directives are REJECTED here (no base directory to resolve them
// against) — use parseSleighSpecWithDir / parseSleighSpecFile for specs
// that include .sinc files. On failure returns Result::failure with a
// line-numbered diagnostic; never throws on malformed input.
Result<SleighSpec> parseSleighSpec(std::string_view text);

// Parse from a string with an explicit include root: `.include "x.sinc"`
// resolves against `includeDir` (and nested includes against each
// included file's own directory). An empty includeDir rejects includes.
Result<SleighSpec> parseSleighSpecWithDir(std::string_view text,
                                          const std::string& includeDir);

// Parse a spec FILE: `.include` resolves relative to the file's
// directory. I/O failures come back as Result::error. The file (and
// every .include'd file) is sniffed for binary content first: a
// compiled .sla ("sla"+version header), an ELF object, or NUL bytes
// produce a named "not a text spec" diagnostic rather than line-N
// parse garbage.
//
// .cspec auto-discovery (v6): after the .slaspec parses, this ALSO
// looks for a same-basename sibling "<stem>.cspec" (the extension is
// replaced — spec.sl/spec.slaspec/spec.sla all map to spec.cspec; a
// path with no extension maps to "<path>.cspec"). If found it is
// parsed as a .cspec compiler spec and merged into SleighSpec::cspec;
// a malformed .cspec fails the whole parse. No sibling -> hasCspec
// stays false. Use parseSleighSpecFileWithCspec for an explicit path.
Result<SleighSpec> parseSleighSpecFile(const std::string& path);

// Spec file + EXPLICIT cspec file. cspecPath empty = same auto-
// discovery as parseSleighSpecFile; non-empty must exist and parse.
Result<SleighSpec> parseSleighSpecFileWithCspec(const std::string& path,
                                                const std::string& cspecPath);

// .slaspec text + .cspec text parsed together (in-memory variant of
// parseSleighSpecFileWithCspec; .include inside `text` still needs
// includeDir). Empty cspecText = no cspec (hasCspec stays false).
Result<SleighSpec> parseSleighSpecWithCspec(std::string_view text,
                                            const std::string& includeDir,
                                            std::string_view cspecText);

// Parse a .cspec XML compiler spec (<compiler_spec> root) from memory.
// See the "CSPEC" section above for the covered subset.
Result<SleighCspec> parseSleighCspec(std::string_view text);

// Parse a .cspec file. I/O failures come back as Result::error.
Result<SleighCspec> parseSleighCspecFile(const std::string& path);

// ---------------------------------------------------------------------------
// .pspec / .ldefs processor-spec support (v8)
// ---------------------------------------------------------------------------
//
// Ghidra's language-definition layer has THREE file kinds that are easy
// to conflate (schema verified against Ghidra master
// Framework/SoftwareModeling/data/languages/{processor_spec,
// language_definitions}.rxg and SleighLanguageProvider.java):
//
//   .pspec   "processor_spec" XML — processor-level metadata consumed
//            at PROGRAM LOAD time, NOT by the sleigh spec compiler:
//            <programcounter register>, <data_space>, <register_data>
//            (register renames/aliases/groups/hidden flags used by
//            compiler specs), <default_symbols>, <default_memory_blocks>,
//            <context_data>, <inferptrbounds>, <segmented_address>,
//            <volatile>/<incidentalcopy>/<jumpassist>/<properties>.
//            It does NOT name .slaspec/.sinc/.cspec files and cannot by
//            itself produce a SleighSpec. The loader attaches the
//            parsed pspec to the decoded spec (SlaDecodedSpec::pspec /
//            SleighSpec::pspec); the APPLIED subset is:
//              .sla path (sla_decode.cpp): register <rename> ->
//                regName()/ArchInfo display names; <programcounter> ->
//                resolved varnode + non-fatal diagnostic on p-code
//                writes to it; <data_space> -> LOAD/STORE space
//                qualification; <alias> -> name-resolution aid;
//                <default_symbols>/<default_memory_blocks> -> resolved
//                per-spec views (slaPspecSymbolAt/slaPspecBlockAt) and
//                " /* NAME */" annotations on fixed-address operands in
//                rendered mnemonics (see dc/sla_decode.hpp).
//              .slaspec path (SleighSpec::archInfo): <rename> ->
//                RegisterFile names + cspec register-name resolution.
//            hidden/volatile/group/vector_lane_sizes stay recorded-
//            only (see SlaDecodedSpec::pspec for the rationale).
//
//   .ldefs  "language_definitions" XML — THE file-list layer. Each
//            <language> element maps one language id to its files:
//            slafile="X.sla" (the COMPILED spec; Ghidra prefers the
//            sibling "X.slaspec" SOURCE when present — verified in
//            SleighLanguageProvider.getLanguageFile: findFile(dir,
//            slafile, ".slaspec") first, else the .sla binary itself),
//            processorspec="Y.pspec", and <compiler spec="Z.cspec">
//            children. endian/size/variant/id attributes describe the
//            language variant (size = address bits).
//
//   .slaspec/.sinc — the actual instruction spec, already handled by
//            parseSleighSpecFile* (this is what the .sla compiler and
//            this library consume).
//
// WHAT THIS PARSES (bounded subset, everything else skipped, never an
// error unless the XML itself is malformed):
//
//   .pspec:   <programcounter register>, <data_space space
//             [ptr_wordsize]>, <register_data><register name [rename]
//             [alias] [group] [hidden] [volatile] [vector_lane_sizes]>,
//             <default_symbols><symbol name address [size] [entry]
//             [type] [description]>, <default_memory_blocks>
//             <memory_block name start_address length [initialized]
//             [mode] [overlay] [byte_mapped_address]>. All other
//             elements (context_data, inferptrbounds, segmented_address,
//             segmentop, volatile, incidentalcopy, jumpassist,
//             properties_type, ...) are skipped with their subtrees.
//
//   .ldefs:   <language_definitions><language processor endian size
//             variant version slafile processorspec [manualindexfile]
//             id> with <description>, <compiler name spec id>,
//             <external_name> (recorded-then-skipped is NOT done —
//             external_name children are skipped entirely).
//
//   REJECTED: non-XML input, wrong/missing root element, malformed
//   tags/attributes, mismatched closes, unterminated elements, non-ws
//   text where only elements are legal.
//
// FILE RESOLUTION (.ldefs): every file reference is resolved relative
// to the .ldefs file's directory at parse time; a reference without an
// extension gets the kind's default (".sla"/".pspec"/".cspec").
// SleighLdefLanguage::specFile() applies Ghidra's rule: the
// "<stem>.slaspec" sibling of slafile when it exists on disk, else the
// slafile itself (which may be a compiled .sla — feed it to
// parseSlaFile/decodeSlaSpec, not parseSleighSpecFile).

// One <register> child of <register_data> in a .pspec. `name` is the
// name as declared; `rename` (when present) is the name the compiler
// specs and program model use instead.
struct SleighPspecRegister {
    std::string name;
    std::string rename;
    std::string alias;
    std::string group;
    bool hidden = false;
    bool isVolatile = false;
    std::string vectorLaneSizes;
};

// One <symbol> child of <default_symbols>. `address` is kept as the
// raw attribute string (Ghidra accepts hex without a 0x prefix and
// space-qualified forms — no reinterpretation is done here).
struct SleighPspecSymbol {
    std::string name;
    std::string address;
    std::string size;
    bool entry = false;
    std::string type;
    std::string description;
};

// One <memory_block> child of <default_memory_blocks>.
struct SleighPspecMemoryBlock {
    std::string name;
    std::string startAddress;
    std::string length;
    bool initialized = false;
    bool hasInitialized = false;   // distinguishes absent vs false
    std::string mode;
    bool overlay = false;
    std::string byteMappedAddress;
};

// Parsed .pspec (<processor_spec> root). See the section comment for
// the covered subset and the skip/reject contract.
struct SleighPspec {
    bool hasProgramCounter = false;
    std::string programCounter;    // <programcounter register="...">
    bool hasDataSpace = false;
    std::string dataSpace;         // <data_space space="...">
    uint64_t dataSpacePtrWordsize = 0;  // 0 = attribute absent
    std::vector<SleighPspecRegister> registers;
    std::vector<SleighPspecSymbol> defaultSymbols;
    std::vector<SleighPspecMemoryBlock> memoryBlocks;
};

// Parse a .pspec XML processor spec from memory.
Result<SleighPspec> parseSleighPspec(std::string_view text);

// Parse a .pspec file. I/O failures come back as Result::error.
Result<SleighPspec> parseSleighPspecFile(const std::string& path);

// ---- .pspec address attributes (v10) ---------------------------------
//
// <symbol address="..."> and <memory_block start_address="..."> carry
// Ghidra Address strings: "[<space>:]<hex>" where the hex part may omit
// the 0x prefix ("FFFA", "0x0000", "csreg:0x000"). Non-constant forms —
// "next" (successor-of-previous-symbol, used throughout RV32.pspec) and
// anything else unparseable — resolve to ok=false and are skipped by
// consumers. Bare digits are HEX (Ghidra's Address.toString convention),
// NOT decimal.
struct SleighPspecAddress {
    std::string space;   // "" = unqualified (the spec's data space)
    uint64_t offset = 0;
    bool ok = false;
};

// Parse one pspec address attribute. Never fails hard: unparseable or
// non-constant input yields {.ok=false}.
SleighPspecAddress parseSleighPspecAddress(std::string_view text);

// Parse a plain numeric pspec attribute (hex, optional 0x prefix —
// same convention as the address offset; used for memory_block
// length / symbol size). Returns false on empty/non-hex input.
bool parseSleighPspecNumber(std::string_view text, uint64_t& out);

// One <compiler> child of an .ldefs <language>: name/id plus the
// RESOLVED .cspec path (specFile resolved relative to the .ldefs dir).
struct SleighLdefCompiler {
    std::string name;
    std::string spec;              // resolved .cspec path
    std::string id;
};

// One <language> element of a .ldefs file, with file references
// already resolved against the .ldefs directory.
struct SleighLdefLanguage {
    std::string processor;
    std::string endian;            // "little" | "big" (raw attr)
    uint32_t addrBits = 0;         // size attr, decimal bits; 0 = absent
    std::string variant;           // "default" for most languages
    std::string version;
    std::string id;                // LanguageID, e.g. "6502:LE:16:default"
    std::string description;
    std::string slafile;           // resolved path of the slafile attr
    std::string processorspec;     // resolved path of processorspec attr
    // manualindexfile attr (v10): Ghidra's processor-manual index
    // (.idx) — documentation lookup data with no decode/lift meaning.
    // Recorded resolved like the other file refs; never consumed.
    std::string manualIndexFile;
    std::string slaspecPath;       // resolved "<stem>.slaspec" sibling
                                   // when it exists, else empty
    std::vector<SleighLdefCompiler> compilers;

    // The instruction-spec file to feed the pipeline: the .slaspec
    // source when present, else the slafile itself (compiled .sla).
    std::string specFile() const {
        return slaspecPath.empty() ? slafile : slaspecPath;
    }
    bool specIsSlaBinary() const {
        return slaspecPath.empty() &&
               slafile.size() >= 4 &&
               slafile.compare(slafile.size() - 4, 4, ".sla") == 0;
    }
};

// A parsed .ldefs file: directory + language list.
struct SleighLdef {
    std::string dir;               // directory containing the .ldefs
    std::vector<SleighLdefLanguage> languages;
};

// Parse .ldefs XML from memory. `dir` is the base directory used to
// resolve file references (pass the .ldefs file's parent directory;
// empty resolves refs verbatim with no directory prefix — filesystem
// existence checks for the .slaspec-sibling rule are then skipped and
// slaspecPath stays empty).
Result<SleighLdef> parseSleighLdefs(std::string_view text,
                                    const std::string& dir);

// Parse a .ldefs file; file refs resolve relative to its directory.
Result<SleighLdef> parseSleighLdefsFile(const std::string& path);

// Select a language from a parsed .ldefs. `variant` empty picks the
// first language whose variant is "default", else the first language;
// a non-empty variant requires an exact match. Returns nullptr when
// the list is empty or no variant matches.
const SleighLdefLanguage* selectSleighLanguage(
    const SleighLdef& ldefs, std::string_view variant);

// Full-attribute variant of selectSleighLanguage: matches ALL of the
// .opinion output tuple (processor, endian, size->addrBits, variant)
// against <language> attributes. Empty processor/endian/variant and
// addrBits==0 are wildcards; a non-empty variant requires an exact
// match, an empty variant prefers variant=="default" then first
// candidate. This is the selector an .opinion match result feeds —
// variant alone is ambiguous (x86 has "default" at both 32 and 64
// bits). Returns nullptr when nothing matches.
const SleighLdefLanguage* selectSleighLanguageFull(
    const SleighLdef& ldefs, std::string_view processor,
    std::string_view endian, uint32_t addrBits,
    std::string_view variant);

// ---------------------------------------------------------------------------
// .opinion support (v11)
// ---------------------------------------------------------------------------
//
// Ghidra's third language-layer file kind: <X>.opinion XML documents
// (root <opinions>), verified against all 28 .opinion files shipped in
// the ghidra_sleigh-12.0.4 wheel. They are NOT referenced by .ldefs and
// carry NO instruction/decode data. Schema (3-level <constraint>
// nesting, attributes verified across the real corpus):
//
//   <opinions>
//     <constraint loader="Portable Executable (PE)" compilerSpecID="windows">
//       <constraint compilerSpecID="clangwindows">          <!-- optional mid group -->
//         <constraint primary="332" secondary="clang"
//                    processor="x86" endian="little" size="32"
//                    variant="default" compilerSpecID="..."/>
//       </constraint>
//       <constraint primary="34404" processor="x86" ... />   <!-- leaf -->
//     </constraint>
//   </opinions>
//
// Semantics: a LOADER asks "for this binary's primary/secondary keys,
// which language (processor+endian+size+variant) and which compiler
// spec applies?" Each leaf <constraint> answers: primary (required —
// its presence is what makes an element a leaf; may be a comma list
// like "8,10"), optional secondary (loader-specific key: integer,
// string like "clang"/"K", or a "0b ...." bit pattern with '.'
// wildcards), and OUTPUT attributes processor/endian/size/variant
// plus compilerSpecID (leaf overrides mid group overrides loader
// group). The .ldefs <language> attributes processor/endian/size/
// variant and <compiler id> are the matching targets: an opinion hit
// tells you WHICH variant to pass to selectSleighLanguage() and WHICH
// <compiler id> to look up with findSleighLdefCompiler() — nothing in
// the .sla decode or p-code lift path consumes opinion data, so no
// opinion property is applied to SleighSpec/SlaDecodedSpec.
//
// FILE LOCATION: opinions live next to the .ldefs in the processor's
// languages dir (naming is convention — e.g. "ARM.opinion",
// "x86.opinion", "avr8.opinion" — and is NOT derivable from a single
// .ldefs language; callers locate them by directory scan or explicit
// path). parseSleighLdefs does not auto-load them.
//
// WHAT THIS PARSES: every <constraint> element, recursively; leaf
// rules are flattened into SleighOpinion::rules with the EFFECTIVE
// compilerSpecID (innermost compilerSpecID attribute wins). primary/
// secondary are kept as raw strings (they are not always numeric:
// "pwpc", "12.0", "-31132", "8,10" all occur). All other elements are
// skipped; malformed XML / wrong root / non-ws text are errors, same
// contract as the pspec/ldefs parsers.
//
// MATCHING (matchSleighOpinion): caller supplies the loader display
// name (exact match, e.g. "Executable and Linking Format (ELF)"), the
// primary key, and optionally the secondary key. A rule matches when
// loader is equal AND primary matches (comma-list aware; numeric
// equality when both sides parse as integers incl. 0x/0b, else exact
// string equality) AND (rule has no secondary OR secondary matches the
// same way, plus "0b" bit-pattern wildcard matching where '.'/'_'/
// space are wildcards/formatting). Rules that CONSTRAIN secondary are
// more specific and beat unconstrained rules regardless of document
// order (the Dalvik APK case); within each class the first match in
// document order wins. Returns nullptr on no match. Ghidra resolves
// compiler spec separately from language; multiple rules may
// legitimately match one key pair.

// One leaf <constraint> of an .opinion, flattened: `loader` and
// `compilerSpecID` carry the enclosing group context (compilerSpecID
// is the EFFECTIVE value — leaf attr, else nearest ancestor group
// attr, else the loader group's attr, else "").
struct SleighOpinionRule {
    std::string loader;              // enclosing <constraint loader="...">
    std::string compilerSpecID;      // effective compiler spec id ("" = none)
    std::string primary;             // raw attr (may be a comma list)
    std::string secondary;           // raw attr; meaningful iff hasSecondary
    bool hasSecondary = false;
    std::string processor;
    std::string endian;
    uint32_t size = 0;               // size attr in bits; 0 = absent
    std::string variant;
};

// A parsed .opinion: the flattened rule list in document order.
struct SleighOpinion {
    std::vector<SleighOpinionRule> rules;
};

// Parse .opinion XML from memory.
Result<SleighOpinion> parseSleighOpinion(std::string_view text);

// Parse a .opinion file. I/O failures come back as Result::error.
Result<SleighOpinion> parseSleighOpinionFile(const std::string& path);

// First rule matching (loader, primary[, secondary]) — see the section
// comment for the matching contract. Returns nullptr on no match.
const SleighOpinionRule* matchSleighOpinion(
    const SleighOpinion& opinion, std::string_view loader,
    std::string_view primary, std::string_view secondary = {});

// Find a <compiler> entry of an .ldefs <language> by its id attribute
// (the value an opinion's compilerSpecID refers to, e.g. "gcc",
// "windows"). Exact match; nullptr when absent.
const SleighLdefCompiler* findSleighLdefCompiler(
    const SleighLdefLanguage& lang, std::string_view id);

// Loader keys sniffed from an image's container header — the inputs
// .opinion matching needs, in the same form Ghidra's loaders supply
// them: `loader` is the loader display name (exact match against
// SleighOpinionRule::loader), `primary`/`secondary` the loader key
// values. ok=false means "not a recognized container" (raw/firmware/
// text formats, truncated headers) — callers then skip opinion
// matching entirely.
struct SleighLoaderKeys {
    bool ok = false;
    std::string loader;
    std::string primary;
    std::string secondary;
};

// Sniff the leading bytes of an image for ELF / PE / Mach-O loader
// keys. `head` must cover the fixed header: >= 64 bytes for thin
// ELF/Mach-O, and for PE / Mach-O fat enough to reach e_lfanew+24 /
// the chosen slice header (callers pass the first MiB or more).
//
//   ELF (32/64, either byte order): loader
//     "Executable and Linking Format (ELF)", primary = e_machine in
//     decimal, secondary = e_flags as a "0b"-prefixed 32-bit string —
//     the form .opinion bit-pattern secondaries (ARM/MIPS e_flags)
//     expect; it still parses as a plain integer for numeric rules.
//   PE/PE+ (MZ -> PE\0\0): loader "Portable Executable (PE)", primary
//     = COFF machine type in decimal (0x8664 -> "34404"). secondary =
//     the compiler-family heuristic Ghidra's PeLoader.CompilerOpinion
//     derives from the DOS stub / e_lfanew / section table / COM
//     descriptor within `head` ("clang", "golang", "visualstudio",
//     "borlandcpp", "borlanddelphi", "gcc", "cli", "unknown"); "" when
//     the bytes needed for a determination lie outside `head`.
//   Mach-O (thin, either byte order; fat picks the best slice by the
//     same preference order as BinaryImage::loadMachO — arm64 >
//     x86_64 > arm64_32 > i386 > first): loader "Mac OS X Mach-O",
//     primary = Ghidra CpuTypes.getMagicString — decimal cputype for
//     every CPU_TYPE except ARM (12), which is "12.<cpusubtype>"
//     (the ARM.opinion "12.x" keys: 12.0 all, 12.9 v7, 12.12 v7k).
//     secondary = "golang" when a load-command section name contains
//     "gopclntab"/"go_buildinfo"/".go.buildinfo" (Ghidra's
//     detectCompilerName), else "".
//   Anything else -> ok=false.
SleighLoaderKeys sleighLoaderKeysFromImage(std::span<const uint8_t> head);

// Follow-up read callback for loader-key probes: invoked ONLY when a PE
// secondary (compiler-family) probe needs file bytes that lie outside
// `head` — e.g. section raw data past the caller's head window. `off`
// is an absolute file offset (head always covers [0, head.size())),
// `size` the wanted byte count (probes only ever request small bounded
// windows: a section-table entry, the ~103-byte Go build-id note, the
// first <=512 bytes of .data, the 72-byte COR20 header). Return false
// on I/O failure; `out` may hold FEWER than `size` bytes at EOF — the
// probe then treats the missing tail as absent, exactly like a
// truncated `head`. The callback is never invoked for ELF or Mach-O
// keys, and never when the data genuinely isn't there (a failed or
// short fetch simply yields "" secondary — the never-guess policy is
// unchanged).
using SleighImageFetch =
    std::function<bool(uint64_t off, uint64_t size,
                       std::vector<uint8_t>& out)>;

// sleighLoaderKeysFromImage with a fetch callback for the out-of-head
// PE secondary probes described above. With an empty callback (or
// none) the behavior is identical to sleighLoaderKeysFromImage: any
// determination needing bytes outside `head` yields secondary="".
SleighLoaderKeys sleighLoaderKeysFromImageFetch(
    std::span<const uint8_t> head, const SleighImageFetch& fetch);

// .opinion auto-discovery result: `rule` is a COPY (it does not alias
// any parsed file); `language`/`compiler` point into `ldefs` and stay
// valid for its lifetime. `compiler` is nullptr when the matched rule
// carries no compilerSpecID or names no <compiler id> of the selected
// language — the caller then keeps its default compiler choice.
struct SleighOpinionChoice {
    bool matched = false;
    SleighOpinionRule rule{};
    const SleighLdefLanguage* language = nullptr;
    const SleighLdefCompiler* compiler = nullptr;
    std::string opinionPath;   // the .opinion file the rule came from
};

// Scans `dir` — the directory holding the .ldefs (Ghidra keeps
// opinions beside it, e.g. "x86.opinion" next to "x86.ldefs") — for
// "*.opinion" files in sorted order, parses each, and returns the
// first rule matching (loader, primary[, secondary]) via
// matchSleighOpinion whose output tuple resolves to a <language> of
// `ldefs` via selectSleighLanguageFull. Files that fail to parse and
// rules whose tuple names no language in this .ldefs (or carries an
// empty processor) are skipped. matched=false means "no opinion
// influence": the caller's selection must then be byte-identical to
// the pre-opinion behavior.
SleighOpinionChoice matchSleighOpinionForLdefs(
    const SleighLdef& ldefs, const std::string& dir,
    std::string_view loader, std::string_view primary,
    std::string_view secondary = {});

// Marker syscall number emitted by liftDecoded() until the p-code
// translator lands (same convention as dc_x86's kUnsupportedSyscall).
constexpr uint32_t kSleighUnsupportedSyscall = 0xffff;

// ---------------------------------------------------------------------------
// IArchBackend adapter
// ---------------------------------------------------------------------------
//
// One SleighBackend per parsed spec — specs are dynamic, so there is no
// process-wide singleton and no backendFor(ArchId::SLEIGH) registration
// in v1 (that wiring arrives with the CLI "--sleigh <file>" slice).
// The backend borrows the spec: `spec` must outlive the backend.
class SleighBackend : public IArchBackend {
public:
    explicit SleighBackend(const SleighSpec& spec) : spec_(&spec) {
        arch_ = spec.archInfo();
    }

    ArchId archId() const override { return ArchId::SLEIGH; }
    const ArchInfo& archInfo() const override { return arch_; }

    // Instruction length = token size; v1 specs declare size<=8 tokens,
    // but the pipeline contract uses these bounds for fetch windows.
    // Delay-slot specs (spec.delaySlotBytes != 0) need the window to
    // cover the branch insn PLUS its delay insn so decode() can capture
    // the delay bytes for the lift-time merge (v11).
    size_t maxInsnBytes() const override {
        size_t m = minInsnBytes();
        for (const auto& t : spec_->tokens)
            if (t.sizeBytes > m) m = t.sizeBytes;
        return m + spec_->delaySlotBytes;
    }
    size_t minInsnBytes() const override {
        size_t m = SIZE_MAX;
        for (const auto& t : spec_->tokens)
            if (!t.fields.empty() && t.sizeBytes < m) m = t.sizeBytes;
        return m == SIZE_MAX ? 1 : m;
    }

    Result<DecodedInsn> decode(std::span<const uint8_t> bytes,
                               Addr pc) const override;
    std::string formatInsn(const Insn& insn,
                           const InsnSymResolver* symResolver = nullptr)
        const override;
    LiftedInsn lift(const Insn& insn) const override;
    std::string formatDecoded(const DecodedInsn& decoded,
                              const InsnSymResolver* symResolver = nullptr)
        const override;
    LiftedInsn liftDecoded(const DecodedInsn& decoded) const override;

    // Diagnostic-carrying variant of liftDecoded(): identical translation,
    // but failures (no constructor, unresolved/unsupported p-code op, bad
    // operand) return Result::error naming the op/statement instead of
    // the opaque Syscall marker. liftDecoded() calls this and falls back
    // to the marker on failure.
    Result<LiftedInsn> liftDecodedResult(const DecodedInsn& decoded) const;

private:
    const SleighSpec* spec_;
    ArchInfo arch_;

    // pc -> consumed bytes cache backing the Insn-only hooks (the Insn
    // carrier cannot hold the operand list; see file header). Same
    // pattern as dc_x86's X64Backend.
    struct CacheEntry {
        std::vector<uint8_t> bytes;
        // Delay-slot capture (v11): when spec.delaySlotBytes != 0 and
        // the decode() fetch window reached past this insn, `delayDec`
        // is the decode of the FOLLOWING instruction (its delay slot).
        // hasDelay=false => no usable delay insn was captured.
        SleighDecode delayDec;
        bool hasDelay = false;
    };
    void remember(Addr pc, const DecodedInsn& d,
                  const SleighDecode* delay) const;
    const CacheEntry* find(const Insn& insn) const;

    // Delay-slot merge (v11; see mergeDelaySlot in sleigh_backend.cpp):
    // when a control-flow insn's lift captured a delay insn, the delay
    // insn's effects are folded into the branch's LiftedInsn and its
    // own lift must emit nothing. absorbedDelay_ records the pcs of
    // delay insns already absorbed (guarded by cacheMu_).
    void mergeDelaySlot(const DecodedInsn& decoded, const SleighDecode& m,
                        LiftedInsn& out) const;
    mutable std::unordered_set<Addr> absorbedDelay_;

    mutable std::mutex cacheMu_;
    mutable std::unordered_map<Addr, CacheEntry> cache_;
};

// Factory: returns a backend borrowing `spec` (spec must outlive it).
// Prefer stack allocation of the result's pointee in tests/tools.
std::unique_ptr<IArchBackend> makeSleighBackend(const SleighSpec& spec);

}  // namespace dc::sleigh
