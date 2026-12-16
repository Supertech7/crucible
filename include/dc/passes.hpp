#pragma once

#include "dc/program_view.hpp"
#include "dc/emit.hpp"
#include "dc/ir.hpp"

#include <functional>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {

// dc/rust.hpp — fingerprint result. Forward-declared so this header stays
// light; inferRegTypes only reads `isRust` through the pointer.
struct RustFingerprint;

// Ghidra-paramid-inspired classification of how each ABI argument
// register's *incoming* (function-entry) value is used. Computed by a
// forward may-analysis over the register IR: a register "holds the param
// value" from entry until its first definition on each path; reads while
// it holds that value are input uses, definitions while it holds an
// unread value are written-before-read (output) evidence.
struct ParamUseInfo {
    bool input = false;     // incoming value may be read before redefinition
    bool output = false;    // incoming value may be overwritten on a path
                            // where it was never read (written-before-read)
    bool address = false;   // incoming value read in a memory-address
                            // position (load/store address subtree)
    bool escapes = false;   // incoming value read at a boundary: store
                            // value, call argument/callee, return value,
                            // or an implicit ABI slot (syscall args,
                            // uncovered call/tail-call argument registers,
                            // bare-return result register)
};
using ParamUseMap = std::unordered_map<uint32_t, ParamUseInfo>;

struct Signature {
    std::vector<uint32_t> params;
    std::vector<uint32_t> locals;
    // False when a0 is never meaningfully defined (not live-in, never
    // assigned, no call/syscall/tail call): the function returns void.
    bool returnsValue = true;
    // True when the register save area + va_list walk idiom is detected:
    // the prototype appends `...`. params still lists every live-in
    // argument register so call-site arity is unchanged.
    bool variadic = false;
    // True when the function returns its value through fa0 (float/double)
    // instead of a0. params may contain FP argument registers fa0..fa7;
    // they form an independent sequence appended after the integer params
    // (the ABI allocates integer and FP arguments separately).
    bool fpReturn = false;
    // Per-ABI-register parameter-use classification, filled by
    // analyzeSignature via classifyParamUses. Covers a0..a7 and fa0..fa7;
    // the flags are may-facts about each register's incoming (function
    // entry) argument value — ranking evidence, not verdicts. Consumers
    // that only want the input-param set keep using `params`.
    ParamUseMap paramUse;
};

// Classifies the use of every ABI argument register's incoming value.
// The map always contains entries for a0..a7 and fa0..fa7; a register with
// no flags was never meaningfully used (not a parameter). `input` on an
// arg register coincides with register-level liveness at entry, so
// sig.params remains the authoritative input-parameter list — `output`,
// `address`, and `escapes` carry the extra ranking signal.
ParamUseMap classifyParamUses(const Function& fn,
                             const ArchInfo& arch = rv32Arch());

// Parameter and local-variable recovery for the register-level IR. Parameters
// are the argument registers live-in at the entry block (backward liveness
// fixpoint); SSA-based inference replaces the register model later.
Signature analyzeSignature(const Function& fn,
                        const ArchInfo& arch = rv32Arch());

// Hidden struct-return (sret) detection: true when a0 arrives as a pointer
// argument, is used as a store base (directly or through pointer copies /
// `+`/`-` derived registers), is never clobbered by a call/syscall/tail
// call or overwritten by a non-derived value, and every return yields a
// value derived from a0. `types` is the inferRegTypes result for fn — a0
// must recover a pointer type, which also vetoes scalar reads of a0.
// Callers flip Signature::returnsValue to false and keep params unchanged
// when this reports true.
bool detectSretReturn(
    const Function& fn, const Signature& sig,
    const std::unordered_map<uint32_t, std::string>* types,
    const ArchInfo& arch = rv32Arch());

// Constant/copy propagation within basic blocks plus algebraic folding and a
// simple global dead-assignment sweep.
void simplifyFunction(Function& fn, const ArchInfo& arch = rv32Arch());

// Call sites whose callee register provably holds one of several executable
// addresses: maps the address of a Call Stmt inside the analyzed Function to
// the sorted set of candidate target addresses (every member verified by
// ElfFile::isExecutableAddress). Pointers key the map because Stmt has no
// stable id; they stay valid until the Function's block/stms vectors are
// reallocated, so consume the map before further IR transforms.
using IndirectCallTargets =
    std::unordered_map<const Stmt*, std::vector<Addr>>;

// Rewrites indirect-call callees that are provably a single executable
// address on every path (must-constant propagation over the register IR)
// into Imm callees, so emission, arity, and call-graph queries see a direct
// call. When the callee register provably holds one of several (bounded)
// executable addresses instead, the call is left indirect but — if
// `multiTargets` is non-null — the full candidate set is recorded there.
// Runs on the raw lifted IR, before prepareCalls/simplifyFunction.
void resolveIndirectCallTargets(Function& fn, const ProgramView& elf,
                                IndirectCallTargets* multiTargets = nullptr,
                                const ArchInfo& arch = rv32Arch());

// Folds word-sized loads at constant addresses inside read-only data
// sections (SHF_ALLOC, non-write, non-exec, file-backed) to the file bytes.
// Must run after simplifyFunction, when address expressions have been
// constant-propagated to immediates. Narrow loads stay symbolic. When
// `widths` is non-null, every folded load that lands inside an STT_OBJECT
// records its access width there — the fold erases the access that object
// typing would otherwise see.
void foldConstDataLoads(
    Function& fn, const ProgramView& elf,
    ObjectAccessWidths* widths = nullptr,
    const ArchInfo& arch = rv32Arch());

// Path-sensitive condition folding: propagates per-register signed
// comparison facts (reg <op> imm) along CFG edges — CondJump taken/not-taken
// edges and recovered-switch case/default edges — intersected across
// predecessors. A CondJump whose condition is decided becomes an
// unconditional Jump; unreachable arms are left for the structurer to skip.
// Runs at the end of simplifyFunction.
void foldPathConditions(Function& fn, const ArchInfo& arch = rv32Arch());

// OLLVM-style control-flow unflattening: recognizes statement-free state
// dispatchers (compare chains and recovered jump tables) and retargets
// Jump predecessors whose state register is provably a constant straight
// to the dispatched arm. Per-edge sound — unproven edges are left
// untouched. Returns true when at least one edge was rewritten. Runs at
// the end of each simplifyFunctionOnce round.
bool tryUnflattenFunction(Function& fn, const ArchInfo& arch = rv32Arch());

// MBA (mixed boolean-arithmetic) deobfuscation: bounded bottom-up
// rewriter over the hash-consed Expr DAG applying exact mod-2^w
// identities (sum decompositions, boolean-triangle collapses, neg/not
// canonical forms, complement folds, immediate identities, width-aware
// constant folding). Depth-capped and fuel-limited; every rule is an
// exact identity so rewrites are sound for all inputs. `depth` is an
// internal recursion offset — callers should use the default.
ExprPtr mbaSimplifyExpr(const ExprPtr& e, const ArchInfo& arch = rv32Arch(),
                        int depth = 0);

// Applies mbaSimplifyExpr to every expression position in the function
// (assign values, store addr/value/mask, call callee/args, terminator
// cond/target/retVal/switchIndex/tailArgs) — the same coverage as
// detail::rewriteFunctionExprs. Runs once at the end of simplifyFunction;
// like the RulePool it creates no new register definitions, so it needs
// no fixpoint.
void mbaSimplifyFunction(Function& fn, const ArchInfo& arch = rv32Arch());

// Fills Stmt::syscallArgCount for modeled AArch64/x64 Linux syscalls whose
// number register (x8/rax) is a provable must-constant at the syscall site.
// Unknown numbers/paths leave -1, the conservative all-six-arguments model.
void annotateSyscallArgCounts(Function& fn, const ArchInfo& arch = rv32Arch());

// Fills Stmt::argCount and Terminator::argCount with a forward CFG fixpoint
// over argument-register writes (max join at merges, loop backedges included).
void annotateCallArgs(Function& fn, const ArchInfo& arch = rv32Arch());

// Marks Stmt::resultUsed on calls: false when a0 is dead after the call
// (backward liveness fixpoint, then a reverse walk per block). Run after
// argument counts are finalized; the emitter prints dead-result calls bare.
void markCallResults(Function& fn, const ArchInfo& arch = rv32Arch());

// Stack-frame recovery (M5): promotes constant-offset word-sized sp-relative
// accesses to named locals (local_N pseudo-registers), eliminates closed
// register save/restore pairs, and strips frame adjustments. Conservative:
// any sp use the analysis cannot model leaves the function unchanged.
// Run after simplifyFunction.
void recoverFrame(Function& fn, const ArchInfo& arch = rv32Arch());

// Write-exact dead flag-write elimination. The x64/AArch64 lazy-flag
// lifters write the flag pseudo-registers (0x600..0x605) on every ALU op,
// but condition recovery rewrites most branch conditions into direct
// comparisons, killing the reads without any register-level death: a flag
// read anywhere in the function keeps every write of it alive for a
// register-level sweep. Backward write-exact liveness (liveOutSets seed,
// terminator + implicit ABI reads, same model as the arith orphan sweep)
// removes the overwritten/unread writes. Memory-reading values are
// eligible too: inside this register class a write is always the whole
// effect of a cmp/test-class instruction, so a dead write's load is
// unobservable. Returns the number of eliminated assignments. Run late —
// after the passes whose rewrites kill the flag reads.
size_t sweepDeadFlagWrites(Function& fn, const ArchInfo& arch = rv32Arch());

// Jump-table switch recovery: recognizes an IndirectJump whose target is a
// load from base + index*4, validates every table entry against the function's
// block leaders, and (when a guarding bounds check supplies a defensible
// default) attaches switch metadata and wires the indirect CFG edges. Anything
// doubtful is left as a computed goto. Idempotent; run after simplifyFunction.
void recoverSwitches(Function& fn, const ProgramView& elf,
                    const ArchInfo& arch = rv32Arch());

// Downgrades a recovered two-target switch (one case + default) to a
// CondJump so the structurer emits if/else or a ternary instead of a
// one-case switch. Runs after recoverSwitches.
void foldTwoArmSwitches(Function& fn, const ArchInfo& arch = rv32Arch());

// Per-register type recovery (M7): classifies each register as a narrow
// integer (int8_t/uint8_t/int16_t/uint16_t), int32_t/uint32_t, or int32_t*
// from its definitions and uses. Narrow types require every definition to
// agree; uint32_t is demoted to int32_t by signed-sensitive uses; int32_t*
// requires every read to be a whole load/store address and every definition
// to be a copy of another pointer. The map covers every register mentioned
// in the function (frame-slot pseudo-registers included); unlisted registers
// default to int32_t.
// callReturns optionally maps a direct-call target address to the callee's
// recovered return type name (e.g. "uint32_t"); a0-after-call defs then
// contribute that type instead of the conservative int32_t default.
// callParams optionally maps a direct-call target address to the callee's
// recovered parameter types keyed by ABI register (a0..a7); an argument that
// is a bare Reg read contributes the callee param's type as a candidate for
// that register (uint32_t params pull unsigned-ness back through wrappers).
// rustFp optionally carries the dc::fingerprintRust() result for the image
// being analyzed: when non-null and isRust, a post-pass
// (src/passes/rust_types.cpp) rewrites pointer-typed registers that are
// tested against null into rustc niche-layout names — "Option<&T>" for the
// Option<&T>/NonNull/Box/fn pointer-niche family and "Option<bool>" for a
// byte tested against the niche value 2 — consuming dc::rustEnumLayouts().
// This is heuristic naming only (raw *const T null checks look identical);
// nullptr or isRust==false leaves the map byte-identical. Consumers that
// fingerprint the binary (PipelineContext::langInfo.rust) should pass it
// here; emit/coalesce call sites are wired by their owners.
std::unordered_map<uint32_t, std::string> inferRegTypes(
    const Function& fn, const std::unordered_map<Addr, std::string>* callReturns = nullptr,
    const std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>>* callParams = nullptr,
    std::unordered_set<uint32_t>* ptrBlocked = nullptr,
    const ArchInfo& arch = rv32Arch(),
    const RustFingerprint* rustFp = nullptr);

// SSA-version splitting for dual-use registers: `blocked` is the set of
// architectural registers that lost pointer candidacy despite address uses
// (see inferRegTypes' ptrBlocked out-param). Each SSA version of a blocked
// register that is not pinned by an implicit ABI read (bare return, tail
// call, function-leaving CondJump, or Call argCount slots without exprs)
// is rewritten to a pseudo-register (0x2000+, named `<arch>_<n>`), with
// phi merges materialized as edge copies. The result is plain register IR
// where each SSA range types independently; semantics are preserved.
// Idempotent: returns immediately if the function already contains
// pseudo-registers.
void splitRegVersions(Function& fn, const std::unordered_set<uint32_t>& blocked,
                      bool fpReturn = false,
                      const ArchInfo& arch = rv32Arch());

// SSA-version coalescing for split pseudo-registers (0x2000+): versions of
// the same architectural register with the same recovered type whose live
// ranges never overlap share one name, collapsing phi-copy noise
// (`a0_2 = a0_1` / `a0_1 = a0_2 + x` -> `a0_N = a0_N + x`). Only
// pseudo<->pseudo merges are attempted; architectural registers keep their
// names for implicit ABI reads. callReturns/callParams mirror
// inferRegTypes so grouping uses the same types the emitter will print.
void coalescePseudoRegs(
    Function& fn,
    const std::unordered_map<Addr, std::string>* callReturns = nullptr,
    const std::unordered_map<Addr,
        std::unordered_map<uint32_t, std::string>>* callParams = nullptr,
    const ArchInfo& arch = rv32Arch(),
    const RustFingerprint* rustFp = nullptr);

// Arithmetic idiom recovery on the final IR (post-split/coalesce, just
// before emission): `(x << k) + x` -> `x * (2^k+1)` and the signed
// divide-by-2^k shift sequence -> `x / 2^k` (raw Div node — makeBin would
// canonicalize it back). Must run after every pass that rebuilds
// expressions through Expr::makeBin.
void recoverArithIdioms(Function& fn, const ArchInfo& arch = rv32Arch());

// Intra-statement common-subexpression elimination: pure subexpressions
// (cost >= 3) occurring at least twice inside a single statement's value
// positions are extracted into tmp_N temporaries defined immediately
// before it. Load/store addresses, call callees, and terminator targets
// keep their shape. Intended as the last IR transform, right before
// emission; idempotent.
void eliminateCommonSubexprs(Function& fn, const ArchInfo& arch = rv32Arch());
void eliminateCrossBlockCse(Function& fn, const ArchInfo& arch = rv32Arch());

// Bounded alias-lite points-to must-analysis (src/passes/alias.cpp).
// NOT Andersen-style points-to: a per-function forward must-analysis over
// the register IR that proves, at each program point, that a register
// holds one specific abstract location:
//   Stack(off)  — the value equals the CURRENT sp register plus `off`
//                 bytes (mod the address width). `sp` itself is always
//                 Stack(0); an `sp = sp + k` redefinition rebases every
//                 Stack fact by -k, and any other sp definition drops all
//                 Stack facts (the frame anchor is gone).
//   Arg(idx,off)— the value equals the function-entry value of integer
//                 argument register idx plus `off` bytes. Seeded for every
//                 intArgReg at entry; exact for any incoming value, not
//                 just pointers.
//   Global(addr)— the value equals the absolute constant `addr` (any
//                 Imm, masked to the address width; also the result of
//                 constant Add/Sub chains).
// Loads, calls, and non-affine arithmetic yield no fact (top = unknown);
// a Select keeps a fact only when both arms agree. Meet is per-register
// must-intersection across predecessors (same discipline as cse.cpp's
// availability and detail_ssa.cpp's meetFacts); calls/syscalls clobber
// caller-saved facts, stores/calls/syscalls escape tracked pointer
// operands into a may-set `escaped` (union-joined, currently consumed
// only by stats — no must-fact depends on it).
//
// Consumer (the "different consumer" the store-to-load forwarders do not
// already cover): intra-block redundant-load elimination through resolved
// aliases. Two Load exprs with different syntax (`*(t0 + 4)` vs
// `*(sp + 12)`) dedup to the earlier destination when their addresses
// resolve to the SAME abstract location with identical width/signExt/
// fpSize and no intervening store/call/syscall or sp redefinition. A
// store clears only the facts it may clobber: an unresolved store address
// still clears everything (Stack/Arg/Global inequality alone does NOT
// prove disjointness — an Arg pointer may point into the stack frame),
// but a resolved store address keeps facts on the same base whose byte
// ranges provably do not overlap the store's (modular offset arithmetic,
// so wraparound accesses stay exact). Calls/syscalls still clear all.
//
// Soundness: every rewrite is justified by must-facts only; when the
// fixpoint fails to converge within the iteration cap the pass bails
// entirely (no rewrites), matching the #94/#117 non-convergence rule.
// Intended future consumers (not yet wired): feeding Stack/Arg/Global
// evidence into inferRegTypes pointer candidacy, canonicalizing
// sp-relative address exprs for CSE, and may-alias queries for
// store-DCE/store-fact preservation.
struct AliasStats {
    uint64_t provenFacts = 0;    // register->location must-facts at block entries
    uint64_t resolvedAddrs = 0;  // Load exprs rewritten to an earlier dst
    uint64_t escaped = 0;        // escape observations during the rewrite replay
    uint64_t nonConverged = 0;   // 1 when the fixpoint hit the iteration cap
};
AliasStats aliasLite(Function& fn, const ArchInfo& arch = rv32Arch());

// Emission aid: fissions fused body+latch blocks so `for` recovery sees the
// init/header/body/latch shape. Pure CFG fission; semantics unchanged.
void splitLoopSteps(Function& fn, const ArchInfo& arch = rv32Arch());

// Emission aid: bounded node splitting for irreducible loops. Duplicates a
// natural loop body per irreducible-entry edge so the retargeted edge enters
// a private single-entry (reducible) copy; oversized or unexpressible cases
// keep the structurer's `goto` fallback. Functions whose indirect jumps all
// resolved to enumerable switch target sets are eligible; unresolved
// computed gotos keep the fallback. Semantics-preserving.
void splitIrreducibleEntries(Function& fn, const ArchInfo& arch = rv32Arch());

// Emission aid: jump-threading reversal (tail duplication) for switch arms.
// gcc jump-threading merges switch-case if-chain tails into shared
// continuation blocks several arms enter at different depths, defeating the
// structurer's per-case cone reasoning. This pass gives every non-keeper
// arm a private copy of the partially-shared region it reaches so case
// cones become disjoint and arms can structure inline; the genuine join
// (blocks every arm reaches) stays shared and emits once after the switch.
// Semantics-preserving; budget-capped; unresolved computed gotos keep the
// honest goto fallback.
void duplicateThreadedTails(Function& fn, const ArchInfo& arch = rv32Arch());

// Emission aid: duplicates small non-postdominating switch-arm entry tails
// for reachable predecessors outside the dispatch's arm region. This reverses
// pre-switch jump-threading into entries such as x64 mode-scan default tails
// while the original entry remains the switch target. Copies are verbatim,
// share the original continuation, and are budget-capped; unresolved computed
// gotos keep the honest goto fallback.
void duplicateExternalArmEntryTails(Function& fn, const ArchInfo& arch = rv32Arch());

// Emission aid: join-arm entry splitting. Arm entries doubling as
// continuation targets (the default arm targeting the convergence block
// directly — the common gcc shape) can never establish as the switch join
// because the structurer excludes arm entries from join candidacy. This
// pass inserts an empty trampoline per such entry so the real block
// leaves the arm-entry set and the join can emit after the switch, turning
// arm-end `goto L_<join>` chains into `break`. Semantics-preserving.
void splitJoinArmEntries(Function& fn, const ArchInfo& arch = rv32Arch());

// Emission aid: folds trailing a0..a7 arg-setup assigns before a TailCall
// into Terminator::tailArgs so the emitter prints `return f(exprs)`.
void foldTailCallArgs(Function& fn, const ArchInfo& arch = rv32Arch());

// Emission aid: drops provably-redundant mask/extension operations —
// `x & imm` where every possibly-set bit of x lies inside imm, all-ones
// masks, constant-mask merges `(x & c1) & c2` -> `x & (c1&c2)`, and
// ZeroExt/low-Extract nodes whose operand already fits the slice width.
// The range proof is intra-expression and budget-capped; anything
// unproven is left untouched, so the pass is semantics-preserving and
// idempotent. Runs once right before emission; its sweep also runs
// solverDeobfuscateFunction (below) after the mask rules.
void foldRedundantMasks(Function& fn, const ArchInfo& arch = rv32Arch());

// Solver-backed expression deobfuscation (Z3): bottom-up over the
// hash-consed Expr DAG, each complex Bin/Un node in the uniform-width
// fragment {Imm, Reg, Ssa, Bin, Un, Select} is tested against a bounded
// candidate set (proper subexpressions, atom-fold Add/Xor chains,
// pairwise atom combos, Neg/BitNot wraps) and folded ONLY when Z3 proves
// `original != candidate` UNSAT — equality for every input with no
// path condition. When the unconditional proof fails, a path-sensitive
// retry (mirroring foldOpaquePredicates) retries once under the
// dominating guard chain's path condition — sound because the IR is
// per-block and the expression only evaluates where the path holds;
// vacuous (contradictory) guard chains are rejected by a path
// satisfiability check. Sat, Unknown (per-check timeout),
// untranslatable shapes, and budget exhaustion all leave the
// expression untouched. Purity is required because the fold drops
// sibling subevaluations. Per-function budgets (one lazily-created
// solver, <=64 checks at 100 ms shared between unconditional and path
// proofs, >=8-node expressions only) bound compile-time cost;
// functions without a qualifying expression never create the solver.
// Path-conditional folds carry no IR provenance mark. Runs at the end
// of foldRedundantMasks' emit-prep sweep; safe to call standalone.
void solverDeobfuscateFunction(Function& fn, const ArchInfo& arch = rv32Arch());

// Opaque predicate elimination (Z3-backed): folds a CondJump whose
// condition SmtExprTranslator lowers AND the solver proves constant for
// EVERY input — `cond != 0` UNSAT means always-false (fold to the
// fallthrough edge), `!(cond != 0)` UNSAT means always-true (fold to the
// taken edge). Unconditional proofs assert no path condition: Reg/Ssa
// leaves become fresh solver variables, so a proof holds for all inputs.
// Each Ssa version id lowers to its own variable — exact, since a
// version is one immutable value; distinct versions stay independent
// (conservative). The path-sensitive retry (dominating guard chain)
// keeps version identity consistent across guard and predicate through
// the same translator. Sat, Unknown (timeout), untranslatable
// conditions (Load/FP/Opaque/Intrinsic/CSR), and oversized expressions
// are all left untouched. Function-leaving edges fold to TailCall keeping
// argCount (internal edges reset it), matching foldPathConditions; the
// dead arm loses a predecessor for the structurer to skip. Runs once at
// emission time, before the Emitter; per-function predicate and timeout
// budgets bound solver cost.
void foldOpaquePredicates(Function& fn, const ArchInfo& arch = rv32Arch());

// Control-flow deobfuscation, emission-time CFG cleanup (three
// semantics-preserving sub-passes, all proof- or structure-based — never
// heuristic):
//  1. Dead-end chains of statement-free Jump-only blocks (every hop's
//     sole predecessor is the previous hop) are collapsed and deleted —
//     the source edge jumps straight to the chain's destination
//     (structural, no solver). Shared trampolines and fallthrough edges
//     are left alone.
//  2. A CondJump successor whose ONLY predecessor is a CondJump edge has
//     an established edge fact (cond true on the taken edge, false on the
//     fallthrough); when Z3 proves the successor's own CondJump condition
//     constant UNDER that fact, its dead arm folds exactly like an opaque
//     predicate (foldOpaquePredicates mechanics). Same proof discipline:
//     SmtExprTranslator with fresh leaf variables, wordBits(arch) width,
//     only UNSAT trusted, 100 ms per check, bounded candidates per
//     function; the successor body must not redefine any register its
//     condition reads. Ssa leaves are also proof-eligible: a version id
//     denotes one immutable SSA value, so the shared solver variable is
//     exact across the two conditions without a redefinition check.
//  3. isSwitch dispatchers indexed by Reg(r) or And(Reg(r), Imm) (the
//     mask-bounded form switch recovery emits for unguarded tables):
//     edges from predecessors whose last definition of r is an Imm
//     constant are retargeted
//     directly to the resolved case target (constant-state dispatcher
//     collapse). Non-empty dispatcher bodies are bypassed by copying
//     their statements into predecessors whose every edge reaches the
//     dispatcher; switch-source predecessors retarget per case entry.
//     When every incoming edge resolves, the provably-unreachable
//     dispatcher is deleted — bounded flattened state-machine recovery
//     (<=16 distinct states). Unresolved predecessors keep the
//     dispatcher edge.
//  4. Once every indirect terminator is a resolved isSwitch dispatch,
//     terminator-expressed reachability is exact; unreachable decoded
//     padding/dead fragments are pruned so the structurer does not emit
//     orphan labels. Unresolved computed gotos veto this final prune.
// Runs once at emission time after foldOpaquePredicates; safe to call
// standalone.
void deobfuscateControlFlow(Function& fn, const ArchInfo& arch = rv32Arch());

// Bounded interprocedural constant propagation for direct calls: when
// every direct call site to a function G in `fns` passes the same Imm in
// argument slot i, reads of G's i-th integer argument register are
// rewritten to that constant while a forward must-analysis proves the
// register still holds its entry value (no redefinition or call/syscall
// clobber on any path), then the callee is re-simplified so the usual
// folds collapse. Iterates to a bounded fixpoint so constants reaching a
// callee's outgoing call arguments propagate to the next callee.
//
// Soundness: a slot propagates only when EVERY observed call edge agrees
// (Call stmts with Imm callees, TailCall terminators, and Jump/Fall/
// CondJump edges leaving the caller); any indirect call in the program
// disables the pass for that round. The callee's emitted signature must
// remain identical (params/returnsValue/fpReturn/variadic) or the
// function is restored — call-site arity derives from a fresh unmodified
// callee build, so a param-dropping rewrite would desynchronize output.
// When `elf` is non-null, coverage is verified (every defined function
// symbol present, entry inside a built function) and the pass does
// nothing on partial selections; elf == nullptr asserts the vector is
// the complete caller set. FP argument slots are never propagated.
// Intended slot: program-level, after foldConstCalls and before
// emission (wired in emitProgram).
void propagateCallConstants(std::vector<Function>& fns,
                            const ArchInfo& arch = rv32Arch(),
                            const ProgramView* elf = nullptr);

// Mirror of propagateCallConstants for return values: when every
// reachable exit of a function provably yields the same integer
// constant (a must-analysis over Returns, bare-return a0 reads, and
// function-leaving tail-call edges, iterated to a bounded fixpoint so
// constant returns propagate through call/tail-call chains), callers
// substitute that constant for reads of the return register wherever a
// second must-analysis proves it still holds. The call is never
// removed — only result uses fold; the callee's emitted signature must
// stay stable or the rewrite rolls back. FP returns and recursion stay
// UNKNOWN. Coverage gating is identical to propagateCallConstants.
// Intended slot: program-level, immediately after
// propagateCallConstants (src/passes/retconsts.cpp).
void propagateReturnConstants(std::vector<Function>& fns,
                              const ArchInfo& arch = rv32Arch(),
                              const ProgramView* elf = nullptr);

// Program-level constant folding: a `call f(consts)` consumed directly by
// `return a0` becomes `return <value>` when f is a pure single-block leaf
// present in `fns`. Runs after all selected functions are built and
// simplified, before emission; iterates to a fixpoint. Also drives
// inlineTrivialCallees (statement-level inlining) before folding.
void foldConstCalls(std::vector<Function>& fns,
                   const ArchInfo& arch = rv32Arch());

// ---------------------------------------------------------------------------
// RulePool: priority worklist of pure Expr->Expr rewrite rules (Phase 3).
// ---------------------------------------------------------------------------
//
// Replaces ad-hoc expression folds scattered across the passes with a
// composable rule list run to a fixpoint over the hash-consed Expr DAG.
//
// Contract for rule authors:
//  * `apply` must be pure and deterministic: same input -> same output, no
//    mutation of the input DAG, no dependence on pass state beyond `arch`.
//  * Return nullptr for "no match". Returning the input pointer itself is
//    also treated as no-match (prevents trivial self-loops).
//  * Rules must be semantics-preserving on the RV32 wrap-around model.
//    Duplication/erasure of subexpressions must respect isPure() exactly
//    like the hand-rolled folds they replace.
//  * Rules SHOULD be idempotent and size-non-increasing in spirit; the
//    pool cannot prove termination, so `fuel` bounds total accepted
//    rewrites per rewrite() call. On exhaustion the last stable form is
//    returned — sound because every accepted rewrite preserves semantics.
//  * Rules may return nodes built by ANY Expr factory, including the raw
//    (non-canonicalizing) makers used by the div/rem recovery passes —
//    the pool rebuilds parents by shallow copy + intern, never through
//    Expr::makeBin, so canonicalization cannot fight a rule's intent.
//
// Migrated vs pending families (see src/passes/arith.cpp):
//  MIGRATED:  (x << k) + x -> x * (2^k+1)        [mul_shift_add, prio 10]
//             x - ((x /s 2^k) << k) -> x % 2^k   [sub_divrem_pow2, prio 15]
//                 (inline-quotient half of foldDivRemExpr's rem match;
//                 register-hidden quotients stay ad-hoc — they need
//                 DivRemDef statement context)
//             sdiv-bias shift tree -> raw Div    [sar_div_pow2, prio 20]
//  NEW:       boolean factorization            [bool_factor, prio 30]
//                 (x&a)|(x&b) -> x&(a|b) and the (And,Or)/(Xor,And)/
//                 (And,And)/(Or,Or) duals — makeBin has no cross-op
//                 factorization, only self-operand and absorption folds
//             x % x / x %u x -> 0                [rem_self, prio 40]
//                 (RV32M rem-by-zero yields the dividend; x == 0 makes
//                 it 0 anyway — x / x is NOT folded, quotient is -1)
//             ZeroExt/SignExt nesting collapse     [ext_collapse, prio 50]
//                 ZeroExt(ZeroExt(x,a),b) /
//                 SignExt(SignExt(x,a),b) -> single ext to b (b >= a);
//                 mixed pairs and narrowing outers rejected. No RV32
//                 producer builds these nodes yet, so this cannot alter
//                 current fixture output.
//  NEW:       bit-slice algebra over the IR v2 kinds   [prio 55-59]
//             slice_identity: ext/extract to the operand's own width
//                 is the operand; ext_mixed:
//                 SignExt(ZeroExt(x,a),b) -> ZeroExt(x,b) when the inner
//                 top bit is provably 0 (x->bits < a); extract_compose:
//                 Extract(Extract(x)) window composition; extract_ext:
//                 Extract of an extension reads the unextended operand
//                 (or 0 for a ZeroExt high window); concat_extract:
//                 adjacent Extract halves of one source merge (pure x).
//                 Like ext_collapse, no RV32 producer builds these node
//                 kinds, so the family cannot alter fixture output.
//  PENDING:   general arithmetic/boolean algebra beyond makeBin's
//             construction-time canonicalization (De Morgan,
//             reassociation), magic-inverse div/mod-by-constant
//             recognition ((x*M)>>s -> x/d — needs the MulH*/fixup
//             tree shapes verified and would change emitted output),
//             dead-flag collapse (Flag nodes are not produced by the
//             RV32 lifter yet, and "never consumed" is a use-count
//             property a pure Expr->Expr rule cannot see),
//             narrowing extension pairs, non-adjacent Concat merges,
//             and Intrinsic/Flag algebra (no RV32 producers yet),
//             string/memory intrinsic recovery, and 64-bit split-pair
//             recovery (separate slices). Condition simplification
//             (x == 0 -> !x style) stays emitter-side: it changes
//             printed text, not semantics. Context-sensitive folds
//             (foldDivRemExpr's quotient-def Rem match,
//             recoverArithIdioms' cross-statement sdiv match) stay
//             ad-hoc: they need statement/def context a pure
//             Expr->Expr rule cannot see.
struct ExprRewriteRule {
    std::string name;    // diagnostic label (tests/debugging)
    int priority = 0;    // lower runs first; ties keep insertion order
    std::function<ExprPtr(const ExprPtr&, const ArchInfo&)> apply;
};

class RulePool {
public:
    // Bounds accepted rule applications per rewrite() call; truncation is
    // sound (every rewrite preserves semantics) but may leave a
    // partially-rewritten expression.
    static constexpr int kDefaultFuel = 4096;
    // Recursion cap for the bottom-up traversal; deeper subtrees are left
    // unrewritten rather than risking stack exhaustion.
    static constexpr int kMaxDepth = 256;

    // Inserts sorted by (priority, insertion sequence) so equal-priority
    // rules keep registration order — fully deterministic.
    void addRule(ExprRewriteRule rule);

    const std::vector<ExprRewriteRule>& rules() const { return rules_; }

    // Bottom-up fixpoint rewrite: children are rewritten first (memoized
    // per call, so shared DAG nodes are visited once), then rules are
    // tried in priority order at each node; a fired rule restarts the
    // scan from the highest priority so cascades converge. Returns the
    // input pointer unchanged when no rule fires anywhere.
    ExprPtr rewrite(const ExprPtr& e, const ArchInfo& arch = rv32Arch(),
                    int fuel = kDefaultFuel) const;

private:
    struct RewriteState;
    ExprPtr rewriteNode(const ExprPtr& e, RewriteState& st, int depth,
                        const ArchInfo& arch) const;

    std::vector<ExprRewriteRule> rules_;
};

// The canonical pool: migrated fold families only. Extended/experimental
// rules are registered by callers building their own RulePool until they
// are validated against the differential harness.
const RulePool& defaultRulePool();

// Display-only lazy-flag comparison normalization used by the emitter.
// Rewrites exact x64-style shapes such as Flag(CarrySub,a,b) and
// `(a <u b) | ((a - b) == 0)` to canonical unsigned comparisons for
// pseudo-C text. Deliberately outside defaultRulePool: running this in the
// IR pipeline exposes conditions to the structurer and can trigger known
// tail-duplication artifacts. The rewrite itself is semantics-preserving.
ExprPtr normalizeUnsignedFlagCompareText(const ExprPtr& e,
                                         const ArchInfo& arch = rv32Arch());

// Conservative statement-level inlining: a callee that is a single basic
// block of plain assignments ending in Return, with exactly one call site
// in `fns`, is spliced into its caller at the call site. Callee argument
// registers bind to the call's argument expressions; unsafe or impure
// arguments and dead-result a0 defs are bound to fresh tmp_N temporaries.
// Architectural register writes keep their names (a call clobbers exactly
// the caller-saved registers the callee may write). Callee definitions
// are always kept — the emitted function set is a stable interface.
// Runs at the top of foldConstCalls — the last program-level hook before
// emission — so --with-callees exports keep their call graph.
void inlineTrivialCallees(std::vector<Function>& fns,
                         const ArchInfo& arch = rv32Arch());

// Presentation-only fold: recognizes makeBin's signed pow2 div/rem fixup
// ((x + ((x >>s 31) & (d-1))) >>s k for `x / d`, and the matching
// `x - (quot << k)` remainder shape for `x % d`) and re-materializes the
// Div/Rem nodes so they print as `/` and `%`. Runs after all substitution
// passes — makeBin would re-expand the nodes otherwise. Semantics are
// identical either way; this only affects emitted text.
void foldPow2DivRem(Function& fn, const ArchInfo& arch = rv32Arch());

// Guarded-else elimination: retargets a CondJump's else edge from a
// statement-free `return K` block to the then-side's postdominating return
// block J when J's return expression provably equals K under the guard's
// register environment (closed constant env). Lets `if (c) { loop; return
// t } else { return 0 }` collapse so the structurer can emit `while`.
void foldGuardedElseReturn(Function& fn, const ArchInfo& arch = rv32Arch());

// ---------------------------------------------------------------------------
// Constant-store-sequence -> aggregate recovery (Ghidra constseq.cc, gap #4)
// ---------------------------------------------------------------------------

// The statement shape a ConstInitRegion covers.
enum class ConstInitKind : uint8_t {
    // Run of `Assign(slotReg, imm)` — word-sized frame slots promoted to
    // pseudo-registers (0x100+depth) by recoverFrame. The natural emission
    // is an aggregate/frame-struct initializer (`struct S s = {v0, ...}`);
    // sound only because detection proves every read of a member register
    // is dominated by the run (see recoverConstInitRegions).
    SlotAssigns,
    // Run of `Store` stmts through one pure base expression plus constant
    // offsets (e.g. `*(p + 0) = v; *(p + 4) = v`). Emission as an in-place
    // `memcpy(base + baseOffset, "...", span)` is always faithful; merging
    // into a named object's file initializer is a further emitter option.
    RegStores,
    // Run of `Store` stmts through absolute Imm addresses (globals). Same
    // emission options as RegStores, plus merging the bytes into the
    // object's `uint8_t name[] = {...}` initializer — which additionally
    // requires proving no earlier read observes the pre-store bytes.
    AbsStores,
};

struct ConstInitElem {
    int64_t offset = 0;   // byte offset from the region image start
    uint32_t width = 1;   // bytes written (1, 2, or 4)
    uint32_t value = 0;   // stored word; only the low `width` bytes matter
    uint32_t dst = 0;     // SlotAssigns only: the slot pseudo-register written
};

// One recovered constant-initializer region: `stmtCount` consecutive
// statements in `fn.blocks[block]` starting at `firstStmt` write a fixed
// little-endian byte image. `bytes` is that image packed little-endian;
// `elems` carries the per-store (offset, width, value[, dst]) breakdown.
struct ConstInitRegion {
    ConstInitKind kind = ConstInitKind::SlotAssigns;
    int block = -1;        // index into fn.blocks
    size_t firstStmt = 0;  // first covered statement
    size_t stmtCount = 0;  // covered statements are [firstStmt, +stmtCount)
    ExprPtr baseExpr;      // RegStores only: the shared address root
    int64_t baseOffset = 0;// address of image byte 0:
                           //   RegStores  — byte offset added to baseExpr
                           //   AbsStores  — absolute address of image byte 0
                           //   SlotAssigns— smallest member dst (reference)
    std::vector<ConstInitElem> elems;  // sorted by offset; tile [0, span)
    std::vector<uint8_t> bytes;        // packed LE image; size == span
};

// Pure detection: finds runs of consecutive constant stores (or promoted
// frame-slot constant assigns) that tile a contiguous byte range. No IR is
// modified — the emitter can call this while printing and skip the covered
// statements itself. Conservative: runs must be adjacent statements, same
// base, contiguous non-overlapping coverage of >= 4 bytes with >= 2
// elements, constant-foldable values, and (for SlotAssigns) proof that the
// writes dominate every read of the member registers. AbsStores overlapping
// executable or read-only-data addresses are rejected.
//
// Intended slot in the pipeline: after recoverFrame (slot assigns exist)
// and after store-to-load forwarding, before emission — i.e. right after
// `dc::recoverFrame(*fn)` in main.cpp's build loop, or inside emitFunction
// before the Emitter is constructed. NOTE: emit.cpp/main.cpp wiring is
// still required for the recovered regions to affect output.
std::vector<ConstInitRegion> recoverConstInitRegions(const Function& fn,
                                                     const ProgramView& elf,
                                                     const ArchInfo& arch = rv32Arch());

// Detection plus removal: erases every covered statement from the IR and
// returns the regions (positions refer to the pre-removal IR — block
// indices stay valid, statement indices do not). Only call this when the
// consumer will emit the recovered initializers, e.g. the emitter wiring
// described above; otherwise the writes are lost from the output.
std::vector<ConstInitRegion> applyConstInitRecovery(Function& fn,
                                                   const ProgramView& elf,
                                                   const ArchInfo& arch = rv32Arch());

}  // namespace dc
