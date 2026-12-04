// Translation-validation pilot: lifted-IR vs machine-code differential
// for RV64 (the RV64 sibling of tests/ir_difftest.cpp, which is RV32-only
// because it is bound to ElfFile/Emulator/evalConst — all 32-bit).
//
// For every function symbol in an RV64 ELF64 fixture this tool:
//   1. lifts the function to IR with buildFunction() over an
//      ImageProgramView (BinaryImage::load + ImageProgramView — ElfFile
//      only accepts ELF32). The lift goes through the dc_arch rv64
//      backend (decode -> liftDecoded), so what is checked is exactly
//      what the RV64 lifter emits, raw per-instruction — no decompiler
//      passes run,
//   2. checks the IR stays inside a supported fragment. RV64 carries no
//      FP (rv64Backend decode rejects every FP encoding), so the
//      fragment is integer-only but WIDER than RV32's: 64-bit Imm/Reg/
//      Bin/Un values plus the IR v2 width nodes the *W-ops need
//      (Extract/ZeroExt/SignExt), Select, Load exprs of width 1/2/4/8,
//      non-atomic unmasked Store stmts of width 1/2/4/8, and
//      Jump/CondJump/Return/Fall terminators plus IndirectJump, TailCall
//      and Call stmts with the same continuation-frame semantics as the
//      RV32 harness (jal/jalr rd=ra: args evaluated into a0..a7, ra =
//      insnAddr + insnLen where insnLen comes from the same 2-byte
//      (hw&3)==3 probe Rv64Emu's fetch uses — RV64C compressed insns are
//      2 bytes),
//   3. interprets that IR directly on random/edge inputs with a tiny CFG
//      walker. Integer expressions are evaluated by a local 64-bit
//      evaluator mirroring Rv64Emu::evalExpr's node set and op tables
//      (RV64M has no traps: div/rem by zero produce defined results, so
//      there is no div-by-zero skip bucket). Load leaves resolve through
//      a flat byte memory model replicating Rv64Emu::read/write
//      (byte-granular, cross-region, permissive — no writability, no
//      4 GiB wrap limit),
//   4. compares the result against the machine code on identical inputs —
//      full x0..x31 register file as 64-bit values. The machine side is
//      dc::Rv64Emu (src/riscv64_interp.cpp): fetch -> rv64Backend().
//      decode -> liftDecoded -> interpret, stepped directly so the
//      halt/fault/budget/syscall/unsupported classes stay distinct
//      (Rv64Emu::run() folds budget and fault into one flag). For
//      memory-touching functions each case runs on a FRESH Rv64Emu
//      mapped from the same region list the IR FlatMem64 mirrors, and
//      post-run memory is diffed region-by-region against the IR side's
//      memory (both derive from the same BinaryImage segment bytes plus
//      the same private stack region).
//
// This catches LIFT bugs exactly like the RV32 pilot: wrong operand
// order, wrong BinOp selection, sign/zero-extension slips (including
// the *W-op Extract/SignExt/ZeroExt lowering), branch-condition
// inversion, wrong register destination, masked-shift mistakes. It does
// NOT validate the decompiler passes and cannot see functions outside
// the supported fragment (reported as coverage, not failures).
//
// Known honest gaps (same shape as the RV32 harness):
//   * Functions needing > IR_BUDGET block visits or > EMU_BUDGET machine
//     steps on both sides are counted as consistent non-termination;
//     one-sided budget exhaustion is a failure.
//   * The 64-bit evaluator is this port's own implementation of the
//     RV64 semantics (there is no shared evalConst64 in libdc —
//     detail::evalConst is a 32-bit evaluator that refuses to fold on
//     64-bit targets). A bug shared between it and Rv64Emu's evaluator
//     would cancel out; the two are independent implementations. The
//     evaluator core itself is shared with the arm64 port through
//     tests/ir_difftest_eval64.hpp (traits carry the per-arch deltas).
//   * IndirectJump whose evaluated target is neither a block start of
//     the current function nor the entry of another supported function
//     cannot be followed; those cases are counted "skipped (foreign
//     target)". TailCall targets and direct (Imm-callee) Call targets
//     are resolved statically via the same greatest-fixpoint supported-
//     set computation as RV32; non-Imm Call callees are dynamic and
//     resolve per case.
//   * Call depth is bounded (kMaxCallDepth = 16 frames); deeper nesting
//     is "skipped (unevaluable)".
//   * Atomic (.w AMO/lr/sc) stores are outside the fragment — the scan
//     rejects s.atomic, so functions containing them are coverage gaps.
//     Rv64Emu models them; the IR walker does not need to.
//   * Memory: each memory-touching case runs both sides on a fresh copy
//     of the image's initial memory (segments + zeroed stack). Unmapped
//     accesses fault on both sides and are counted consistent; when the
//     lifter attributed the faulting node (Stmt/Terminator::insnAddr)
//     the machine's fault pc must equal it. Post-run memory is diffed
//     only when both sides stopped cleanly.
//
// Usage: dc_ir_difftest_rv64 <fixture.elf> [--cases N] [--seed S]
//        [--func NAME]...
// Exit: 0 = no divergence, 1 = divergence/lift failure, 2 = usage error.

#include "dc/arch.hpp"
#include "dc/cfg.hpp"
#include "dc/image.hpp"
#include "dc/ir.hpp"
#include "dc/program_view.hpp"
#include "dc/riscv64_interp.hpp"

#include "ir_difftest_eval64.hpp"

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace {

using dc::Addr;
using dc::ArchId;
using dc::BasicBlock;
using dc::BinOp;
using dc::ElfSymbol;
using dc::Expr;
using dc::ExprPtr;
using dc::Function;
using dc::Stmt;
using dc::StmtKind;
using dc::TermKind;
using dc::Terminator;
using dc::UnOp;

// Shared 64-bit evaluator/driver core (tests/ir_difftest_eval64.hpp).
using dtd64::CallFrame;
using dtd64::Env;
using dtd64::EvalR;
using dtd64::FlatMem64;
using dtd64::hexArgs;
using dtd64::IrFuncTabBase;
using dtd64::IrOutcome;
using dtd64::IrResult;
using dtd64::kMaxCallDepth;
using dtd64::maskBits;
using dtd64::MachOut;
using dtd64::mapEmuRegions;
using dtd64::memoriesEqual;
using dtd64::mulh64;
using dtd64::mulhsu64;
using dtd64::mulhu64;
using dtd64::RegionSpec;
using dtd64::runFunctionImpl;
using dtd64::sext;
using dtd64::Stats;

constexpr int kNArgs = 8;                 // a0..a7 = x10..x17
// Same calibration as the RV32 harness: one emulator step ~= one lifted
// machine instruction; the IR walker charges ~one unit per lifted
// stmt/terminator evaluation.
constexpr uint64_t kEmuBudget = 4000000;
constexpr uint64_t kIrBudget = 4000000;
constexpr uint64_t kEmuBudgetRetry = 16000000;
// Lifter pseudo-register staging atomic/sc.w results (same id as
// rv64_lift.cpp's kCsrTmp and Rv64Emu::kRv64CsrTmp).
constexpr uint32_t kCsrTmp = dc::kRv64CsrTmp;
constexpr Addr kHaltPc = dc::kRv64HaltPc;

// ---------------------------------------------------------------------------
// Zicsr CSR file for the in-flight runIr — a test-side replica of
// Rv64Emu's csr_ file plus its csrRead/csrWrite rules from
// src/riscv64_interp.cpp (sstatus <-> mstatus masked view, counter
// CSRs). The step-counter CSRs that read emu.steps() are rejected at
// scan time; their writes are ignored exactly like the machine.
// Single-threaded harness: runIr resets the file at entry.
// ---------------------------------------------------------------------------

// Mirror of riscv64_interp.cpp's kSstatusMask (sstatus-visible
// mstatus fields — identical bit positions on RV64).
constexpr uint64_t kSstatusMask64 =
    (1ull << 1) | (1ull << 5) | (1ull << 8) |      // SIE, SPIE, SPP
    (3ull << 13) | (3ull << 15) |                // FS, XS
    (1ull << 18) | (1ull << 19);                 // SUM, MXR

struct CsrFile64 {
    uint64_t v[4096] = {};
};
CsrFile64 g_csr64;

// Counter CSRs (user cycle/time/instret + machine mcycle/minstret):
// reads yield the machine step count — not reproducible in the IR —
// so the scan rejects them; writes are ignored on both sides.
bool isCounterCsr64(uint32_t id) {
    return id == 0xc00 || id == 0xc01 || id == 0xc02 ||
           id == 0xb00 || id == 0xb02;
}

// csrRead minus the step-counter reads (scan-rejected; reaching one
// here is an IR bug — unOpExtra reports Uneval upstream).
uint64_t csrReadVal64(uint32_t id) {
    if (id == 0x100) return g_csr64.v[0x300] & kSstatusMask64;
    return g_csr64.v[id];
}

void csrWriteVal64(uint32_t id, uint64_t v) {
    if (id == 0x100) {
        g_csr64.v[0x300] =
            (g_csr64.v[0x300] & ~kSstatusMask64) | (v & kSstatusMask64);
        return;
    }
    if (isCounterCsr64(id)) return;
    g_csr64.v[id] = v;
}

// ---------------------------------------------------------------------------
// Supported-fragment scan
// ---------------------------------------------------------------------------

bool binOpSupported(BinOp op) {
    switch (op) {
        case BinOp::Add: case BinOp::Sub: case BinOp::Mul:
        case BinOp::MulH: case BinOp::MulHSU: case BinOp::MulHU:
        case BinOp::Div: case BinOp::DivU: case BinOp::Rem: case BinOp::RemU:
        case BinOp::And: case BinOp::Or: case BinOp::Xor:
        case BinOp::Shl: case BinOp::Shr: case BinOp::Sar:
        case BinOp::Eq: case BinOp::Ne:
        case BinOp::Lt: case BinOp::Le: case BinOp::Gt: case BinOp::Ge:
        case BinOp::LtU: case BinOp::LeU: case BinOp::GtU: case BinOp::GeU:
            return true;
        default:
            // Clmul*/ClmulH/ClmulR (Zbc) and every FP op: the rv64
            // backend never emits them (decode rejects FP; Zbc is not in
            // the implemented subset) and Rv64Emu's evaluator rejects
            // them too — keeping the scan aligned with the machine side.
            return false;
    }
}

bool unOpSupported(UnOp op) {
    switch (op) {
        case UnOp::Neg: case UnOp::LogNot: case UnOp::BitNot:
        case UnOp::Clz: case UnOp::Ctz: case UnOp::CPop:
        // Zicsr: CSR reads (CsrRead) and the CSR-write address marker
        // (CsrAddr, Store addr only). Their operand is always an Imm
        // carrying the 12-bit CSR number — enforced in exprSupported.
        case UnOp::CsrRead: case UnOp::CsrAddr:
            // Same set Rv64Emu::evalExpr/execInsn implements (Rev8/FP
            // are rejected there, so they stay rejected here).
            return true;
        default:
            return false;
    }
}

bool exprSupported(const ExprPtr& e);

// Integer loads only: fpSize == 0 and width in {1,2,4,8} (ld is width 8;
// lw/lwu stay width 4 distinguished by signExt). RV64 has no FP loads —
// decode rejects every FP encoding, so fpSize != 0 cannot legitimately
// appear; rejecting it keeps the scan honest if it ever does.
bool loadExprSupported(const Expr& e) {
    return e.fpSize == 0 &&
           (e.width == 1 || e.width == 2 || e.width == 4 || e.width == 8) &&
           exprSupported(e.lhs);
}

bool exprSupported(const ExprPtr& e) {
    if (!e) return false;
    switch (e->kind) {
        case Expr::Kind::Imm:
        case Expr::Kind::Reg:
            return true;
        case Expr::Kind::Bin:
            return binOpSupported(e->binOp) && exprSupported(e->lhs) &&
                   exprSupported(e->rhs);
        case Expr::Kind::Un:
            // CsrRead is the only CSR unop the fragment admits in
            // value position; its operand must be an Imm csr id
            // outside the step-counter read set (those read the
            // machine step count the IR cannot reproduce — writes to
            // them are ignored on both sides and stay supported).
            if (e->unOp == UnOp::CsrRead) {
                if (e->lhs && e->lhs->kind == Expr::Kind::Imm) {
                    const uint32_t id =
                        static_cast<uint32_t>(e->lhs->imm) & 0xfffu;
                    return !isCounterCsr64(id);
                }
                return false;
            }
            return unOpSupported(e->unOp) && exprSupported(e->lhs);
        case Expr::Kind::Select:
            return exprSupported(e->lhs) && exprSupported(e->rhs) &&
                   exprSupported(e->selElse);
        case Expr::Kind::Load:
            return loadExprSupported(*e);
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            // IR v2 width nodes the *W-ops lower through
            // (sext32/zext32 of the low word). Rv64Emu::evalExpr
            // implements all three.
            return exprSupported(e->lhs);
        default:
            return false;  // Ssa/Opaque/FImm/Fma/Concat/Intrinsic/Flag
    }
}

// Scan hooks for the shared scanSupportedImpl (ir_difftest_eval64.hpp):
// RV64 accepts every Assign dst the lifter can emit and Call arg exprs
// do feed usesMemory.
struct Rv64Scan : dtd64::ScanHooksBase {
    static bool exprOk(const ExprPtr& e) { return exprSupported(e); }
    // RV64A .w atomics only: the lifter hardwires width 4 and
    // Rv64Emu::execAtomicStore implements the same op set; lr.w
    // carries a null operand (no rs2).
    static bool storeAtomicOk(const Stmt& s) {
        return s.width == 4 && s.fpSize == 0 && !s.mask && s.addr &&
               (s.atomicOp == dc::AtomicOp::Lr || s.value != nullptr);
    }
    // Every Syscall marker is machine-executable: ecall/ebreak halt
    // the run (num < 2 -> IrOutcome::Syscall), wfi/sfence.vma/fence.i
    // are nops, and mret/sret/uret divert control to *epc exactly like
    // Rv64Emu::execInsn (runIr mirrors the CSR updates + jump).
    static bool syscallOk(const Stmt&) { return true; }
    // sc.w result placeholder — paired with the following atomic
    // store, verified at run time (pendingOpaque_).
    static bool assignOpaqueOk(const Stmt&) { return true; }
};

// ---------------------------------------------------------------------------
// 64-bit expression evaluation.
//
// The evaluator core (evalBin64/evalExpr64 node set) is shared with the
// arm64 port via dtd64::evalExpr64Impl; Rv64EvalTr carries the RV64
// semantics: div/rem by zero produce the architectural results (no
// traps), Reg ids outside x0..x31+kCsrTmp fault, loads take signExt
// from width*8 bits, Extract masks to `bits` (evaluated AFTER the
// operand — a fault inside lhs propagates even when loBit >= 64), and
// Concat is outside the fragment.
// ---------------------------------------------------------------------------

struct Rv64EvalTr {
    static constexpr uint64_t kDivZero = ~0ull;

    static bool regFaults(uint32_t id) {
        // Same accepted id set as Rv64Emu::evalExpr: x0..x31 and the
        // kCsrTmp scratch slot. Anything else is a fault on the
        // machine side (evalExpr reports unsupported) — report Fault
        // here too so both-fault stays consistent rather than
        // skipping a real divergence.
        return id >= 32 && id != kCsrTmp;
    }

    static bool unOpExtra(UnOp op, uint64_t a, uint64_t& out) {
        if (op == UnOp::CsrRead) {
            // Zicsr read — the operand evaluated to the 12-bit CSR
            // number. Step-counter reads never reach here (scan
            // rejects them); report Uneval defensively.
            const uint32_t id = static_cast<uint32_t>(a) & 0xfffu;
            if (isCounterCsr64(id)) return false;
            out = csrReadVal64(id);
            return true;
        }
        return false;  // Rev8/FP — unused
    }

    static uint32_t loadWidth(const Expr& e) { return e.width; }

    static void loadPost(const Expr& e, uint32_t w, uint64_t raw,
                         uint64_t& out) {
        out = e.signExt ? static_cast<uint64_t>(sext(raw, w * 8)) : raw;
    }

    static EvalR evalExtract(const ExprPtr& e, const Env& env,
                             const FlatMem64* mem, uint64_t& out,
                             int depth) {
        uint64_t v;
        const EvalR r = dtd64::evalExpr64Impl<Rv64EvalTr>(
            e->lhs, env, mem, v, depth + 1);
        if (r != EvalR::Ok) return r;
        if (e->loBit >= 64) { out = 0; return EvalR::Ok; }
        const unsigned w = e->bits ? e->bits : 64;
        out = (v >> e->loBit) & maskBits(w);
        return EvalR::Ok;
    }

    static EvalR evalConcat(const ExprPtr&, const Env&, const FlatMem64*,
                            uint64_t&, int) {
        return EvalR::Uneval;  // outside the RV64 fragment
    }
};

EvalR evalExpr64(const ExprPtr& e, const Env& env,
                 const FlatMem64* mem, uint64_t& out, int depth = 0) {
    return dtd64::evalExpr64Impl<Rv64EvalTr>(e, env, mem, out, depth);
}

// ---------------------------------------------------------------------------
// IR interpreter (supported fragment only)
// ---------------------------------------------------------------------------

// Table of IR-runnable functions (the supported set after the driver's
// fixpoint) — identical contract to the RV32 harness.
struct IrFuncTab : IrFuncTabBase {};

IrResult runIr(const IrFuncTab& tab, int fi,
               Env& env, uint64_t budget,
               FlatMem64* mem) {
    IrResult r;
    std::vector<CallFrame> frames;
    int curFn = fi;
    const Function* fn = tab.fns[curFn];
    const std::unordered_map<Addr, int>* blockAt = &tab.blockAt[curFn];
    int cur = fn->entry;
    size_t si = 0;  // next stmt index inside the current block
    uint64_t steps = 0;
    // LR/SC reservation + sc.w result pairing — mirrors
    // Rv64Emu::reservationAddr_/pendingOpaque_. ~0ull = no reservation.
    // Fresh CSR file per case — mirrors Rv64Emu::reset() zeroing csr_.
    g_csr64 = CsrFile64{};
    uint64_t reservation = ~0ull;
    int pendingOpaque = -1;
    const auto clearResOnWrite = [&](uint64_t addr, uint64_t size) {
        if (reservation != ~0ull &&
            addr < reservation + 4 && addr + size > reservation)
            reservation = ~0ull;
    };
    const auto faultAt = [&](Addr a) {
        r.faultAddr = a;
        r.outcome = IrOutcome::Fault;
        return r;
    };
    for (;;) {
        const BasicBlock& b = fn->blocks[static_cast<size_t>(cur)];
        const Terminator& term = b.term;
        // For an IndirectJump terminator, targetExpr must be evaluated at
        // the terminator instruction's boundary — BEFORE the stmts that
        // instruction itself produced run (jalr rd, imm(rs1) lifts to
        // `rd = pc + len` + `goto *(rs1 + imm)`; when rd == rs1 the link
        // write would clobber the target base). Same rule as the RV32
        // harness and Rv64Emu::execInsn's preTarget.
        const bool indJump = term.kind == TermKind::IndirectJump;
        const Addr indInsn = indJump ? term.insnAddr : 0;
        bool indDone = false;
        uint64_t indTarget = 0;
        bool switchedFn = false;  // Call stmt transferred to a callee
        bool diverted = false;    // mret/sret/uret transferred control
        for (; si < b.stmts.size(); ++si) {
            const Stmt& s = b.stmts[si];
            if (indJump && !indDone && indInsn != 0 &&
                s.insnAddr == indInsn) {
                const EvalR et = evalExpr64(term.targetExpr, env, mem,
                                            indTarget);
                if (et == EvalR::Fault) return faultAt(term.insnAddr);
                if (et == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                indDone = true;
            }
            if (steps++ > budget) {
                r.outcome = IrOutcome::Budget;
                return r;
            }
            if (s.kind == StmtKind::Store) {
                // Zicsr CSR write — the addr is Un(CsrAddr, Imm(csr)).
                // Rv64Emu::execInsn order: the value expr (which may
                // embed CsrRead nodes for csrrs/csrrc
                // read-modify-write) is evaluated BEFORE the write,
                // so embedded reads see the pre-write file on both
                // sides. The CSR file is not FlatMem.
                if (s.addr && s.addr->kind == Expr::Kind::Un &&
                    s.addr->unOp == UnOp::CsrAddr) {
                    uint64_t idv = 0;
                    const EvalR ri =
                        evalExpr64(s.addr->lhs, env, mem, idv);
                    if (ri == EvalR::Fault) return faultAt(s.insnAddr);
                    if (ri == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    uint64_t cv = 0;
                    const EvalR rv = evalExpr64(s.value, env, mem, cv);
                    if (rv == EvalR::Fault) return faultAt(s.insnAddr);
                    if (rv == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    csrWriteVal64(static_cast<uint32_t>(idv) & 0xfffu, cv);
                    continue;
                }
                uint64_t addr;
                const EvalR ra = evalExpr64(s.addr, env, mem, addr);
                if (ra == EvalR::Fault) return faultAt(s.insnAddr);
                if (ra == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                if (s.atomic) {
                    // Atomic RMW marker — mirror Rv64Emu::
                    // execAtomicStore (RV64A .w only, per the scan).
                    uint64_t operand = 0;
                    if (s.value) {
                        const EvalR ro =
                            evalExpr64(s.value, env, mem, operand);
                        if (ro == EvalR::Fault)
                            return faultAt(s.insnAddr);
                        if (ro == EvalR::Uneval) {
                            r.outcome = IrOutcome::Unevaluable;
                            return r;
                        }
                    }
                    const auto op = s.atomicOp;
                    if (op == dc::AtomicOp::Sc) {
                        // sc.w: always clears the reservation; writes
                        // only on a match — a failing sc.w performs no
                        // memory access at all (even misaligned or
                        // unmapped); the paired Opaque assign receives
                        // 0 on success / 1 on failure.
                        const bool had = reservation == addr;
                        reservation = ~0ull;
                        if (had &&
                            ((addr & 3) != 0 || !mem ||
                             !mem->write(addr, 4,
                                         operand & 0xffffffffull)))
                            return faultAt(s.insnAddr);
                        if (pendingOpaque >= 0) {
                            if (pendingOpaque != 0)
                                env[pendingOpaque] = had ? 0 : 1;
                            pendingOpaque = -1;
                        }
                        continue;
                    }
                    // lr.w + AMOs: natural word alignment is a data
                    // fault. The machine checks it per-insn before its
                    // stmts run; evaluating here yields the same fault
                    // verdict and insn pc.
                    if ((addr & 3) != 0) return faultAt(s.insnAddr);
                    uint64_t old = 0;
                    if (!mem || !mem->read(addr, 4, old))
                        return faultAt(s.insnAddr);
                    if (op == dc::AtomicOp::Lr) {
                        reservation = addr;
                        continue;
                    }
                    const uint32_t o = static_cast<uint32_t>(old);
                    const uint32_t b32 =
                        static_cast<uint32_t>(operand);
                    const int32_t so = static_cast<int32_t>(o);
                    const int32_t sb = static_cast<int32_t>(b32);
                    uint32_t nw = 0;
                    switch (op) {
                        case dc::AtomicOp::Add: nw = o + b32; break;
                        case dc::AtomicOp::Swap: nw = b32; break;
                        case dc::AtomicOp::Xor: nw = o ^ b32; break;
                        case dc::AtomicOp::And: nw = o & b32; break;
                        case dc::AtomicOp::Or: nw = o | b32; break;
                        case dc::AtomicOp::Min:
                            nw = so < sb ? o : b32;
                            break;
                        case dc::AtomicOp::Max:
                            nw = so < sb ? b32 : o;
                            break;
                        case dc::AtomicOp::MinU:
                            nw = o < b32 ? o : b32;
                            break;
                        case dc::AtomicOp::MaxU:
                            nw = o < b32 ? b32 : o;
                            break;
                        default:
                            r.outcome = IrOutcome::Unevaluable;
                            return r;
                    }
                    if (!mem->write(addr, 4, nw))
                        return faultAt(s.insnAddr);
                    clearResOnWrite(addr, 4);
                    continue;
                }
                // Non-atomic store: fragment scan guarantees unmasked,
                // fpSize == 0, width in {1,2,4,8}, non-null value.
                uint64_t v;
                const EvalR rv = evalExpr64(s.value, env, mem, v);
                if (rv == EvalR::Fault) return faultAt(s.insnAddr);
                if (rv == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                if (!mem || !mem->write(addr, s.width, v))
                    return faultAt(s.insnAddr);
                clearResOnWrite(addr, s.width);
                continue;  // stores define no register
            }
            if (s.kind == StmtKind::Call) {
                // jal/jalr rd=ra lifted as a mid-block stmt: evaluate
                // the args into the ABI arg regs, resolve the callee to
                // a supported entry, write ra = insnAddr + insnLen,
                // push the caller frame, and interpret the callee on the
                // shared env/memory. A conditional call (SLEIGH CCALL)
                // skips everything when cond == 0.
                if (s.cond) {
                    uint64_t cv;
                    const EvalR ec = evalExpr64(s.cond, env, mem, cv);
                    if (ec == EvalR::Fault) return faultAt(s.insnAddr);
                    if (ec == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    if (cv == 0) continue;
                }
                if (s.args.size() > 8) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                for (size_t ai = 0; ai < s.args.size(); ++ai) {
                    uint64_t av;
                    const EvalR ea = evalExpr64(s.args[ai], env, mem, av);
                    if (ea == EvalR::Fault) return faultAt(s.insnAddr);
                    if (ea == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    env[dc::rv::A0 + ai] = av;
                }
                uint64_t tv;
                const EvalR et = evalExpr64(s.callee, env, mem, tv);
                if (et == EvalR::Fault) return faultAt(s.insnAddr);
                if (et == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                // jalr's machine semantics mask the computed target to
                // ~1 (same rule as IndirectJump); a direct jal Imm is
                // already aligned.
                const Addr tgt = tv & ~1ull;
                const auto cit = tab.entryAt.find(tgt);
                if (cit == tab.entryAt.end()) {
                    r.outcome = s.callee->kind == Expr::Kind::Imm
                                    ? IrOutcome::NavError
                                    : IrOutcome::ForeignTarget;
                    return r;
                }
                // Link value = insnAddr + insn length. RV64C forms are
                // 2 bytes; decode the length from the instruction
                // halfword through the same memory the case runs on —
                // identical to Rv64Emu's fetch probe ((hw & 3) == 3 ->
                // 4-byte insn, else 2-byte compressed).
                uint64_t hw = 0;
                if (s.insnAddr == 0 || !mem ||
                    !mem->read(s.insnAddr, 2, hw)) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                const Addr retAddr =
                    s.insnAddr + ((hw & 3ull) == 3ull ? 4u : 2u);
                if (frames.size() >= kMaxCallDepth) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                env[dc::rv::RA] = retAddr;
                frames.push_back(CallFrame{curFn, cur, si + 1, retAddr});
                curFn = cit->second;
                fn = tab.fns[curFn];
                blockAt = &tab.blockAt[curFn];
                cur = fn->entry;
                si = 0;
                switchedFn = true;
                break;
            }
            if (s.kind == StmtKind::Syscall) {
                // ecall(0)/ebreak(1) halt the machine run; wfi/
                // sfence.vma/fence.i (kSc* 5/6/7) are single-hart nops.
                // mret/sret/uret (kSc* 2/3/4) EXECUTE the privileged
                // return — Rv64Emu::execInsn jumps to *epc after the
                // status-bit update, so the IR side must divert control
                // the same way (the lifted Fall terminator that follows
                // is never reached on the machine either).
                if (s.syscallNum < 2) {
                    const auto it = env.find(dc::rv::A0);
                    r.retval = it == env.end() ? 0ull : it->second;
                    r.outcome = IrOutcome::Syscall;
                    return r;
                }
                uint32_t epcCsr = 0;
                switch (s.syscallNum) {
                    case dc::kScMret: epcCsr = 0x341; break;  // mepc
                    case dc::kScSret: epcCsr = 0x141; break;  // sepc
                    case dc::kScUret: epcCsr = 0x041; break;  // uepc
                    default: continue;  // wfi/sfence.vma/fence.i: nop
                }
                // Status updates — mirror Rv64Emu::execInsn bit-for-bit
                // (and src/interp.cpp's RV32 model): mret MIE=MPIE,
                // MPIE=1, MPP=0, MPRV=0; sret SIE=SPIE, SPIE=1, SPP=0,
                // MPRV=0; uret UIE=UPIE, UPIE=1 on ustatus (csr 0x000).
                if (s.syscallNum == dc::kScMret) {
                    uint64_t& m = g_csr64.v[0x300];
                    const uint64_t mpiE = (m >> 7) & 1;
                    m = (m & ~((1ull << 3) | (1ull << 7) |
                               (3ull << 11) | (1ull << 17))) |
                        (mpiE << 3) | (1ull << 7);
                } else if (s.syscallNum == dc::kScSret) {
                    uint64_t& m = g_csr64.v[0x300];
                    const uint64_t spie = (m >> 5) & 1;
                    m = (m & ~((1ull << 1) | (1ull << 5) |
                               (1ull << 8) | (1ull << 17))) |
                        (spie << 1) | (1ull << 5);
                } else {  // kScUret
                    uint64_t& u = g_csr64.v[0x000];
                    const uint64_t upie = (u >> 4) & 1;
                    u = (u & ~((1ull << 0) | (1ull << 4))) |
                        upie | (1ull << 4);
                }
                const uint64_t tgt = csrReadVal64(epcCsr);
                // Same-fn block start?
                const auto bit = blockAt->find(tgt);
                if (bit != blockAt->end()) {
                    cur = bit->second;
                    si = 0;
                    diverted = true;
                    break;
                }
                // Entry of another supported function (indirect tail
                // into it — same rule as IndirectJump).
                const auto fit = tab.entryAt.find(tgt);
                if (fit != tab.entryAt.end()) {
                    curFn = fit->second;
                    fn = tab.fns[curFn];
                    blockAt = &tab.blockAt[curFn];
                    cur = fn->entry;
                    si = 0;
                    switchedFn = true;
                    break;
                }
                // *epc == haltPc: the machine halts cleanly (pc ==
                // haltPc is checked before fetch) — report Returned
                // with the live a0, matching runMachineRv64's ok path.
                if (tgt == kHaltPc) {
                    const auto it = env.find(dc::rv::A0);
                    r.retval = it == env.end() ? 0ull : it->second;
                    r.outcome = IrOutcome::Returned;
                    return r;
                }
                // Anything else (odd/unmapped/foreign address): the IR
                // cannot follow — same skip class as IndirectJump.
                r.outcome = IrOutcome::ForeignTarget;
                return r;
            }
            if (s.value->kind == Expr::Kind::Opaque) {
                // sc.w result placeholder: the paired atomic store
                // (the next stmt — verified here) writes the real
                // 0/1 into this register, mirroring
                // Rv64Emu::pendingOpaque_.
                const bool paired =
                    si + 1 < b.stmts.size() &&
                    b.stmts[si + 1].kind == StmtKind::Store &&
                    b.stmts[si + 1].atomic &&
                    b.stmts[si + 1].atomicOp == dc::AtomicOp::Sc;
                if (!paired) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                pendingOpaque = static_cast<int>(s.dst);
                continue;
            }
            uint64_t v;
            const EvalR er = evalExpr64(s.value, env, mem, v);
            if (er == EvalR::Fault) return faultAt(s.insnAddr);
            if (er == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return r;
            }
            // x0 is architecturally hard-wired: the lifter never emits
            // dst == 0, but drop the write anyway to mirror Rv64Emu's
            // setReg so a stray one cannot poison the comparison.
            if (s.dst != 0) env[s.dst] = v;
        }
        if (switchedFn || diverted) continue;  // control already transferred
        si = 0;  // every terminator edge enters a new block at stmt 0
        if (steps++ > budget) {
            r.outcome = IrOutcome::Budget;
            return r;
        }
        if (indJump && !indDone) {
            // No stmt carried the terminator's insnAddr (e.g. jalr x0 —
            // `jr`/`jalr x0` writes no link register): evaluate the
            // target against the post-stmt state, identical to the
            // pre-insn state here.
            const EvalR et = evalExpr64(term.targetExpr, env, mem,
                                        indTarget);
            if (et == EvalR::Fault) return faultAt(term.insnAddr);
            if (et == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return r;
            }
        }
        switch (term.kind) {
            case TermKind::Return: {
                // Materialize a folded return value into a0 — env is
                // shared with the caller, so it lands exactly where the
                // machine leaves it.
                if (term.retVal) {
                    uint64_t rv;
                    const EvalR er =
                        evalExpr64(term.retVal, env, mem, rv);
                    if (er == EvalR::Fault) return faultAt(term.insnAddr);
                    if (er == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    env[dc::rv::A0] = rv;
                }
                if (frames.empty()) {
                    const auto it = env.find(dc::rv::A0);
                    r.retval = it == env.end() ? 0ull : it->second;
                    r.outcome = IrOutcome::Returned;
                    return r;
                }
                // Nested return: the machine's `ret` jumps to ra & ~1.
                // It must equal the link the Call wrote — a callee that
                // clobbered ra without restoring sends control
                // somewhere the IR cannot follow.
                const CallFrame fr = frames.back();
                frames.pop_back();
                const auto rit = env.find(dc::rv::RA);
                const uint64_t ra = rit == env.end() ? 0ull : rit->second;
                if ((ra & ~1ull) != fr.retAddr) {
                    r.outcome = IrOutcome::ForeignTarget;
                    return r;
                }
                curFn = fr.fn;
                fn = tab.fns[curFn];
                blockAt = &tab.blockAt[curFn];
                cur = fr.block;
                si = fr.stmt;
                break;
            }
            case TermKind::Jump: {
                const auto it = blockAt->find(term.target);
                if (it == blockAt->end()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                cur = it->second;
                break;
            }
            case TermKind::CondJump: {
                uint64_t cv;
                const EvalR er = evalExpr64(term.cond, env, mem, cv);
                if (er == EvalR::Fault) return faultAt(term.insnAddr);
                if (er == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                const Addr tgt = cv != 0 ? term.target : term.fallthrough;
                const auto it = blockAt->find(tgt);
                if (it == blockAt->end()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                cur = it->second;
                break;
            }
            case TermKind::IndirectJump: {
                // The target was evaluated at the terminator insn's
                // boundary (see the stmt loop). stepInsn computes
                // jalr's next pc as (rs1 + imm) & ~1 — the lifter's
                // targetExpr is the unmasked rs1 + imm, so apply the
                // architectural bit-0 clear here.
                Addr tgtAddr = term.fallthrough;
                bool useTarget = !term.cond;
                if (term.cond) {
                    uint64_t cv;
                    const EvalR er = evalExpr64(term.cond, env, mem, cv);
                    if (er == EvalR::Fault) return faultAt(term.insnAddr);
                    if (er == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    useTarget = cv != 0;
                }
                if (useTarget) tgtAddr = indTarget & ~1ull;
                const auto it = blockAt->find(tgtAddr);
                if (it != blockAt->end()) {
                    cur = it->second;
                    break;
                }
                // Out of this function: followable only when it is the
                // entry of another supported function (an indirect tail
                // call — the machine would execute that code with the
                // same register state).
                const auto fit = tab.entryAt.find(tgtAddr);
                if (fit != tab.entryAt.end()) {
                    curFn = fit->second;
                    fn = tab.fns[curFn];
                    blockAt = &tab.blockAt[curFn];
                    cur = fn->entry;
                    break;
                }
                r.outcome = IrOutcome::ForeignTarget;
                return r;
            }
            case TermKind::TailCall: {
                // Direct jump to another function (jal x0). The scan-time
                // fixpoint guarantees term.target names a supported
                // entry; missing here is an IR/table inconsistency.
                const auto it = tab.entryAt.find(term.target);
                if (it == tab.entryAt.end()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                curFn = it->second;
                fn = tab.fns[curFn];
                blockAt = &tab.blockAt[curFn];
                cur = fn->entry;
                break;
            }
            case TermKind::Fall: {
                if (b.succ.empty()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                cur = b.succ.front();
                break;
            }
            default:
                r.outcome = IrOutcome::NavError;
                return r;
        }
    }
}

// Prime env exactly like Rv64Emu::reset(): all GPRs zero (absent map
// entries read as 0), ra = kRv64HaltPc, sp = stack top, args in a0..a7.
void primeEnv(Env& env, const std::vector<uint64_t>& args, Addr sp) {
    env.clear();
    env[dc::rv::RA] = kHaltPc;
    env[dc::rv::SP] = sp;
    for (size_t i = 0; i < args.size() && i < 8; ++i)
        env[dc::rv::A0 + i] = args[i];
}

// ---------------------------------------------------------------------------
// Machine side.
//
// Rv64Emu is stepped directly (not via run()) so the stop classes stay
// distinct — run() folds -1 (fault) and -2 (budget) into one `faulted`
// flag, which the budget-retry logic needs separated. reset() primes
// regs/pc/steps exactly like run(); memory regions persist across runs
// (same caveat as Emulator::reset — callers use a fresh emu for
// memory-touching cases).
// ---------------------------------------------------------------------------

MachOut runMachineRv64(dc::Rv64Emu& emu, Addr entry,
                       const std::vector<uint64_t>& args,
                       uint64_t budget) {
    emu.reset(entry, args);
    MachOut r;
    for (;;) {
        const int rc = emu.step(budget);
        if (rc == 0) continue;
        r.ok = rc == 1;
        r.faulted = rc == -1;
        r.syscall = rc == -3;
        r.unsupported = rc == -4;
        r.budgetOut = rc == -2;
        r.retval = emu.reg(dc::rv::A0);
        r.pc = emu.pc();
        r.steps = emu.steps();
        return r;
    }
}

// Compare the IR env against the machine register file: x0..x31 as
// 64-bit values (absent env entries read as 0, matching the machine's
// cleared regs_).
bool regsMatchRv64(const Env& env, const dc::Rv64Emu& emu) {
    for (uint32_t r = 0; r < 32; ++r) {
        const auto it = env.find(r);
        const uint64_t irv = it == env.end() ? 0ull : it->second;
        if (irv != emu.reg(r)) return false;
    }
    return true;
}

// Dump every differing register between env and emu (bounded output).
void dumpRegDiffsRv64(const Env& env, const dc::Rv64Emu& emu) {
    for (uint32_t r = 0; r < 32; ++r) {
        const auto it = env.find(r);
        const uint64_t irv = it == env.end() ? 0ull : it->second;
        const uint64_t ev = emu.reg(r);
        if (irv != ev) {
            std::fprintf(stderr, "    x%-2u ir=0x%016llx emu=0x%016llx\n",
                         r,
                         static_cast<unsigned long long>(irv),
                         static_cast<unsigned long long>(ev));
        }
    }
}

// ---------------------------------------------------------------------------
// Driver config — plugs this port into the shared dtd64 driver.
// ---------------------------------------------------------------------------

struct Rv64Cfg {
    using Emu = dc::Rv64Emu;
    using Mem = FlatMem64;
    using Tab = IrFuncTab;

    static constexpr const char* kTag = "ir_difftest_rv64";
    static constexpr const char* kArchName = "RV64";
    static constexpr ArchId kArch = ArchId::RV64;
    static constexpr uint32_t kSeed = 0x1DEAF001;
    static constexpr Addr kStackPad = 16;   // psABI 16-byte alignment
    static constexpr Addr kSpAdj = 0;
    static constexpr int kNArgs = 8;
    static constexpr uint64_t kEmuBudget = 4000000;
    static constexpr uint64_t kIrBudget = 4000000;
    static constexpr uint64_t kEmuBudgetRetry = 16000000;
    static constexpr const char* kTraceArg = "a0";
    static constexpr const char* kRetWhy = "a0 mismatch";
    static constexpr const char* kMOTag = "a0";
    static constexpr const char* kNoMemWarn =
        "no memory template; load/store functions will be skipped";

    static void ensureBackend() {}

    static const char* scan(const Function& fn, bool& usesMemory,
                            std::vector<Addr>* tailTargets,
                            bool* hasIndirect,
                            std::vector<Addr>* callTargets,
                            bool* hasDynCall) {
        return dtd64::scanSupportedImpl<Rv64Scan>(
            fn, usesMemory, tailTargets, hasIndirect, callTargets,
            hasDynCall);
    }

    static IrResult evalIr(const Tab& tab, int fi, Env& env,
                           uint64_t budget, Mem* mem) {
        return runIr(tab, fi, env, budget, mem);
    }

    static MachOut runMachine(Emu& emu, Addr entry,
                              const std::vector<uint64_t>& args,
                              uint64_t budget) {
        return runMachineRv64(emu, entry, args, budget);
    }

    static void primeEnvCase(Env& env, const std::vector<uint64_t>& args,
                             Addr sp, Mem*) {
        primeEnv(env, args, sp);
    }

    static void makeArgs(int i, bool bounded, std::mt19937& rng,
                         std::vector<uint64_t>& args) {
        dtd64::genArgsBasic(i, bounded, rng, args);
    }

    static bool regsMatch(const Env& env, const Emu& emu) {
        return regsMatchRv64(env, emu);
    }

    static void dumpDiffs(const Env& env, const Emu& emu) {
        dumpRegDiffsRv64(env, emu);
    }

    static void computeMemNeed(std::vector<dtd64::LiftedFn>& lifted,
                               const std::vector<char>& supported,
                               const std::unordered_map<Addr, int>&
                                   liftIndex) {
        dtd64::memNeedFixpointImpl(lifted, supported, liftIndex);
    }

    static bool tabAddPre(dtd64::LiftedFn&, Tab&, const Mem*) {
        return true;
    }

    static void tabAddPost(dtd64::LiftedFn&, Tab&,
                           const dc::ImageProgramView&) {}

    static const char* phase4Skip(const dtd64::LiftedFn& lf,
                                  bool memTemplOk, int) {
        return lf.memNeed && !memTemplOk ? "no memory template" : nullptr;
    }

    static const Mem* caseMemTempl(const dtd64::LiftedFn& lf,
                                   bool memTemplOk, const Mem& t) {
        return memTemplOk && lf.memNeed ? &t : nullptr;
    }
};

}  // namespace

int main(int argc, char** argv) {
    return dtd64::difftestMainImpl<Rv64Cfg>(argc, argv);
}
