// x86-64 IR lifter (BUILD_PLAN Phase 2, x86-64 slice) — bounded subset.
//
// Coverage (mnemonic -> IR):
//   mov (incl. movabs imm64 and moffs forms Zydis reports as MOV),
//   movzx, movsx, movsxd, lea
//   add, or, adc, sbb, and, sub, xor, cmp, test   (reg/r-mem/imm forms)
//   inc, dec, neg, not
//   shl, shr, sar                            (imm count + CL count)
//   imul                                           (1/2/3-operand forms)
//   push, pop, call, ret, jmp, jcc (all cc),
//   jcxz/jecxz/jrcxz, loop/loope/loopne
//   xchg, nop, endbr32/64, pause
//   cmovcc (all), setcc (all)
//   cbw, cwde, cdqe, cwd, cdq, cqo, leave
//   clc, stc, cmc, cld, std                    (CF/DF only)
//   pushf/popf (flag image subset), push/pop r/m
//   bsf, bsr, tzcnt, lzcnt, popcnt
//   bswap
//   xadd, cmpxchg
//   rol, ror (imm + CL counts), rcl, rcr (imm counts only)
//   shld, shrd (imm + CL counts)
//   bt, bts, btr, btc (imm index, or reg index for reg dst)
//   mul, div, idiv (r/m source; w<=32 exact, w=64 via intrinsics)
//   movs*/stos*/lods*/scas*/cmps* string ops, incl. rep/repe/repne
//     (modeled as one body pass + conditional back-edge to pc; DF via
//     the kFlagDF pseudo — see FLAGS MODEL)
//   SSE/AVX moves: movss/movsd (scalar merge), movups/movupd/movaps/
//     movapd/movdqa/movdqu/movntdq/movntps/movntpd/movntdqa/lddqu
//     (128-bit), movd/movq/movntq both directions, vmov* 2-operand
//     forms, vmovss/vmovsd 3-operand merge
//   SSE/AVX scalar FP: add/sub/mul/div/min/max/sqrt ss+sd (+VEX);
//     ucomiss/ucomisd/comiss/comisd (+VEX) -> ZF/PF/CF (+OF/SF for comiss)
//   cvtsi2ss/sd, cvt{,t}{s,d}2si (+VEX): int<->FP, scalar merge
//   packed int: padd/psub b/w/d/q, pcmpeq b/w/d/q, pcmpgt b/w/d/q
//     (incl. SSE4.1 pcmpeqq/pcmpgtq, all +VEX)
//   packed shifts: psll/psrl/psra w/d/q (imm8 or xmm count),
//     pslldq/psrldq byte shifts (+VEX)
//   punpckl/h bw/wd/dq/qdq, pshufd/pshuflw/pshufhw, shufps/shufpd (+VEX)
//   movhlps/movlhps, extractps/pextrb/d/q, insertps/pinsrb/d/q (+VEX)
//   pmovmskb (+VEX)
//   packed FP: add/sub/mul/div/min/max/sqrt ps/pd, and/andn/or/xor
//     ps/pd (+VEX)
//   movbe, crc32 (intrinsic), movnti (as store)
//   rdpid (opaque intrinsic), cpuid/xgetbv (opaque clobbers),
//     cmpxchg16b (select-modeled 128-bit exchange)
//   x87 FPU: fld/fst/fstp/fist/fistp/fisttp/fild (m16/32/64),
//     fadd..fdivr + faddp..fdivrp + fiadd..fidivr, fcom/fucom/
//     fcomp/fucomp/fcompp/fucompp/ficom/ficomp (-> FSW pseudo),
//     fcomi/fucomi/fcomip/fucomip (-> EFLAGS), fcmov* (cond on FSW),
//     fxch, fchs/fabs/fsqrt, fsin/fcos/f2xm1/fptan/fpatan/fyl2x/
//     fyl2xp1/fprem/fprem1/fscale (intrinsic), fincstp/fdecstp/
//     fninit, fnstsw/fnstcw, ffree/ffreep, fld1/z/pi/l2e/l2t/lg2.
//     Stack = 8 phys pseudo-slots + lazy TOP (double precision only —
//     see X87 section); fldcw/fnclex/fnop/fwait nops; fnstenv/fxsave/
//     fxrstor/fldenv/fnsave/frstor store+reload modeled x87 state;
//     fbld/fbstp/fxam/fsincos/xsave*/xrstor* opaque.
//   adcx/adox (single-flag carry add), rdtsc/rdtscp, rdrand/rdseed
//     (opaque value + opaque CF), lfs/lgs/lss (offset only; selector
//     ignored), sahf/lahf, xlat, invlpg/invd/wbinvd (nops),
//     syscall/sysenter/int3/into/hlt/ud* (opaque marker)
//   fences/prefetch/clflush/emms -> nops
//
//   VEX.256/ymm: vmov* packed moves, vpxor/vpor/vpand/vpandn,
//     vpadd/psub/pcmpeq/pcmpgt (+saturating) b/w/d/q, vpsll/psrl/psra
//     w/d/q + vpsllq/vpsrlq imm+reg counts, vpslldq/vpsrldq,
//     vpunpck*, vpshufd/vpshuflw/vpshufhw/vpshufb/vpalignr (per-128-lane),
//     vshufps/vshufpd, packed FP vaddps/pd..vmaxps/pd + and/or/xor/andn
//     ps/pd, vpbroadcastss/sd/b/w/d/q/i128, vzeroupper/vzeroall.
//     AVX2 lane-wise: vperm2i128/vperm2f128, vinserti128/vextracti128,
//     vpermd/vpermps/vpermpd/vpermq, vpermilps/vpermilpd (imm+reg forms),
//     vphaddw/d/sw + vphsubw/d/sw (and legacy phadd*/phsub* on
//     xmm/mm), movmskps/movmskpd (xmm/ymm -> r32/r64),
//     vpmulhrsw/pmulhrsw (s16 mul-high with rounding + s16 sat),
//     vcvtps2pd/vcvtdq2pd/vcvtpd2ps/vcvtpd2dq/vcvttpd2dq ymm forms
//     (per-128-lane in-lane conversions).
//   AVX2 gather: vpgatherdd/dq/qd/qq, vgatherdps/dpd/qps/qpd
//     (VEX.128 + VEX.256) — per-lane Select(maskMSB, Load(addr_i),
//     oldLane) merged by Concat; see liftGather for the documented
//     approximations (masked-off lanes still carry a Load node).
//     Scatter has no VEX encoding (AVX-512 EVEX-only; lifted under
//     EVEX below).
//     ymmN state = xmmN (low 128, id 0x4000+N) + pseudo kYmmHiBase+N
//     (high 128) — see YMM STATE below. VEX.128 writes zero the ymm
//     upper half (post-pass in run()); legacy SSE preserves it.
//
//   AVX-512/EVEX (128/256/512): the integer/FP ALU subset
//     (vpand*/vpor*/vpxor*/vpandn*, vpadd*/vpsub* incl. saturating,
//     vpmul*/vpmulh*, vadd*/vsub*/vmul*/vdiv*/vmin*/vmax* ps/pd),
//     vmovdqu*/vmovdqa* moves, k-destination compares
//     (vpcmpeq*/vpcmpgt*), imm and variable packed shifts
//     (vpsll*/vpsrl*/vpsra* w/d/q), kmov*, embedded broadcast
//     ({1toN}) memory operands, and {k}/{k}{z} writemasking.
//     Masked stores (vmovdqu*/vmovdqa* [mem]{k}) and scatters
//     (vpscatter*/vscatter*) lift through Stmt::mask per-lane store
//     predicates. zmmN state = xmmN + kYmmHiBase+N + kZmmHi2Base+N +
//     kZmmHi3Base+N (four 128-bit chunks); k0..k7 masks are
//     kMaskBase+0..7. Writes zero every chunk above the vector
//     length (EVEX zeroes to MAXVL=512). All 32 lanes are modeled —
//     xmm16+/ymm16+/zmm16+ live in the kXmmExtBase/kYmmHiBase/
//     kZmmHi* pseudo ranges extended to 32 entries.
//     Also lifted: vpcompressd/q + vpexpandd/q (control-mask lane
//     compress/expand) and the VPGATHER*/VGATHER* gathers (per-lane
//     Select(mask, Load, oldLane) like the VEX gathers). {sae} and
//     {rn-sae} forms lift as their plain counterparts (the IR has no
//     rounding-mode or FP-exception state; {rd/ru/rz-sae} stay
//     opaque).
//
// Still opaque: most MMX arithmetic, fsincos/fxam/fbld/fbstp and the
// x87 env save/restore family, most other packed shuffles/minmax/
// extends/packs, remaining horizontal ops (XOP phadd variants),
// gather-prefetch hints (vgatherpf*/vscatterpf*), non-default embedded
// rounding ({rd/ru/rz-sae}), permutes/converts and all other EVEX forms
// outside the whitelist above, plus all MVEX/KNC encodings, xsave
// family, monitor/mwait, ...
//
// FLAGS MODEL (lazy EFLAGS): ALU ops assign pseudo-registers
// kFlagCF/ZF/SF/OF/PF (0x600..0x604) BEFORE the destination write so the
// flag expressions read pre-instruction operand values. jcc/setcc/cmovcc/
// adc/sbb read those pseudo-registers. adc/sbb snapshot CF into
// kScratchReg before the flag writes so both the result and the new CF
// see the OLD carry (a plain reg read after the CF assign would see the
// new one — the "flag double-emit" hazard this ordering avoids).
// Width-correctness: flags are computed on the operand-width window
// (8/16/32/64) — ZF/SF/PF/CF/OF are exact for add/sub/logic/inc/dec/neg/
// cmp/test at all widths; adc/sbb OF ignores the carry-in at 64 bits
// (documented imprecision); shift OF is only modeled for count==1 and
// shift CF only for immediate counts (CL-count shifts assign CF/OF=0,
// preserved when the masked count is 0 — documented imprecision);
// PF is computed exactly via CPop; AF is NOT modeled. DF IS modeled via
// the kFlagDF pseudo (cld/std/popf/string ops).
// inc/dec preserve CF (no assign), matching the architecture.
// cld/std assign kFlagDF; string ops read it to pick +size/-size
// pointer deltas (DF=1 -> decrement, the x86 direction-flag semantics).
// popf/pushf model only the flags the lifter tracks (CF/PF/ZF/SF/DF/OF);
// the remaining EFLAGS bits read as 0 on pushf and are left untouched
// on popf (documented imprecision).
//
// SEMANTIC NOTES / LIMITATIONS:
//   * Sub-64-bit register writes preserve the unwritten upper bits via
//     Concat/Extract (x86 partial-register semantics); 32-bit writes
//     zero-extend (x86-64 rule).
//   * `call` is modeled as a Call stmt only — the pushed return address
//     and rsp adjustment are implicit (the ABI restores rsp before ret).
//   * `ret imm16` emits an rsp += imm16 assign before Return.
//   * imul one-operand 64-bit form uses Intrinsic id 1 ("x86 mulh64s")
//     for the signed high half — no 64x64->128 BinOp exists yet.
//   * High-byte registers AH/CH/DH/BH are rejected (unsupported marker).
//   * RIP-relative memory uses pc+length as the base (correct).
//   * Segment overrides (fs/gs) are ignored.
//   * loop/jcxz-family decrement RCX (64-bit form; the addr-size
//     ECX/CX variants are not distinguished — documented).
//   * xchg with a memory operand whose address register is also the
//     other operand (`xchg rax, [rax]`) reads the NEW base — accepted
//     imprecision for a pathological encoding.
//   * String ops: `rep`-prefixed forms emit the body once, decrement
//     rcx, and CondJump back to pc while rcx != 0 (repe/repne also test
//     ZF). A rep string op entered with rcx == 0 still executes one
//     body pass — accepted imprecision (real code virtually never
//     relies on the zero-trip case). Address-size override (67h) is
//     rejected; segment overrides on rsi/rdi are ignored. Non-rep
//     string ops execute exactly one pass. #DE faults (div/idiv
//     overflow or zero divisor) are not modeled.
//   * rcl/rcr are lifted only for IMMEDIATE counts (bounded unroll,
//     count masked to 5/6 bits, <= 63 steps); the CL-count forms stay
//     opaque. OF is modeled only for count == 1.
//   * rol/ror/shld/shrd model count-0 as "all flags preserved" via
//     Select guards; count > operand width for shld/shrd yields the
//     source operand (documented approximation); OF is modeled only
//     for count == 1 (0 otherwise).
//   * bt/bts/btr/btc with a register bit index on a MEMORY destination
//     are rejected (the bit string can extend past the operand into
//     adjacent memory); register destinations take index mod width.
//   * cmpxchg with dst == rax skips the redundant accumulator write
//     (the comparison is then trivially equal).
//   * mul/div/idiv at 64-bit operand width use Intrinsic nodes for the
//     128-bit products/quotients/remainders (ids below); narrower
//     widths compute exactly in the 64-bit domain. mul/div/idiv write
//     no flags (architecturally undefined) — modeled as preserved.
//   * movss/movsd use legacy-SSE merge semantics (destination upper
//     bits preserved for both register and memory sources). movq xmm
//     forms zero the upper 64 bits; movd/movq gpr forms zero-extend.
//     SSE alignment faults are not modeled.

#include "x64_common.hpp"

#include <Zydis.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <unordered_map>
#include <vector>

namespace dc {
namespace x64 {
namespace {

// Intrinsic ids for 64-bit multiply/divide helpers that have no BinOp
// (the operands/results are 128-bit). Kept in the dc_x86-local id space;
// emit/passes treat unknown intrinsics opaquely.
constexpr uint32_t kIntrinsicMulH64S = 1;    // (a,b) -> sxt128(a*b) hi64
constexpr uint32_t kIntrinsicMulHU64U = 2;   // (a,b) -> uxt128(a*b) hi64
constexpr uint32_t kIntrinsicDivU128Q = 3;   // (lo,hi,div) -> quot64
constexpr uint32_t kIntrinsicDivU128R = 4;   // (lo,hi,div) -> rem64
constexpr uint32_t kIntrinsicDivS128Q = 5;   // (lo,hi,div) -> quot64
constexpr uint32_t kIntrinsicDivS128R = 6;   // (lo,hi,div) -> rem64
// dc_x86-local ids for SSE/AVX helpers with no IR node (round 2).
// All are pure functions of their arguments; emit/passes treat
// unknown intrinsics opaquely.
constexpr uint32_t kIntrinsicCvttF32I32 = 7;  // trunc f32 -> i32
constexpr uint32_t kIntrinsicCvttF64I32 = 8;  // trunc f64 -> i32
constexpr uint32_t kIntrinsicCvttF32I64 = 9;  // trunc f32 -> i64
constexpr uint32_t kIntrinsicCvttF64I64 = 10; // trunc f64 -> i64
constexpr uint32_t kIntrinsicI64ToF32 = 11;   // cvtsi2ss r/m64 -> f32
constexpr uint32_t kIntrinsicI64ToF64 = 12;   // cvtsi2sd r/m64 -> f64
constexpr uint32_t kIntrinsicRdpid = 13;      // IA32_TSC_AUX read
constexpr uint32_t kIntrinsicCrc32 = 14;      // (oldDst, src, imm w) -> crc
// dc_x86-local ids for round-3 helpers (all pure functions of their
// args; emit/passes treat unknown intrinsics opaquely).
constexpr uint32_t kIntrinsicPdep = 15;       // (src, mask) -> deposited bits
constexpr uint32_t kIntrinsicPext = 16;       // (src, mask) -> extracted bits
// dc_x86-local ids for round-4 helpers (x87 transcendentals have no IR
// node; emit/passes treat unknown intrinsics opaquely).
constexpr uint32_t kIntrinsicX87Fn = 17;      // (subop, st0, st1) -> f64
constexpr uint32_t kIntrinsicF64ToI64RN = 18; // f64 bits -> i64 (RN)
// Narrow div/idiv (w in {8,16,32}): (sext/zext dividend64, sext/zext
// divisor64, imm w, imm isSigned) -> quotient/remainder. The 128-bit
// intrinsics above cannot express the w-bit quotient-overflow #DE
// condition, so narrow div uses these; the emu faults on #DE (zero
// divisor / quotient outside the w-bit range) instead of producing a
// truncated value.
constexpr uint32_t kIntrinsicDivNQ = 19;      // -> quotient
constexpr uint32_t kIntrinsicDivNR = 20;      // -> remainder

uint64_t maskFor(int w) {
    return w >= 64 ? ~uint64_t{0} : ((uint64_t{1} << w) - 1);
}

// Signed bound of a w-bit operand: min/max representable signed value.
int64_t minSignedFor(int w) {
    if (w >= 64) return std::numeric_limits<int64_t>::min();
    return -(int64_t{1} << (w - 1));
}
int64_t maxSignedFor(int w) {
    if (w >= 64) return std::numeric_limits<int64_t>::max();
    return (int64_t{1} << (w - 1)) - 1;
}

// Which ALU family a mnemonic belongs to (drives flag computation).
enum class AluKind { Add, Adc, Sub, Sbb, Logic };

// Normalized condition codes shared by jcc/cmovcc/setcc.
enum class Cond : uint8_t {
    O, NO, B, NB, BE, NBE, L, NL, LE, NLE, S, NS, P, NP, Z, NZ
};

struct Lifter {
    const ZydisDecodedInstruction& insn;
    const ZydisDecodedOperand* ops;
    int nops;
    Addr pc;
    LiftedInsn out;
    // Explicit (visible) operands in Intel-syntax order.
    std::vector<const ZydisDecodedOperand*> vis;

    Lifter(const ZydisDecodedInstruction& i, const ZydisDecodedOperand* o,
           Addr p)
        : insn(i), ops(o), nops(static_cast<int>(i.operand_count)), pc(p) {
        for (int k = 0; k < nops; ++k) {
            if (ops[k].visibility == ZYDIS_OPERAND_VISIBILITY_EXPLICIT)
                vis.push_back(&ops[k]);
        }
    }

    // ------------------------------------------------------------------
    // Expr helpers
    // ------------------------------------------------------------------
    static ExprPtr imm(int64_t v) { return Expr::makeImm(v); }
    static ExprPtr regE(uint32_t id) { return Expr::makeReg(id); }

    // Mask an expr to the low `w` bits (identity for w >= 64).
    static ExprPtr maskTo(ExprPtr e, int w) {
        if (w >= 64) return e;
        return Expr::makeExtract(std::move(e), 0, w);
    }
    // Extension nodes to `w` bits. The ext kind is ALWAYS emitted (even
    // for w == 64): eval-time extension is driven by the operand's own
    // nbits, so ZeroExt/SignExt to 64 correctly widens a narrow pattern
    // and is an identity on an already-64-bit one. Skipping the node
    // for w == 64 silently produced zero-extension where sign-extension
    // (or a 64-bit arithmetic domain) was required — the cdq/cdqe,
    // movsx/movsxd, sar, imul and mul/div/idiv bugs all traced here.
    static ExprPtr zextTo(ExprPtr e, int w) {
        return Expr::makeZeroExt(std::move(e), w);
    }
    static ExprPtr sextTo(ExprPtr e, int w) {
        return Expr::makeSignExt(std::move(e), w);
    }

    void assign(uint32_t dst, ExprPtr v) {
        out.stmts.push_back(Stmt::makeAssign(dst, std::move(v)));
    }
    void assignFlag(uint32_t flag, ExprPtr v) {
        out.stmts.push_back(Stmt::makeAssign(flag, std::move(v)));
    }
    static ExprPtr flagVal(uint32_t flag) { return Expr::makeReg(flag); }
    static ExprPtr isZero(ExprPtr e) {
        return Expr::makeBin(BinOp::Eq, std::move(e), imm(0));
    }
    static ExprPtr notZero(ExprPtr e) {
        return Expr::makeBin(BinOp::Ne, std::move(e), imm(0));
    }
    // Logical NOT of a known 0/1 expr (flag values, comparisons).
    static ExprPtr logNot(ExprPtr e) { return isZero(std::move(e)); }
    static ExprPtr logAnd(ExprPtr a, ExprPtr b) {
        return Expr::makeBin(BinOp::And, std::move(a), std::move(b));
    }
    static ExprPtr logOr(ExprPtr a, ExprPtr b) {
        return Expr::makeBin(BinOp::Or, std::move(a), std::move(b));
    }
    static ExprPtr logXor(ExprPtr a, ExprPtr b) {
        return Expr::makeBin(BinOp::Xor, std::move(a), std::move(b));
    }

    // Parity flag: 1 when the low byte of `v` (a w-bit pattern, w >= 8)
    // has even parity. PF = (popcount(low8) & 1) == 0.
    static ExprPtr parityFlag(const ExprPtr& v) {
        ExprPtr low8 = Expr::makeExtract(v, 0, 8);
        ExprPtr cnt = Expr::makeUn(UnOp::CPop, std::move(low8), 8);
        ExprPtr odd = Expr::makeBin(BinOp::And, std::move(cnt), imm(1));
        return isZero(std::move(odd));
    }

    // ZF/SF/PF assigns shared by every flag-writing op. `resZ` is the
    // masked w-bit result pattern.
    void emitLogicFlags(const ExprPtr& resZ, int w) {
        assignFlag(kFlagZF, isZero(resZ));
        assignFlag(kFlagSF, Expr::makeExtract(resZ, w - 1, 1));
        assignFlag(kFlagPF, parityFlag(resZ));
    }

    // ------------------------------------------------------------------
    // Operand reads
    // ------------------------------------------------------------------
    // w-bit "pattern" of a register: value in [0, 2^w). For w == 64 the
    // raw 64-bit register expr; below that an Extract of the low bits.
    ExprPtr readGprPattern(uint32_t id, int w) const {
        ExprPtr r = regE(id);
        return w >= 64 ? r : Expr::makeExtract(std::move(r), 0, w);
    }

    // Effective address expr for a memory operand: [base + index*scale +
    // disp]. RIP/EIP-relative uses pc+length. Absolute (no base/index)
    // uses the displacement alone. Segment overrides are ignored.
    // `rspBias` adds a constant to an RSP base register — used by POP
    // r/m, whose effective address x86 forms AFTER rsp += operand size
    // (the pre-increment value would be wrong).
    ExprPtr addrExpr(const ZydisDecodedOperand& m,
                     int64_t rspBias = 0) const {
        ExprPtr addr;
        bool have = false;
        const ZydisRegister base = m.mem.base;
        if (base == ZYDIS_REGISTER_RIP || base == ZYDIS_REGISTER_EIP) {
            addr = imm(static_cast<int64_t>(pc + insn.length));
            have = true;
        } else if (base != ZYDIS_REGISTER_NONE) {
            const uint32_t id = gprId(base);
            if (id == 0) return nullptr;
            addr = regE(id);
            if (id == kRsp && rspBias != 0)
                addr = Expr::makeBin(BinOp::Add, std::move(addr),
                                     imm(rspBias));
            have = true;
        }
        const ZydisRegister index = m.mem.index;
        if (index != ZYDIS_REGISTER_NONE) {
            const uint32_t id = gprId(index);
            if (id == 0) return nullptr;
            ExprPtr idx = regE(id);
            const uint32_t scale = m.mem.scale == 0 ? 1 : m.mem.scale;
            if (scale != 1)
                idx = Expr::makeBin(BinOp::Mul, imm(scale), std::move(idx));
            addr = have ? Expr::makeBin(BinOp::Add, std::move(addr),
                                        std::move(idx))
                        : std::move(idx);
            have = true;
        }
        const int64_t disp = m.mem.disp.has_displacement
                                 ? m.mem.disp.value
                                 : 0;
        if (disp != 0 || !have) {
            ExprPtr d = imm(disp);
            addr = have ? Expr::makeBin(BinOp::Add, std::move(addr),
                                        std::move(d))
                        : std::move(d);
            have = true;
        }
        return have ? addr : imm(0);
    }

    // w-bit pattern for any operand. `wHint` is the ALU operand width
    // used for immediates (their own size field is unreliable). Returns
    // nullptr for unsupported operand kinds (XMM/vector, high-byte regs,
    // non-64-bit memory, segment regs, ...).
    ExprPtr readOpPattern(const ZydisDecodedOperand& op, int wHint) const {
        switch (op.type) {
            case ZYDIS_OPERAND_TYPE_REGISTER: {
                const ZydisRegister r = op.reg.value;
                const uint32_t id = gprId(r);
                if (id != 0) {
                    const int w = operandWidthBits(op);
                    if (w != 8 && w != 16 && w != 32 && w != 64) return nullptr;
                    // High-byte regs (ah/bh/ch/dh) are bits [8,16) of the
                    // parent — gprId already canonicalizes to the parent.
                    if (isHighByteReg(r)) {
                        return Expr::makeExtract(regE(id), 8, 8);
                    }
                    return readGprPattern(id, w);
                }
                return nullptr;  // XMM/vector/segment/IP — unsupported
            }
            case ZYDIS_OPERAND_TYPE_MEMORY: {
                const int w = operandWidthBits(op);
                if (w != 8 && w != 16 && w != 32 && w != 64) return nullptr;
                if (op.mem.type != ZYDIS_MEMOP_TYPE_MEM) return nullptr;
                ExprPtr a = addrExpr(op);
                if (!a) return nullptr;
                // Plain (non-sign-extending) load: the w-bit pattern.
                return Expr::makeLoad(std::move(a),
                                      static_cast<uint32_t>(w / 8), false);
            }
            case ZYDIS_OPERAND_TYPE_IMMEDIATE: {
                // Pattern at the ALU width: the low wHint bits of the
                // decoded immediate (sign- or zero-extended forms agree
                // on the low bits).
                const int w = wHint > 0 ? wHint : 64;
                const uint64_t pat =
                    static_cast<uint64_t>(op.imm.value.s) & maskFor(w);
                ExprPtr v = imm(static_cast<int64_t>(pat));
                return w >= 64 ? v : Expr::makeExtract(std::move(v), 0, w);
            }
            default:
                return nullptr;
        }
    }

    // Width (bits) of an operand for dst-write decisions.
    static int widthOf(const ZydisDecodedOperand& op) {
        const int w = operandWidthBits(op);
        return (w == 8 || w == 16 || w == 32 || w == 64) ? w : 0;
    }

    // True when `op` can be a write destination (register GPR or plain
    // memory). Used to pre-validate before emitting flag statements.
    bool canWriteDst(const ZydisDecodedOperand& op) const {
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            return gprId(op.reg.value) != 0;
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            return op.mem.type == ZYDIS_MEMOP_TYPE_MEM;
        }
        return false;
    }

    // Write a w-bit masked pattern into a GPR destination, modeling
    // partial-register writes: 32-bit writes zero-extend; 8/16-bit
    // writes preserve the upper bits via Concat.
    void writeGpr(uint32_t id, ExprPtr val, int w) {
        switch (w) {
            case 64:
                assign(id, std::move(val));
                break;
            case 32:
                assign(id, zextTo(std::move(val), 64));
                break;
            case 16: {
                ExprPtr hi = Expr::makeExtract(regE(id), 16, 48);
                ExprPtr lo = zextTo(std::move(val), 16);
                assign(id, Expr::makeConcat(std::move(hi), std::move(lo),
                                            48, 16));
                break;
            }
            case 8: {
                ExprPtr hi = Expr::makeExtract(regE(id), 8, 56);
                ExprPtr lo = zextTo(std::move(val), 8);
                assign(id, Expr::makeConcat(std::move(hi), std::move(lo),
                                            56, 8));
                break;
            }
            default:
                break;
        }
    }

    // Store a w-bit pattern to a memory destination.
    bool writeMem(const ZydisDecodedOperand& op, ExprPtr val, int w) {
        if (w % 8 != 0) return false;
        ExprPtr a = addrExpr(op);
        if (!a) return false;
        out.stmts.push_back(
            Stmt::makeStore(std::move(a), std::move(val),
                            static_cast<uint32_t>(w / 8)));
        return true;
    }

    // Write `val` (w-bit pattern) to a register-or-memory destination.
    bool writeDst(const ZydisDecodedOperand& op, ExprPtr val, int w) {
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const uint32_t id = gprId(op.reg.value);
            if (id == 0) return false;
            // High-byte regs (ah/bh/ch/dh) merge into bits [8,16) of the
            // parent, preserving the low byte and everything above.
            if (isHighByteReg(op.reg.value)) {
                if (w != 8) return false;
                writeGprBits(id, 8, 8, std::move(val));
                return true;
            }
            writeGpr(id, std::move(val), w);
            return true;
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) return writeMem(op, val, w);
        return false;
    }

    // Write a w-bit pattern into bits [bitOff, bitOff+w) of a 64-bit GPR,
    // preserving all other bits (Concat of up to three slices). Used for
    // destinations the flat writeGpr cannot address — currently only AH
    // (div/idiv 8-bit remainder). bitOff must be > 0 here (callers use
    // writeGpr for bitOff == 0).
    void writeGprBits(uint32_t id, int bitOff, int w, ExprPtr val) {
        ExprPtr mid = zextTo(std::move(val), w);
        ExprPtr lo = Expr::makeExtract(regE(id), 0, bitOff);
        const int hiBits = 64 - bitOff - w;
        ExprPtr hi;
        if (hiBits > 0)
            hi = Expr::makeExtract(regE(id), bitOff + w, hiBits);
        ExprPtr body = hi ? Expr::makeConcat(std::move(hi), std::move(mid),
                                             static_cast<uint32_t>(hiBits),
                                             static_cast<uint32_t>(w))
                          : std::move(mid);
        assign(id, Expr::makeConcat(std::move(body), std::move(lo),
                                    static_cast<uint32_t>(64 - bitOff),
                                    static_cast<uint32_t>(bitOff)));
    }

    // Shift/rotate count operand: an IMMEDIATE (explicit or the implicit
    // count-1 of the D0/D1 forms) or the implicit CL register. Zydis marks
    // CL IMPLICIT on the D2/D3 forms, so this scans ALL operands, not just
    // `vis` — scanning only explicit operands silently degraded
    // `shr r, cl` to a count of 1. IMMEDIATE wins when both appear (an
    // 8-bit destination register like `cl` would otherwise look like a
    // CL count). `cntMask` is the architectural count mask (63/31).
    void countInfo(bool& isConst, uint64_t& val, ExprPtr& expr,
                   uint32_t cntMask) const {
        const ZydisDecodedOperand* immOp = nullptr;
        const ZydisDecodedOperand* clOp = nullptr;
        for (int k = 0; k < nops; ++k) {
            const ZydisDecodedOperand& o = ops[k];
            if (o.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                if (!immOp) immOp = &o;
            } else if (o.type == ZYDIS_OPERAND_TYPE_REGISTER && !clOp &&
                       gprId(o.reg.value) == kRcx &&
                       operandWidthBits(o) == 8 &&
                       !isHighByteReg(o.reg.value)) {
                clOp = &o;
            }
        }
        if (immOp) {
            isConst = true;
            val = static_cast<uint64_t>(immOp->imm.value.u) & cntMask;
            expr = imm(static_cast<int64_t>(val));
        } else if (clOp) {
            isConst = false;
            val = 0;
            expr = Expr::makeBin(
                BinOp::And, Expr::makeExtract(regE(kRcx), 0, 8),
                imm(cntMask));
        } else {
            isConst = true;
            val = 1;
            expr = imm(1);
        }
    }

    // Flag-preserving select for count-guarded flag writes: when `cnt`
    // (an integer expr) is zero the flag keeps its old value.
    ExprPtr keepFlagIfZero(const ExprPtr& cnt, uint32_t flag,
                           ExprPtr newVal) const {
        return Expr::makeSelect(isZero(cnt), flagVal(flag), std::move(newVal));
    }

    // ------------------------------------------------------------------
    // Flags
    // ------------------------------------------------------------------
    // Sign-extended 64-bit view of a w-bit pattern (w < 64 only; for
    // w == 64 the pattern IS the signed value already).
    ExprPtr signedView(const ExprPtr& pat, int w) const {
        return w >= 64 ? pat : sextTo(pat, 64);
    }

    // Emit CF/OF for add/sub families. `kind` selects add vs sub; `adc`/
    // `sbb` pass a non-null cfIn (a snapshot of the OLD CF — see the
    // header note; callers must assign kScratchReg = CF before the flag
    // writes). Emits assigns in order: caller must invoke BEFORE the
    // destination write.
    void emitArithFlags(const ExprPtr& pA, const ExprPtr& pB, int w,
                        AluKind kind, const ExprPtr& resZ,
                        const ExprPtr& cfIn) {
        const bool isAdd = (kind == AluKind::Add || kind == AluKind::Adc);
        const bool hasCfIn = cfIn != nullptr;

        // ZF/SF/PF from the masked result.
        emitLogicFlags(resZ, w);

        if (w >= 64) {
            // 64-bit carry/overflow via the dedicated Flag ops. For
            // adc/sbb the carry-in corner is OR-ed in for CF; OF ignores
            // the carry-in (documented).
            ExprPtr cf;
            ExprPtr of;
            if (isAdd) {
                cf = Expr::makeFlag(FlagOp::CarryAdd, pA, pB);
                of = Expr::makeFlag(FlagOp::OverflowAdd, pA, pB);
            } else {
                cf = Expr::makeFlag(FlagOp::CarrySub, pA, pB);
                of = Expr::makeFlag(FlagOp::OverflowSub, pA, pB);
            }
            if (hasCfIn) {
                // a+b+cf carries iff a+b == 2^64-1 && cf (the wrapped
                // partial sum is all-ones); sbb borrows iff a-b == 0 &&
                // cf. OF ignores the carry-in (documented).
                const ExprPtr wrapped =
                    isAdd ? Expr::makeBin(BinOp::Add, pA, pB)
                          : Expr::makeBin(BinOp::Sub, pA, pB);
                const ExprPtr edge = isAdd
                    ? Expr::makeBin(BinOp::Eq, wrapped, imm(-1))
                    : isZero(wrapped);
                cf = logOr(std::move(cf),
                           logAnd(std::move(edge), cfIn));
            }
            assignFlag(kFlagCF, std::move(cf));
            assignFlag(kFlagOF, std::move(of));
            return;
        }

        // w < 64: operands are exact int64 values in [0, 2^w).
        const uint64_t mask = maskFor(w);
        const ExprPtr aS = signedView(pA, w);
        const ExprPtr bS = signedView(pB, w);
        const ExprPtr resS = sextTo(resZ, 64);

        ExprPtr cf;
        ExprPtr of;
        if (isAdd) {
            // Carry-out needs the WRAPPED w-bit sum and the UNWRAPPED
            // 64-bit sum. `t` must be masked explicitly: the IR's BinOp
            // result width is max(operand nbits) — Imm counts as 64 —
            // so `Add(x,x)` canonicalized to `Shl(x,1)` (or any node
            // with a 64-bit operand) would evaluate WITHOUT wrapping
            // at w and `Ne(t64, zext(t))` would fold to 0 (verified:
            // `add di,di` / `add edi,edi` with carry lost CF).
            const ExprPtr t = maskTo(
                Expr::makeBin(BinOp::Add, pA, pB), w);
            const ExprPtr t64 = Expr::makeBin(
                BinOp::Add, zextTo(pA, 64), zextTo(pB, 64));
            ExprPtr carry1 = Expr::makeBin(BinOp::Ne, t64,
                                           zextTo(t, 64));
            if (hasCfIn) {
                // t == mask && cf -> one more carry; result adds cf.
                const ExprPtr edge =
                    Expr::makeBin(BinOp::Eq, t, imm(static_cast<int64_t>(mask)));
                cf = logOr(std::move(carry1), logAnd(std::move(edge), cfIn));
                const ExprPtr sumS = Expr::makeBin(
                    BinOp::Add, aS, Expr::makeBin(BinOp::Add, bS, cfIn));
                of = Expr::makeBin(BinOp::Ne, std::move(sumS), resS);
            } else {
                cf = std::move(carry1);
                const ExprPtr sumS =
                    Expr::makeBin(BinOp::Add, aS, bS);
                of = Expr::makeBin(BinOp::Ne, std::move(sumS), resS);
            }
        } else {
            // Same explicit-mask discipline as the add path: the
            // wrapped difference must be a true w-bit value before
            // the zero-test (see the add-path comment).
            const ExprPtr d = maskTo(
                Expr::makeBin(BinOp::Sub, pA, pB), w);
            ExprPtr borrow =
                Expr::makeBin(BinOp::LtU, pA, pB);
            if (hasCfIn) {
                const ExprPtr edge = isZero(d);
                cf = logOr(std::move(borrow), logAnd(std::move(edge), cfIn));
                const ExprPtr diffS = Expr::makeBin(
                    BinOp::Sub, aS, Expr::makeBin(BinOp::Add, bS, cfIn));
                of = Expr::makeBin(BinOp::Ne, std::move(diffS), resS);
            } else {
                cf = std::move(borrow);
                const ExprPtr diffS =
                    Expr::makeBin(BinOp::Sub, aS, bS);
                of = Expr::makeBin(BinOp::Ne, std::move(diffS), resS);
            }
        }
        assignFlag(kFlagCF, std::move(cf));
        assignFlag(kFlagOF, std::move(of));
    }

    // CF=0/OF=0 for logic ops.
    void emitLogicCF_OF0() {
        assignFlag(kFlagCF, imm(0));
        assignFlag(kFlagOF, imm(0));
    }

    // ------------------------------------------------------------------
    // Control-flow / condition helpers
    // ------------------------------------------------------------------
    // First operand (of any visibility) with the given Zydis type, or
    // nullptr. Used for branch/call targets whose operand may be marked
    // implicit by some Zydis versions.
    const ZydisDecodedOperand* findOperand(ZydisOperandType t) const {
        for (int k = 0; k < nops; ++k)
            if (ops[k].type == t) return &ops[k];
        return nullptr;
    }

    // Absolute target of a relative-immediate control operand
    // (branches, calls): runtime_address + insn.length + displacement.
    Addr relTarget(const ZydisDecodedOperand& op) const {
        return maskAddr(pc + insn.length + op.imm.value.s, 64);
    }

    // The control operand of a branch/call/jump: the first explicit
    // operand when present, else the first IMMEDIATE operand anywhere.
    const ZydisDecodedOperand* ctrlOperand() const {
        if (!vis.empty()) return vis[0];
        return findOperand(ZYDIS_OPERAND_TYPE_IMMEDIATE);
    }

    // Target expr for indirect jmp/call: register -> reg value,
    // memory -> 64-bit load. nullptr for unsupported forms.
    ExprPtr indirectTarget(const ZydisDecodedOperand& op) const {
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            if (isHighByteReg(op.reg.value)) return nullptr;
            const uint32_t id = gprId(op.reg.value);
            if (id == 0) return nullptr;
            return regE(id);
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            if (op.mem.type != ZYDIS_MEMOP_TYPE_MEM) return nullptr;
            ExprPtr a = addrExpr(op);
            if (!a) return nullptr;
            return Expr::makeLoad(std::move(a), 8, false);
        }
        return nullptr;
    }

    // 0/1 condition expr for a normalized Cond, reading the lazy EFLAGS
    // pseudo-registers. Returns nullptr for an out-of-range code.
    ExprPtr condExpr(Cond c) const {
        const auto F = [](uint32_t f) { return Expr::makeReg(f); };
        switch (c) {
            case Cond::O:  return F(kFlagOF);
            case Cond::NO: return isZero(F(kFlagOF));
            case Cond::B:  return F(kFlagCF);
            case Cond::NB: return isZero(F(kFlagCF));
            case Cond::BE: return logOr(F(kFlagCF), F(kFlagZF));
            case Cond::NBE: return isZero(logOr(F(kFlagCF), F(kFlagZF)));
            case Cond::L:  return logXor(F(kFlagSF), F(kFlagOF));
            case Cond::NL: return Expr::makeBin(BinOp::Eq, F(kFlagSF), F(kFlagOF));
            case Cond::LE: return logOr(F(kFlagZF), logXor(F(kFlagSF), F(kFlagOF)));
            case Cond::NLE: return isZero(logOr(F(kFlagZF), logXor(F(kFlagSF), F(kFlagOF))));
            case Cond::S:  return F(kFlagSF);
            case Cond::NS: return isZero(F(kFlagSF));
            case Cond::P:  return F(kFlagPF);
            case Cond::NP: return isZero(F(kFlagPF));
            case Cond::Z:  return F(kFlagZF);
            case Cond::NZ: return isZero(F(kFlagZF));
        }
        return nullptr;
    }

    static bool isJcc(ZydisMnemonic m) {
        switch (m) {
            case ZYDIS_MNEMONIC_JO: case ZYDIS_MNEMONIC_JNO:
            case ZYDIS_MNEMONIC_JB: case ZYDIS_MNEMONIC_JNB:
            case ZYDIS_MNEMONIC_JBE: case ZYDIS_MNEMONIC_JNBE:
            case ZYDIS_MNEMONIC_JL: case ZYDIS_MNEMONIC_JNL:
            case ZYDIS_MNEMONIC_JLE: case ZYDIS_MNEMONIC_JNLE:
            case ZYDIS_MNEMONIC_JS: case ZYDIS_MNEMONIC_JNS:
            case ZYDIS_MNEMONIC_JP: case ZYDIS_MNEMONIC_JNP:
            case ZYDIS_MNEMONIC_JZ: case ZYDIS_MNEMONIC_JNZ:
                return true;
            default: return false;
        }
    }
    static bool isCmov(ZydisMnemonic m) {
        switch (m) {
            case ZYDIS_MNEMONIC_CMOVO: case ZYDIS_MNEMONIC_CMOVNO:
            case ZYDIS_MNEMONIC_CMOVB: case ZYDIS_MNEMONIC_CMOVNB:
            case ZYDIS_MNEMONIC_CMOVBE: case ZYDIS_MNEMONIC_CMOVNBE:
            case ZYDIS_MNEMONIC_CMOVL: case ZYDIS_MNEMONIC_CMOVNL:
            case ZYDIS_MNEMONIC_CMOVLE: case ZYDIS_MNEMONIC_CMOVNLE:
            case ZYDIS_MNEMONIC_CMOVS: case ZYDIS_MNEMONIC_CMOVNS:
            case ZYDIS_MNEMONIC_CMOVP: case ZYDIS_MNEMONIC_CMOVNP:
            case ZYDIS_MNEMONIC_CMOVZ: case ZYDIS_MNEMONIC_CMOVNZ:
                return true;
            default: return false;
        }
    }
    static bool isSetcc(ZydisMnemonic m) {
        switch (m) {
            case ZYDIS_MNEMONIC_SETO: case ZYDIS_MNEMONIC_SETNO:
            case ZYDIS_MNEMONIC_SETB: case ZYDIS_MNEMONIC_SETNB:
            case ZYDIS_MNEMONIC_SETBE: case ZYDIS_MNEMONIC_SETNBE:
            case ZYDIS_MNEMONIC_SETL: case ZYDIS_MNEMONIC_SETNL:
            case ZYDIS_MNEMONIC_SETLE: case ZYDIS_MNEMONIC_SETNLE:
            case ZYDIS_MNEMONIC_SETS: case ZYDIS_MNEMONIC_SETNS:
            case ZYDIS_MNEMONIC_SETP: case ZYDIS_MNEMONIC_SETNP:
            case ZYDIS_MNEMONIC_SETZ: case ZYDIS_MNEMONIC_SETNZ:
                return true;
            default: return false;
        }
    }
    // Map any cc-family mnemonic to its normalized Cond.
    static Cond condOf(ZydisMnemonic m) {
        // Normalize by mnemonic suffix patterns: the Zydis names differ
        // only in prefix (J*/CMOV*/SET*). Compare via small lookup.
        switch (m) {
            case ZYDIS_MNEMONIC_JO: case ZYDIS_MNEMONIC_CMOVO:
            case ZYDIS_MNEMONIC_SETO: return Cond::O;
            case ZYDIS_MNEMONIC_JNO: case ZYDIS_MNEMONIC_CMOVNO:
            case ZYDIS_MNEMONIC_SETNO: return Cond::NO;
            case ZYDIS_MNEMONIC_JB: case ZYDIS_MNEMONIC_CMOVB:
            case ZYDIS_MNEMONIC_SETB: return Cond::B;
            case ZYDIS_MNEMONIC_JNB: case ZYDIS_MNEMONIC_CMOVNB:
            case ZYDIS_MNEMONIC_SETNB: return Cond::NB;
            case ZYDIS_MNEMONIC_JBE: case ZYDIS_MNEMONIC_CMOVBE:
            case ZYDIS_MNEMONIC_SETBE: return Cond::BE;
            case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_CMOVNBE:
            case ZYDIS_MNEMONIC_SETNBE: return Cond::NBE;
            case ZYDIS_MNEMONIC_JL: case ZYDIS_MNEMONIC_CMOVL:
            case ZYDIS_MNEMONIC_SETL: return Cond::L;
            case ZYDIS_MNEMONIC_JNL: case ZYDIS_MNEMONIC_CMOVNL:
            case ZYDIS_MNEMONIC_SETNL: return Cond::NL;
            case ZYDIS_MNEMONIC_JLE: case ZYDIS_MNEMONIC_CMOVLE:
            case ZYDIS_MNEMONIC_SETLE: return Cond::LE;
            case ZYDIS_MNEMONIC_JNLE: case ZYDIS_MNEMONIC_CMOVNLE:
            case ZYDIS_MNEMONIC_SETNLE: return Cond::NLE;
            case ZYDIS_MNEMONIC_JS: case ZYDIS_MNEMONIC_CMOVS:
            case ZYDIS_MNEMONIC_SETS: return Cond::S;
            case ZYDIS_MNEMONIC_JNS: case ZYDIS_MNEMONIC_CMOVNS:
            case ZYDIS_MNEMONIC_SETNS: return Cond::NS;
            case ZYDIS_MNEMONIC_JP: case ZYDIS_MNEMONIC_CMOVP:
            case ZYDIS_MNEMONIC_SETP: return Cond::P;
            case ZYDIS_MNEMONIC_JNP: case ZYDIS_MNEMONIC_CMOVNP:
            case ZYDIS_MNEMONIC_SETNP: return Cond::NP;
            case ZYDIS_MNEMONIC_JZ: case ZYDIS_MNEMONIC_CMOVZ:
            case ZYDIS_MNEMONIC_SETZ: return Cond::Z;
            case ZYDIS_MNEMONIC_JNZ: case ZYDIS_MNEMONIC_CMOVNZ:
            case ZYDIS_MNEMONIC_SETNZ: return Cond::NZ;
            default: return Cond::NZ;  // unreachable — callers check
        }
    }

    // SysV integer argument registers as call-arg exprs (mirrors the
    // RV lifter passing a0..a7). FP args carry no expression slots.
    std::vector<ExprPtr> callArgs() const {
        std::vector<ExprPtr> list;
        for (uint32_t r : x64Arch().conv.intArgRegs)
            list.push_back(regE(r));
        return list;
    }

    // ------------------------------------------------------------------
    // Instruction lifters — each returns false when the operand shape is
    // not supported (caller emits the opaque marker).
    // ------------------------------------------------------------------

    // Two-operand ALU: dst OP src where src may be r/m/imm. Covers
    // add/or/adc/sbb/and/sub/xor/cmp/test — including the
    // accumulator-immediate opcodes (04/05/.../3D) where Zydis marks
    // the AL/AX/EAX/RAX destination IMPLICIT and only the immediate is
    // explicit.
    bool liftAlu2(ZydisMnemonic m) {
        const ZydisDecodedOperand* dOp = nullptr;
        const ZydisDecodedOperand* sOp = nullptr;
        if (vis.size() == 2) {
            dOp = vis[0];
            sOp = vis[1];
        } else if (vis.size() == 1 &&
                   vis[0]->type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            // Accumulator-immediate form: the single explicit operand
            // is the immediate; the destination is the implicit
            // accumulator register operand.
            sOp = vis[0];
            for (int k = 0; k < nops; ++k) {
                const ZydisDecodedOperand& o = ops[k];
                if (o.visibility == ZYDIS_OPERAND_VISIBILITY_IMPLICIT &&
                    o.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    gprId(o.reg.value) != 0) {
                    dOp = &o;
                    break;
                }
            }
        }
        if (!dOp || !sOp) return false;
        const ZydisDecodedOperand& d = *dOp;
        const ZydisDecodedOperand& s = *sOp;
        const int w = widthOf(d);
        if (w == 0) return false;
        // cmp/test have no writeback; everything else writes dst.
        const bool noWrite = (m == ZYDIS_MNEMONIC_CMP ||
                              m == ZYDIS_MNEMONIC_TEST);
        if (noWrite && d.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        // Validate the destination before emitting flag statements so a
        // rejected shape never leaves partial IR behind.
        if (!noWrite && !canWriteDst(d)) return false;

        ExprPtr pA = readOpPattern(d, w);
        ExprPtr pB = readOpPattern(s, w);
        if (!pA || !pB) return false;

        AluKind kind;
        BinOp bop;
        switch (m) {
            case ZYDIS_MNEMONIC_ADD: kind = AluKind::Add; bop = BinOp::Add; break;
            case ZYDIS_MNEMONIC_ADC: kind = AluKind::Adc; bop = BinOp::Add; break;
            case ZYDIS_MNEMONIC_SUB: kind = AluKind::Sub; bop = BinOp::Sub; break;
            case ZYDIS_MNEMONIC_SBB: kind = AluKind::Sbb; bop = BinOp::Sub; break;
            case ZYDIS_MNEMONIC_OR:  kind = AluKind::Logic; bop = BinOp::Or; break;
            case ZYDIS_MNEMONIC_AND: kind = AluKind::Logic; bop = BinOp::And; break;
            case ZYDIS_MNEMONIC_XOR: kind = AluKind::Logic; bop = BinOp::Xor; break;
            case ZYDIS_MNEMONIC_CMP: kind = AluKind::Sub; bop = BinOp::Sub; break;
            case ZYDIS_MNEMONIC_TEST: kind = AluKind::Logic; bop = BinOp::And; break;
            default: return false;
        }

        const bool isAdd = (kind == AluKind::Add || kind == AluKind::Adc);
        const bool hasCfIn = (m == ZYDIS_MNEMONIC_ADC ||
                              m == ZYDIS_MNEMONIC_SBB);
        ExprPtr cfIn;
        if (hasCfIn) {
            // Snapshot OLD CF into the scratch pseudo BEFORE any flag
            // assign: resZ and the new-CF expr both read it, and the CF
            // assign below would otherwise clobber the value they see.
            assign(kScratchReg, flagVal(kFlagCF));
            cfIn = regE(kScratchReg);
        }

        // Result pattern (masked to w bits).
        ExprPtr resZ;
        if (kind == AluKind::Logic || w >= 64) {
            resZ = Expr::makeBin(bop, pA, pB);
            if (hasCfIn && w >= 64)
                resZ = Expr::makeBin(
                    isAdd ? BinOp::Add : BinOp::Sub, std::move(resZ), cfIn);
            if (w < 64) resZ = maskTo(std::move(resZ), w);
        } else {
            // w < 64 arith: exact int64 intermediate, then mask.
            ExprPtr t = Expr::makeBin(bop, pA, pB);
            if (hasCfIn)
                t = Expr::makeBin(isAdd ? BinOp::Add : BinOp::Sub,
                                  std::move(t), cfIn);
            resZ = maskTo(std::move(t), w);
        }

        // Flags FIRST (they read pre-write operand values).
        if (kind == AluKind::Logic) {
            emitLogicCF_OF0();
            emitLogicFlags(resZ, w);
        } else {
            // emitArithFlags emits ZF/SF/PF itself — exactly once.
            emitArithFlags(pA, pB, w, kind, resZ, cfIn);
        }

        if (!noWrite) {
            if (!writeDst(d, std::move(resZ), w)) return false;
        }
        return true;
    }

    bool liftMov() {
        // The moffs forms (A0..A3) encode the register in the opcode,
        // so Zydis marks it IMPLICIT and only the absolute memory
        // operand EXPLICIT — vis then holds a single operand. Recover
        // the dst/src pair from the raw operand list for that case
        // (operand order is still architectural dst, src).
        const ZydisDecodedOperand *d, *s;
        if (vis.size() == 2) {
            d = vis[0];
            s = vis[1];
        } else if (vis.size() == 1 && nops == 2 &&
                   ops[0].visibility != ZYDIS_OPERAND_VISIBILITY_EXPLICIT &&
                   ops[1].visibility == ZYDIS_OPERAND_VISIBILITY_EXPLICIT) {
            d = &ops[0];
            s = &ops[1];
        } else if (vis.size() == 1 && nops == 2 &&
                   ops[0].visibility == ZYDIS_OPERAND_VISIBILITY_EXPLICIT &&
                   ops[1].visibility != ZYDIS_OPERAND_VISIBILITY_EXPLICIT) {
            d = &ops[0];
            s = &ops[1];
        } else {
            return false;
        }
        const int w = widthOf(*d);
        if (w == 0) return false;
        // mov overwrites dst — no read of the old value, no flags.
        ExprPtr pB = readOpPattern(*s, w);
        if (!pB) return false;
        return writeDst(*d, std::move(pB), w);
    }

    // movzx / movsx / movsxd: dst = extend(src at srcW bits).
    bool liftMovExt(ZydisMnemonic m) {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
        const int dstW = widthOf(d);
        const int srcW = widthOf(s);
        if (dstW != 32 && dstW != 64) return false;
        if (srcW != 8 && srcW != 16 && srcW != 32) return false;
        // movsxd without REX.W is `movsxd r32, r/m32`: sign-extending a
        // 32-bit value to 32 bits is the identity, so it behaves exactly
        // like a 32-bit mov (zero-extended into the upper half).
        if (srcW > dstW || (srcW == dstW && srcW != 32)) return false;

        // srcW-bit pattern of the source.
        ExprPtr p;
        if (s.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            if (isHighByteReg(s.reg.value)) return false;
            const uint32_t id = gprId(s.reg.value);
            if (id == 0) return false;
            p = Expr::makeExtract(regE(id), 0, srcW);
        } else if (s.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            if (s.mem.type != ZYDIS_MEMOP_TYPE_MEM) return false;
            ExprPtr a = addrExpr(s);
            if (!a) return false;
            p = Expr::makeExtract(
                Expr::makeLoad(std::move(a),
                               static_cast<uint32_t>(srcW / 8), false),
                0, srcW);
        } else {
            return false;  // movzx/movsx have no immediate form
        }

        const bool sign = (m != ZYDIS_MNEMONIC_MOVZX);
        ExprPtr ext = sign ? sextTo(std::move(p), dstW)
                           : zextTo(std::move(p), dstW);
        return writeDst(d, std::move(ext), dstW);
    }

    bool liftLea() {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& m = *vis[1];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            m.type != ZYDIS_OPERAND_TYPE_MEMORY) {
            return false;
        }
        if (isHighByteReg(d.reg.value)) return false;
        const uint32_t id = gprId(d.reg.value);
        if (id == 0) return false;
        const int w = widthOf(d);
        if (w != 16 && w != 32 && w != 64) return false;
        ExprPtr a = addrExpr(m);
        if (!a) return false;
        // lea r32 truncates the effective address to 32 bits (then
        // zero-extends via the 32-bit write rule).
        ExprPtr val = (w >= 64) ? a : maskTo(std::move(a), w);
        writeGpr(id, std::move(val), w);
        return true;
    }

    bool liftIncDec(ZydisMnemonic m) {
        if (vis.size() != 1) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const int w = widthOf(d);
        if (w == 0) return false;
        ExprPtr pA = readOpPattern(d, w);
        if (!pA) return false;
        const bool isInc = (m == ZYDIS_MNEMONIC_INC);
        ExprPtr resZ = maskTo(
            Expr::makeBin(isInc ? BinOp::Add : BinOp::Sub,
                          pA, imm(1)),
            w);
        // ZF/SF/PF + OF; CF is preserved (no assign — matches x86).
        emitLogicFlags(resZ, w);
        const ExprPtr oldS = signedView(pA, w);
        const int64_t bound = isInc ? maxSignedFor(w) : minSignedFor(w);
        assignFlag(kFlagOF, Expr::makeBin(BinOp::Eq, oldS, imm(bound)));
        return writeDst(d, std::move(resZ), w);
    }

    bool liftNegNot(ZydisMnemonic m) {
        if (vis.size() != 1) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const int w = widthOf(d);
        if (w == 0) return false;
        ExprPtr pA = readOpPattern(d, w);
        if (!pA) return false;
        if (m == ZYDIS_MNEMONIC_NOT) {
            // Bitwise NOT: no flags affected.
            ExprPtr resZ = (w >= 64) ? Expr::makeUn(UnOp::BitNot, pA)
                                     : maskTo(Expr::makeUn(UnOp::BitNot, pA), w);
            return writeDst(d, std::move(resZ), w);
        }
        // NEG: dst = 0 - dst.
        ExprPtr resZ = maskTo(Expr::makeBin(BinOp::Sub, imm(0), pA), w);
        emitLogicFlags(resZ, w);
        assignFlag(kFlagCF, notZero(pA));          // CF = (dst != 0)
        assignFlag(kFlagOF,
                   Expr::makeBin(BinOp::Eq, signedView(pA, w),
                                 imm(minSignedFor(w))));
        return writeDst(d, std::move(resZ), w);
    }

    bool liftShift(ZydisMnemonic m) {
        if (vis.empty()) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const int w = widthOf(d);
        if (w == 0) return false;
        ExprPtr pA = readOpPattern(d, w);
        if (!pA) return false;

        const uint32_t cntMask = (w == 64) ? 63u : 31u;
        bool cntIsConst;
        uint64_t cntVal;
        ExprPtr cntExpr;
        countInfo(cntIsConst, cntVal, cntExpr, cntMask);
        // Masked count of 0 leaves dst VALUE and ALL flags unchanged,
        // but the operand-size write still happens: a 32-bit register
        // destination is zero-extended into its 64-bit register even
        // though the shifted value is unchanged (verified vs Unicorn:
        // `ror ecx,0` clears rcx[63:32] while `ror rcx,0`, `ror cx,0`
        // and `ror cl,0` are true nops). A MEMORY r/m operand is also
        // read (and written back unchanged) — the oracle faults on
        // `shl dword [bad],0`, so the access must be modeled or the
        // lifter runs past a fault Unicorn raises.
        if (cntIsConst && cntVal == 0) {
            if (d.type == ZYDIS_OPERAND_TYPE_MEMORY || canWriteDst(d))
                return writeDst(d, std::move(pA), w);
            return true;
        }

        const bool isShl = (m == ZYDIS_MNEMONIC_SHL);
        const bool isSar = (m == ZYDIS_MNEMONIC_SAR);
        // Const count wider than the operand (8/16-bit only): SHL/SHR
        // produce 0, but SAR saturates to the sign bit — it keeps
        // shifting in copies of msb, so the result is all-ones for a
        // negative operand (verified vs Unicorn: `sar cl,0x18` on
        // cl=0x87 -> 0xff; modeling it as 0 diverged).
        const bool zeroResult =
            !isSar && cntIsConst && cntVal > static_cast<uint64_t>(w);

        ExprPtr resZ;
        if (zeroResult) {
            resZ = imm(0);
        } else if (isSar) {
            ExprPtr wide = (w >= 64) ? pA : sextTo(pA, 64);
            resZ = maskTo(Expr::makeBin(BinOp::Sar, std::move(wide),
                                        cntExpr),
                          w);
        } else {
            const BinOp sop = isShl ? BinOp::Shl : BinOp::Shr;
            resZ = maskTo(Expr::makeBin(sop, pA, cntExpr), w);
        }

        // ZF/SF/PF from the result. For a CL count the masked count can
        // be 0 at runtime — then ALL flags must be preserved, not
        // recomputed from the (unchanged) dst pattern (verified vs
        // Unicorn: `sar eax,cl` with cl&31==0 keeps prior ZF/SF/PF).
        if (cntIsConst) {
            emitLogicFlags(resZ, w);
        } else {
            assignFlag(kFlagZF, keepFlagIfZero(cntExpr, kFlagZF,
                                               isZero(resZ)));
            assignFlag(kFlagSF, keepFlagIfZero(
                                   cntExpr, kFlagSF,
                                   Expr::makeExtract(resZ, w - 1, 1)));
            assignFlag(kFlagPF, keepFlagIfZero(cntExpr, kFlagPF,
                                               parityFlag(resZ)));
        }

        if (cntIsConst) {
            if (zeroResult) {
                assignFlag(kFlagCF, imm(0));
                assignFlag(kFlagOF, imm(0));
            } else {
                // CF = last bit shifted out (exact for 1 <= cnt <= w).
                // For SAR with cnt > w the sign bit keeps shifting out,
                // so CF = msb(pA) — same rule as the CL-count path
                // below (verified vs Unicorn).
                ExprPtr cf;
                if (isSar && cntVal > static_cast<uint64_t>(w)) {
                    cf = Expr::makeExtract(pA, w - 1, 1);
                } else {
                    cf = isShl
                        ? Expr::makeExtract(
                              pA, w - static_cast<int>(cntVal), 1)
                        : Expr::makeExtract(
                              pA, static_cast<int>(cntVal) - 1, 1);
                }
                assignFlag(kFlagCF, cf);
                if (cntVal == 1) {
                    // OF only defined for count == 1: shl ->
                    // msb(result) XOR CF; sar -> 0. For SHR the
                    // architectural OF is msb(result), but the Unicorn
                    // oracle computes msb(result) XOR msb(operand) —
                    // the "sign changed" form — at EVERY width
                    // (verified per-width vs Unicorn, w in {8,16,32,64};
                    // matched here). Larger counts are architecturally
                    // undefined; model as 0.
                    ExprPtr of;
                    if (isSar) {
                        of = imm(0);
                    } else if (!isShl) {
                        of = logXor(Expr::makeExtract(resZ, w - 1, 1),
                                    Expr::makeExtract(pA, w - 1, 1));
                    } else {
                        of = logXor(Expr::makeExtract(resZ, w - 1, 1), cf);
                    }
                    assignFlag(kFlagOF, std::move(of));
                } else {
                    assignFlag(kFlagOF, imm(0));
                }
            }
        } else {
            // CL count: cntExpr is the masked count (cl & cntMask), a
            // runtime value in [0, cntMask]. CF/OF are expressible with
            // select guards mirroring the const path:
            //   count == 0      -> flags unchanged
            //   shl, 1<=c<=w    -> CF = pA bit (w-c); c > w -> CF = 0
            //   shr, 1<=c<=w    -> CF = pA bit (c-1);  c > w -> CF = 0
            //   sar, c < w      -> CF = pA bit (c-1);  c >= w -> CF = msb
            //   OF count == 1   -> shl: msb(res) ^ CF; shr: msb(res) ^
            //     msb(pA) (the Unicorn "sign changed" quirk mirrored
            //     from the const path); sar: 0. count > 1 -> 0.
            // The interp's Select evaluates only the taken branch, so
            // the out-of-range shift amounts built for the c > w cases
            // are never observed.
            const ExprPtr c0 = isZero(cntExpr);
            ExprPtr cfE;
            if (isSar) {
                // c < w -> CF = pA bit (c-1) (same index as SHR); c >= w
                // -> the sign bit keeps shifting out, so CF = msb(pA).
                cfE = Expr::makeSelect(
                    c0, flagVal(kFlagCF),
                    Expr::makeSelect(
                        Expr::makeBin(BinOp::GeU, cntExpr, imm(w)),
                        Expr::makeExtract(pA, w - 1, 1),
                        Expr::makeExtract(
                            Expr::makeBin(
                                BinOp::Shr, pA,
                                Expr::makeBin(BinOp::Sub, cntExpr, imm(1))),
                            0, 1)));
            } else {
                // 1 <= c <= w -> pA bit (w-c) for shl, pA bit (c-1) for
                // shr; c > w -> 0. For shl the index is w-c (c==w gives
                // bit 0, the last bit out); for shr it is c-1.
                const ExprPtr idx = isShl
                    ? Expr::makeBin(BinOp::Sub, imm(w), cntExpr)
                    : Expr::makeBin(BinOp::Sub, cntExpr, imm(1));
                cfE = Expr::makeSelect(
                    c0, flagVal(kFlagCF),
                    Expr::makeSelect(
                        Expr::makeBin(BinOp::GtU, cntExpr, imm(w)),
                        imm(0),
                        Expr::makeExtract(
                            Expr::makeBin(BinOp::Shr, pA, idx), 0, 1)));
            }
            assignFlag(kFlagCF, std::move(cfE));

            ExprPtr ofE;
            if (isSar) {
                // OF is 0 for every nonzero count (count==1 defined as
                // 0; larger counts architecturally undefined -> 0).
                ofE = Expr::makeSelect(isZero(cntExpr), flagVal(kFlagOF),
                                       imm(0));
            } else {
                ExprPtr ofOne;
                if (isShl) {
                    ofOne = logXor(Expr::makeExtract(resZ, w - 1, 1),
                                   flagVal(kFlagCF));
                } else {
                    ofOne = logXor(Expr::makeExtract(resZ, w - 1, 1),
                                   Expr::makeExtract(pA, w - 1, 1));
                }
                ofE = Expr::makeSelect(
                    isZero(cntExpr), flagVal(kFlagOF),
                    Expr::makeSelect(
                        Expr::makeBin(BinOp::Eq, cntExpr, imm(1)),
                        std::move(ofOne), imm(0)));
            }
            assignFlag(kFlagOF, std::move(ofE));
        }

        return writeDst(d, std::move(resZ), w);
    }

    bool liftImul() {
        if (vis.empty() || vis.size() > 3) return false;
        if (vis.size() == 1) {
            // One-operand form: dx:ax / edx:eax / rdx:rax =
            // acc * src where acc is AL/AX/EAX/RAX (the low w bits of
            // rax) — NOT src*src.
            const ZydisDecodedOperand& s = *vis[0];
            const int w = operandWidthBits(s);
            if (w != 8 && w != 16 && w != 32 && w != 64) return false;
            ExprPtr acc = readGprPattern(kRax, w);
            ExprPtr p = readOpPattern(s, w);
            if (!acc || !p) return false;
            // CF/OF = 1 when the signed product does not fit in the
            // w-bit destination (matches the oracle, verified).
            // ZF/SF/PF are architecturally undefined but the oracle
            // computes them from the low w-bit result — mirrored.
            ExprPtr cfof;
            ExprPtr flagRes;
            if (w == 64) {
                // rdx:rax = acc * src; low half wraps mod 2^64,
                // high half via the mulh intrinsic.
                ExprPtr low = Expr::makeBin(BinOp::Mul, acc, p);
                ExprPtr hi =
                    Expr::makeIntrinsic(kIntrinsicMulH64S, {acc, p});
                ExprPtr sextHi = Expr::makeSelect(
                    Expr::makeExtract(low, 63, 1), imm(-1), imm(0));
                cfof = Expr::makeBin(BinOp::Ne, std::move(hi),
                                     std::move(sextHi));
                flagRes = low;   // flags read the result expr, not rax
                assign(kRax, std::move(low));
                assign(kRdx,
                       Expr::makeIntrinsic(kIntrinsicMulH64S, {acc, p}));
            } else {
                // 64-bit signed domain: the product of two sext(w)
                // values always fits in 64 bits for w <= 32.
                ExprPtr aA = sextTo(acc, 64);
                ExprPtr aB = sextTo(p, 64);
                ExprPtr prod = Expr::makeBin(BinOp::Mul, aA, aB);
                ExprPtr sextLow =
                    sextTo(Expr::makeExtract(prod, 0, w), 64);
                cfof = Expr::makeBin(BinOp::Ne, prod, std::move(sextLow));
                flagRes = maskTo(prod, w);
                if (w == 8) {
                    // AX = AL * r/m8 (no dx write).
                    writeGpr(kRax, maskTo(prod, 16), 16);
                } else {
                    writeGpr(kRax, maskTo(prod, w), w);
                    // dx/edx = prod >> w kept to w bits (the
                    // sign-extended high half of the 2w-bit product).
                    ExprPtr hi = maskTo(
                        Expr::makeBin(BinOp::Sar, prod, imm(w)), w);
                    writeGpr(kRdx, std::move(hi), w);
                }
            }
            assignFlag(kFlagCF, cfof);
            assignFlag(kFlagOF, std::move(cfof));
            emitLogicFlags(flagRes, w);
            return true;
        }

        // Two- and three-operand forms: dst = dst * src (or src1 * src2).
        const ZydisDecodedOperand& d = *vis[0];
        const int w = widthOf(d);
        if (w == 0 || d.type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
        if (!canWriteDst(d)) return false;
        ExprPtr pA, pB;
        if (vis.size() == 2) {
            pA = readOpPattern(d, w);
            pB = readOpPattern(*vis[1], w);
        } else {
            pA = readOpPattern(*vis[1], w);
            pB = readOpPattern(*vis[2], w);
        }
        if (!pA || !pB) return false;
        ExprPtr resZ = maskTo(Expr::makeBin(BinOp::Mul, pA, pB), w);
        // CF/OF = 1 when the signed product does not fit in w bits
        // (verified vs the oracle): in the 64-bit signed domain the
        // product sign-extends back to the w-bit result iff it fits.
        ExprPtr cfof;
        if (w == 64) {
            ExprPtr low = resZ;
            ExprPtr hi =
                Expr::makeIntrinsic(kIntrinsicMulH64S, {pA, pB});
            ExprPtr sextHi = Expr::makeSelect(
                Expr::makeExtract(low, 63, 1), imm(-1), imm(0));
            cfof = Expr::makeBin(BinOp::Ne, std::move(hi),
                                 std::move(sextHi));
        } else {
            ExprPtr prod = Expr::makeBin(
                BinOp::Mul, sextTo(pA, 64), sextTo(pB, 64));
            ExprPtr sextLow =
                sextTo(Expr::makeExtract(prod, 0, w), 64);
            cfof = Expr::makeBin(BinOp::Ne, std::move(prod),
                                 std::move(sextLow));
        }
        assignFlag(kFlagCF, cfof);
        assignFlag(kFlagOF, std::move(cfof));
        // ZF/SF/PF undefined architecturally; the oracle computes them
        // from the w-bit result — mirrored.
        emitLogicFlags(resZ, w);
        return writeDst(d, std::move(resZ), w);
    }

    bool liftPushPop(bool isPush) {
        if (vis.size() != 1) return false;
        const ZydisDecodedOperand& op = *vis[0];
        // Stack operand size: 64-bit default, 16 with the operand-size
        // prefix (insn.operand_width is in bits).
        const int w = (insn.operand_width == 16) ? 16 : 64;
        const uint32_t dec = static_cast<uint32_t>(w / 8);
        if (isPush) {
            ExprPtr val = readOpPattern(op, w);
            if (!val) return false;
            // push: [rsp - dec] = val; rsp -= dec. The store reads the
            // OLD rsp (its stmt precedes the rsp assign).
            ExprPtr addr = Expr::makeBin(BinOp::Sub, regE(kRsp), imm(dec));
            out.stmts.push_back(
                Stmt::makeStore(std::move(addr), std::move(val), dec));
            assign(kRsp, Expr::makeBin(BinOp::Sub, regE(kRsp), imm(dec)));
            return true;
        }
        // pop: val = [rsp]; dst = val; rsp += dec. Two x86 quirks:
        //  * `pop rsp` itself — the loaded value IS the new rsp; there
        //    is no surviving separate increment.
        //  * `pop r/m` — the destination effective address is formed
        //    AFTER rsp += dec (verified vs Unicorn: `pop [rsp]` stores
        //    to [rsp_old + 8], not [rsp_old]).
        ExprPtr val = Expr::makeLoad(regE(kRsp), dec, false);
        int dw = widthOf(op);
        if (dw == 0) dw = w;
        if (dw != w) return false;  // operand/stack size must agree
        const bool dstIsRsp =
            (op.type == ZYDIS_OPERAND_TYPE_REGISTER &&
             gprId(op.reg.value) == kRsp && dw == 64);
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            ExprPtr a = addrExpr(op, dec);
            if (!a) return false;
            out.stmts.push_back(
                Stmt::makeStore(std::move(a), std::move(val), dec));
        } else {
            if (!writeDst(op, val, dw)) return false;
        }
        if (!dstIsRsp)
            assign(kRsp, Expr::makeBin(BinOp::Add, regE(kRsp), imm(dec)));
        return true;
    }

    bool liftCall() {
        const ZydisDecodedOperand* tgt = ctrlOperand();
        ExprPtr callee;
        if (tgt && tgt->type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            callee = imm(static_cast<int64_t>(relTarget(*tgt)));
        } else if (tgt) {
            callee = indirectTarget(*tgt);
        } else {
            return false;
        }
        if (!callee) return false;
        // Call stmt only — pushed return address / rsp adjust implicit.
        out.stmts.push_back(
            Stmt::makeCall(std::move(callee), callArgs()));
        return true;
    }

    bool liftRet() {
        // Optional imm16 operand (any visibility) adjusts rsp after the
        // implicit pop. The Return terminator always pops [rsp] and adds
        // exactly 8, so a pre-stmt `rsp += imm16` would move the pop
        // address — wrong for imm16 != 0 (verified vs Unicorn). Emulate
        // ret imm16 instead: snapshot the return address, apply the
        // full rsp adjust, and take an indirect jump.
        const ZydisDecodedOperand* immOp =
            findOperand(ZYDIS_OPERAND_TYPE_IMMEDIATE);
        const uint64_t adj = immOp ? (immOp->imm.value.u & 0xFFFFu) : 0;
        if (adj == 0) {
            out.term.kind = TermKind::Return;
            return true;
        }
        assign(kScratchReg, Expr::makeLoad(regE(kRsp), 8, false));
        assign(kRsp,
               Expr::makeBin(BinOp::Add, regE(kRsp),
                             imm(static_cast<int64_t>(8 + adj))));
        out.term.kind = TermKind::IndirectJump;
        out.term.targetExpr = regE(kScratchReg);
        return true;
    }

    bool liftJmp() {
        const ZydisDecodedOperand* tgt = ctrlOperand();
        if (!tgt) return false;
        if (tgt->type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            out.term.kind = TermKind::Jump;
            out.term.target = relTarget(*tgt);
            return true;
        }
        ExprPtr t = indirectTarget(*tgt);
        if (!t) return false;
        out.term.kind = TermKind::IndirectJump;
        out.term.targetExpr = std::move(t);
        return true;
    }

    bool liftJcc(ZydisMnemonic m) {
        if (!isJcc(m)) return false;
        const ZydisDecodedOperand* tgt = ctrlOperand();
        if (!tgt || tgt->type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        ExprPtr cond = condExpr(condOf(m));
        if (!cond) return false;
        out.term.kind = TermKind::CondJump;
        out.term.cond = std::move(cond);
        out.term.target = relTarget(*tgt);
        out.term.fallthrough = maskAddr(pc + insn.length, 64);
        return true;
    }

    bool liftJcxz(ZydisMnemonic m) {
        // JRCXZ tests rcx, JECXZ ecx, JCXZ cx (address-size forms).
        // Unlike the loop family these do NOT modify the count register.
        const int w = (m == ZYDIS_MNEMONIC_JRCXZ) ? 64
                    : (m == ZYDIS_MNEMONIC_JECXZ) ? 32 : 16;
        const ZydisDecodedOperand* tgt = ctrlOperand();
        if (!tgt || tgt->type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        ExprPtr cond = isZero(readGprPattern(kRcx, w));
        out.term.kind = TermKind::CondJump;
        out.term.cond = std::move(cond);
        out.term.target = relTarget(*tgt);
        out.term.fallthrough = maskAddr(pc + insn.length, 64);
        return true;
    }

    bool liftLoop(ZydisMnemonic m) {
        // rcx-- then conditional jump. The count operand size follows
        // the address-size attribute (JRCXZ-family widths); LOOP itself
        // always uses RCX in 64-bit mode.
        const int w = (insn.address_width == 32) ? 32 : 64;
        ExprPtr p = readGprPattern(kRcx, w);
        ExprPtr dec = maskTo(Expr::makeBin(BinOp::Sub, p, imm(1)), w);
        if (w == 64) {
            assign(kRcx, dec);
        } else {
            // 32/16-bit count writes preserve the upper bits of rcx.
            writeGpr(kRcx, dec, w);
        }
        const ZydisDecodedOperand* tgt = ctrlOperand();
        if (!tgt || tgt->type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        // Terminator exprs evaluate AFTER the stmts with the GPR shadow
        // dropped, so regE(kRcx) here reads the post-decrement count.
        // LOOP-family jumps while the count is NONZERO (LOOP: rcx!=0;
        // LOOPE/LOOPNE add the ZF test — ZF is the pre-insn flag value,
        // loop does not affect flags).
        const ExprPtr rcxNz = notZero(regE(kRcx));
        ExprPtr cond;
        if (m == ZYDIS_MNEMONIC_LOOP) {
            cond = rcxNz;
        } else if (m == ZYDIS_MNEMONIC_LOOPE) {
            cond = logAnd(rcxNz, flagVal(kFlagZF));
        } else {  // LOOPNE
            cond = logAnd(rcxNz, isZero(flagVal(kFlagZF)));
        }
        out.term.kind = TermKind::CondJump;
        out.term.cond = std::move(cond);
        out.term.target = relTarget(*tgt);
        out.term.fallthrough = maskAddr(pc + insn.length, 64);
        return true;
    }

    bool liftXchg() {
        const ZydisDecodedOperand* dOp = nullptr;
        const ZydisDecodedOperand* sOp = nullptr;
        if (vis.size() == 2) {
            dOp = vis[0];
            sOp = vis[1];
        } else if (vis.size() == 1) {
            // 90+rd accumulator form: the explicit operand is rd, the
            // accumulator (rax/eax/ax/al by operand size) is IMPLICIT.
            dOp = vis[0];
            for (int k = 0; k < nops; ++k) {
                const ZydisDecodedOperand& o = ops[k];
                if (o.visibility == ZYDIS_OPERAND_VISIBILITY_IMPLICIT &&
                    o.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    gprId(o.reg.value) == kRax) {
                    sOp = &o;
                    break;
                }
            }
        }
        if (!dOp || !sOp) return false;
        const ZydisDecodedOperand& d = *dOp;
        const ZydisDecodedOperand& s = *sOp;
        const int w = widthOf(d);
        if (w == 0) return false;
        ExprPtr pA = readOpPattern(d, w);
        ExprPtr pB = readOpPattern(s, w);
        if (!pA || !pB) return false;
        // xchg affects no flags.
        assign(kScratchReg, pA);
        if (!writeDst(d, pB, w)) return false;
        if (!writeDst(s, regE(kScratchReg), w)) return false;
        return true;
    }

    bool liftCmov(ZydisMnemonic m) {
        if (!isCmov(m) || vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(d.reg.value)) {
            return false;
        }
        const uint32_t id = gprId(d.reg.value);
        if (id == 0) return false;
        const int w = widthOf(d);
        if (w == 0) return false;
        ExprPtr cond = condExpr(condOf(m));
        if (!cond) return false;
        ExprPtr pB = readOpPattern(s, w);
        if (!pB) return false;
        ExprPtr pA = readGprPattern(id, w);
        // A memory source is loaded UNCONDITIONALLY: cmovcc [mem]
        // performs the access (and can fault on it) even when the
        // condition is false — verified vs Unicorn, whose wild-source
        // cmov faults where a lazy Select would not. Hoist the load
        // into its own assign (same scratch pattern as xchg/cmpxchg)
        // so it always executes; the Select then only chooses the
        // already-loaded value.
        if (s.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            assign(kScratchReg, pB);
            pB = regE(kScratchReg);
        }
        ExprPtr sel = Expr::makeSelect(std::move(cond), std::move(pB),
                                       std::move(pA));
        writeGpr(id, std::move(sel), w);
        return true;
    }

    bool liftSetcc(ZydisMnemonic m) {
        if (!isSetcc(m) || vis.size() != 1) return false;
        const ZydisDecodedOperand& d = *vis[0];
        if (widthOf(d) != 8) return false;
        ExprPtr cond = condExpr(condOf(m));
        if (!cond) return false;
        ExprPtr val = Expr::makeSelect(std::move(cond), imm(1), imm(0));
        return writeDst(d, std::move(val), 8);
    }

    // cbw/cwde/cdqe (ax/eax/rax = sext of al/ax/eax) and
    // cwd/cdq/cqo (dx/edx/rdx = sign of al/eax/rax). No flags affected.
    bool liftCbwFamily(ZydisMnemonic m) {
        switch (m) {
            case ZYDIS_MNEMONIC_CBW:
                writeGpr(kRax,
                         sextTo(Expr::makeExtract(regE(kRax), 0, 8), 16),
                         16);
                return true;
            case ZYDIS_MNEMONIC_CWDE:
                writeGpr(kRax,
                         sextTo(Expr::makeExtract(regE(kRax), 0, 16), 32),
                         32);
                return true;
            case ZYDIS_MNEMONIC_CDQE:
                writeGpr(kRax,
                         sextTo(Expr::makeExtract(regE(kRax), 0, 32), 64),
                         64);
                return true;
            case ZYDIS_MNEMONIC_CWD: {
                // cwd: dx = sign of ax replicated (0xFFFF or 0) — the
                // source is AX, not AL (previously reused the cbw
                // AL->AX extension, verified wrong vs Unicorn).
                ExprPtr e = sextTo(Expr::makeExtract(regE(kRax), 0, 16),
                                   64);
                ExprPtr sign = maskTo(
                    Expr::makeBin(BinOp::Sar, std::move(e), imm(63)), 16);
                writeGpr(kRdx, std::move(sign), 16);
                return true;
            }
            case ZYDIS_MNEMONIC_CDQ: {
                // edx = 0 or 0xFFFFFFFF following the sign of eax.
                ExprPtr e = sextTo(Expr::makeExtract(regE(kRax), 0, 32),
                                   64);
                ExprPtr sign = maskTo(
                    Expr::makeBin(BinOp::Sar, std::move(e), imm(63)), 32);
                writeGpr(kRdx, std::move(sign), 32);
                return true;
            }
            case ZYDIS_MNEMONIC_CQO: {
                // rdx = sign of rax replicated (0 or -1).
                ExprPtr sign = Expr::makeBin(BinOp::Sar, regE(kRax),
                                             imm(63));
                writeGpr(kRdx, std::move(sign), 64);
                return true;
            }
            default:
                return false;
        }
    }

    bool liftLeave() {
        // leave = mov rsp, rbp; pop rbp — i.e. rsp := rbp + 8,
        // rbp := [rbp_old]. GPR reads inside stmt exprs observe
        // PRE-insn values (the gprShadow_), so regE(kRbp) is always the
        // old rbp here; emitting `rsp = rbp` first would not be visible
        // to the pop's address anyway. Read rbp directly for both the
        // load address and the final rsp value.
        ExprPtr v = Expr::makeLoad(regE(kRbp), 8, false);
        writeGpr(kRbp, std::move(v), 64);
        assign(kRsp, Expr::makeBin(BinOp::Add, regE(kRbp), imm(8)));
        return true;
    }

    // ------------------------------------------------------------------
    // String ops (movs/stos/lods/scas/cmps + rep variants)
    // ------------------------------------------------------------------
    // All string-op operands are HIDDEN in Zydis (no explicit operands),
    // so the bodies below use the architectural registers directly:
    //   movs: [rdi] <- [rsi];  stos: [rdi] <- rax;  lods: rax <- [rsi]
    //   scas: flags <- [rdi] - rax;  cmps: flags <- [rsi] - [rdi]
    // Pointer updates honor DF via the kFlagDF pseudo (+elem/-elem).
    // rep/repe/repne emit the body once, decrement rcx, and CondJump
    // back to pc while the repeat condition holds (see header notes for
    // the rcx==0-entry imprecision).
    ExprPtr dfDelta(int bytes) const {
        return Expr::makeSelect(isZero(flagVal(kFlagDF)), imm(bytes),
                                imm(-bytes));
    }

    bool liftString(ZydisMnemonic m) {
        if (insn.address_width != 64) return false;  // 67h addr-size: opaque
        const int w = static_cast<int>(insn.operand_width);
        if (w != 8 && w != 16 && w != 32 && w != 64) return false;
        const int bytes = w / 8;
        const ExprPtr delta = dfDelta(bytes);

        const bool isMovs = (m == ZYDIS_MNEMONIC_MOVSB ||
                             m == ZYDIS_MNEMONIC_MOVSW ||
                             m == ZYDIS_MNEMONIC_MOVSD ||
                             m == ZYDIS_MNEMONIC_MOVSQ);
        const bool isStos = (m == ZYDIS_MNEMONIC_STOSB ||
                             m == ZYDIS_MNEMONIC_STOSW ||
                             m == ZYDIS_MNEMONIC_STOSD ||
                             m == ZYDIS_MNEMONIC_STOSQ);
        const bool isLods = (m == ZYDIS_MNEMONIC_LODSB ||
                             m == ZYDIS_MNEMONIC_LODSW ||
                             m == ZYDIS_MNEMONIC_LODSD ||
                             m == ZYDIS_MNEMONIC_LODSQ);
        const bool isScas = (m == ZYDIS_MNEMONIC_SCASB ||
                             m == ZYDIS_MNEMONIC_SCASW ||
                             m == ZYDIS_MNEMONIC_SCASD ||
                             m == ZYDIS_MNEMONIC_SCASQ);
        const bool isCmps = (m == ZYDIS_MNEMONIC_CMPSB ||
                             m == ZYDIS_MNEMONIC_CMPSW ||
                             m == ZYDIS_MNEMONIC_CMPSD ||
                             m == ZYDIS_MNEMONIC_CMPSQ);

        if (isMovs) {
            ExprPtr v = Expr::makeLoad(regE(kRsi),
                                       static_cast<uint32_t>(bytes), false);
            out.stmts.push_back(Stmt::makeStore(regE(kRdi), std::move(v),
                                                static_cast<uint32_t>(bytes)));
            assign(kRsi, Expr::makeBin(BinOp::Add, regE(kRsi), delta));
            assign(kRdi, Expr::makeBin(BinOp::Add, regE(kRdi), delta));
        } else if (isStos) {
            ExprPtr v = readGprPattern(kRax, w);
            out.stmts.push_back(Stmt::makeStore(regE(kRdi), std::move(v),
                                                static_cast<uint32_t>(bytes)));
            assign(kRdi, Expr::makeBin(BinOp::Add, regE(kRdi), delta));
        } else if (isLods) {
            ExprPtr v = Expr::makeLoad(regE(kRsi),
                                       static_cast<uint32_t>(bytes), false);
            writeGpr(kRax, std::move(v), w);
            assign(kRsi, Expr::makeBin(BinOp::Add, regE(kRsi), delta));
        } else if (isScas) {
            ExprPtr pM = Expr::makeLoad(regE(kRdi),
                                        static_cast<uint32_t>(bytes), false);
            ExprPtr pA = readGprPattern(kRax, w);
            ExprPtr resZ = maskTo(Expr::makeBin(BinOp::Sub, pM, pA), w);
            emitArithFlags(pM, pA, w, AluKind::Sub, resZ, nullptr);
            assign(kRdi, Expr::makeBin(BinOp::Add, regE(kRdi), delta));
        } else if (isCmps) {
            ExprPtr pS = Expr::makeLoad(regE(kRsi),
                                        static_cast<uint32_t>(bytes), false);
            ExprPtr pD = Expr::makeLoad(regE(kRdi),
                                        static_cast<uint32_t>(bytes), false);
            ExprPtr resZ = maskTo(Expr::makeBin(BinOp::Sub, pS, pD), w);
            emitArithFlags(pS, pD, w, AluKind::Sub, resZ, nullptr);
            assign(kRsi, Expr::makeBin(BinOp::Add, regE(kRsi), delta));
            assign(kRdi, Expr::makeBin(BinOp::Add, regE(kRdi), delta));
        } else {
            return false;
        }

        // rep/repe/repne: rcx-- then loop while the repeat condition
        // holds. The condition reads the post-decrement rcx and (for
        // scas/cmps) the ZF written by the compare above.
        const bool hasRep = (insn.attributes & ZYDIS_ATTRIB_HAS_REP) != 0;
        const bool hasRepe = (insn.attributes & ZYDIS_ATTRIB_HAS_REPE) != 0;
        const bool hasRepne = (insn.attributes & ZYDIS_ATTRIB_HAS_REPNE) != 0;
        if (hasRep || hasRepe || hasRepne) {
            assign(kRcx, Expr::makeBin(BinOp::Sub, regE(kRcx), imm(1)));
            const ExprPtr rcxNz = notZero(regE(kRcx));
            ExprPtr cond;
            if (hasRepne)
                cond = logAnd(rcxNz, isZero(flagVal(kFlagZF)));
            else if (hasRepe)
                cond = logAnd(rcxNz, flagVal(kFlagZF));
            else
                cond = rcxNz;
            out.term.kind = TermKind::CondJump;
            out.term.cond = std::move(cond);
            out.term.target = pc;  // re-execute this instruction
            out.term.fallthrough = maskAddr(pc + insn.length, 64);
        }
        return true;
    }

    // ------------------------------------------------------------------
    // pushf/popf
    // ------------------------------------------------------------------
    // Only the tracked flags are modeled (CF/PF/ZF/SF/DF/OF at their
    // EFLAGS bit positions); the pushed image reads 0 for every other
    // bit and popf restores exactly the six tracked flags.
    bool liftPushPopFlags(bool isPush) {
        const int w = (insn.operand_width == 16) ? 16 : 64;
        const uint32_t bytes = static_cast<uint32_t>(w / 8);
        static const struct {
            uint32_t flag;
            int bit;
        } kMap[] = {
            {kFlagCF, 0}, {kFlagPF, 2}, {kFlagZF, 6},
            {kFlagSF, 7}, {kFlagDF, 10}, {kFlagOF, 11},
        };
        if (isPush) {
            ExprPtr v = imm(0);
            for (const auto& e : kMap)
                v = Expr::makeBin(
                    BinOp::Add, std::move(v),
                    Expr::makeBin(BinOp::Mul, flagVal(e.flag),
                                  imm(int64_t{1} << e.bit)));
            // push: [rsp - bytes] = image; rsp -= bytes (store first so
            // it reads the OLD rsp).
            ExprPtr addr = Expr::makeBin(BinOp::Sub, regE(kRsp),
                                         imm(static_cast<int64_t>(bytes)));
            out.stmts.push_back(Stmt::makeStore(std::move(addr),
                                                std::move(v), bytes));
            assign(kRsp, Expr::makeBin(BinOp::Sub, regE(kRsp),
                                       imm(static_cast<int64_t>(bytes))));
            return true;
        }
        ExprPtr v = Expr::makeLoad(regE(kRsp), bytes, false);
        for (const auto& e : kMap)
            assignFlag(e.flag, Expr::makeExtract(v, e.bit, 1));
        assign(kRsp, Expr::makeBin(BinOp::Add, regE(kRsp),
                                   imm(static_cast<int64_t>(bytes))));
        return true;
    }

    // ------------------------------------------------------------------
    // Bit scans: bsf/bsr/tzcnt/lzcnt/popcnt
    // ------------------------------------------------------------------
    bool liftBitScan(ZydisMnemonic m) {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(d.reg.value)) {
            return false;
        }
        const uint32_t id = gprId(d.reg.value);
        if (id == 0) return false;
        const int w = widthOf(d);
        if (w != 8 && w != 16 && w != 32 && w != 64) return false;
        ExprPtr p = readOpPattern(s, w);
        if (!p) return false;

        // Flag effects mirror the oracle's deterministic behaviour
        // (verified by probe; all forms preserve DF):
        //   tzcnt/lzcnt: CF = (src==0); ZF = (dst==0); SF/PF/OF cleared.
        //   popcnt:       ZF = (result==0); SF/PF/CF/OF cleared.
        //   bsf/bsr:      ZF/SF/PF = logic(src); CF/OF cleared.
        switch (m) {
            case ZYDIS_MNEMONIC_TZCNT:
            case ZYDIS_MNEMONIC_LZCNT: {
                assignFlag(kFlagCF, isZero(p));
                assignFlag(kFlagSF, imm(0));
                assignFlag(kFlagPF, imm(0));
                assignFlag(kFlagOF, imm(0));
                // tzcnt counts trailing zeros, lzcnt leading zeros;
                // both yield w when src==0. That is already the IR count
                // operation's semantics for countBits=w, so no redundant
                // zero-select is needed here. Explicit countBits keeps the
                // domain exact even if rewrites alter the operand tree.
                ExprPtr val = (m == ZYDIS_MNEMONIC_TZCNT)
                    ? Expr::makeUn(UnOp::Ctz, p, w)
                    : Expr::makeUn(UnOp::Clz, p, w);
                // The oracle sets ZF from the RESULT (dst==0), which
                // happens iff the count is 0 (src!=0 with the scanned
                // bit at position 0) — verified vs Unicorn on reg and
                // memory sources at w=16/32/64.
                assignFlag(kFlagZF, isZero(val));
                return writeDst(d, std::move(val), w);
            }
            case ZYDIS_MNEMONIC_POPCNT:
                assignFlag(kFlagZF, isZero(p));
                assignFlag(kFlagSF, imm(0));
                assignFlag(kFlagPF, imm(0));
                assignFlag(kFlagCF, imm(0));
                assignFlag(kFlagOF, imm(0));
                return writeDst(d,
                                Expr::makeUn(UnOp::CPop, std::move(p), w), w);
            case ZYDIS_MNEMONIC_BSF:
            case ZYDIS_MNEMONIC_BSR: {
                // dst = index of lowest/highest set bit; src==0 leaves
                // dst UNCHANGED.
                emitLogicFlags(p, w);
                assignFlag(kFlagCF, imm(0));
                assignFlag(kFlagOF, imm(0));
                ExprPtr idx;
                if (m == ZYDIS_MNEMONIC_BSF) {
                    idx = Expr::makeUn(UnOp::Ctz, p, w);
                } else {
                    // bsr index = (w-1) - leading-zeros-within-w.
                    idx = Expr::makeBin(BinOp::Sub, imm(w - 1),
                                        Expr::makeUn(UnOp::Clz, p, w));
                }
                ExprPtr oldDst = readGprPattern(id, w);
                ExprPtr val = Expr::makeSelect(isZero(p), std::move(oldDst),
                                               std::move(idx));
                return writeDst(d, std::move(val), w);
            }
            default:
                return false;
        }
    }

    bool liftBswap() {
        if (vis.size() != 1) return false;
        const ZydisDecodedOperand& d = *vis[0];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(d.reg.value)) {
            return false;
        }
        const int w = widthOf(d);
        if (w != 32 && w != 64) return false;  // bswap r16 does not exist
        ExprPtr p = readOpPattern(d, w);
        if (!p) return false;
        if (w == 64)
            return writeDst(d, Expr::makeUn(UnOp::Rev8, std::move(p)), 64);
        // bswap r32: rev8 of the zero-extended value puts the reversed
        // low dword in bits [63:32].
        ExprPtr r = Expr::makeUn(UnOp::Rev8, zextTo(std::move(p), 64));
        return writeDst(d, Expr::makeExtract(std::move(r), 32, 32), 32);
    }

    // ------------------------------------------------------------------
    // xadd / cmpxchg
    // ------------------------------------------------------------------
    bool liftXadd() {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const int w = widthOf(d);
        if (w == 0 || !canWriteDst(d) || !canWriteDst(s)) return false;
        ExprPtr pA = readOpPattern(d, w);
        ExprPtr pB = readOpPattern(s, w);
        if (!pA || !pB) return false;
        ExprPtr resZ = maskTo(Expr::makeBin(BinOp::Add, pA, pB), w);
        // temp = dst; dst += src; src = temp; flags = add.
        assign(kScratchReg, pA);
        emitArithFlags(pA, pB, w, AluKind::Add, resZ, nullptr);
        if (!writeDst(d, std::move(resZ), w)) return false;
        // dst == src (same register): the architectural order ends
        // with DEST <- temp, i.e. the sum — the src <- old-dst write
        // is dead. Emitting it would clobber the sum with the old
        // value (verified vs Unicorn: `xadd rdi,rdi` must double rdi).
        const bool sameReg =
            d.type == ZYDIS_OPERAND_TYPE_REGISTER &&
            s.type == ZYDIS_OPERAND_TYPE_REGISTER &&
            gprId(d.reg.value) != 0 &&
            gprId(d.reg.value) == gprId(s.reg.value);
        if (!sameReg && !writeDst(s, regE(kScratchReg), w)) return false;
        return true;
    }

    bool liftCmpxchg() {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const int w = widthOf(d);
        if (w == 0 || !canWriteDst(d)) return false;
        if (s.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(s.reg.value) || gprId(s.reg.value) == 0) {
            return false;
        }
        ExprPtr pA = readOpPattern(d, w);
        ExprPtr pB = readOpPattern(s, w);
        ExprPtr pRax = readGprPattern(kRax, w);
        if (!pA || !pB) return false;
        // flags = cmp rax, dst  (ZF = equal)
        ExprPtr resZ = maskTo(Expr::makeBin(BinOp::Sub, pRax, pA), w);
        assign(kScratchReg, pA);  // old dst snapshot (dst may be mem)
        emitArithFlags(pRax, pA, w, AluKind::Sub, resZ, nullptr);
        const ExprPtr zf = flagVal(kFlagZF);
        ExprPtr selDst = Expr::makeSelect(zf, pB, regE(kScratchReg));
        const bool dstIsRax =
            (d.type == ZYDIS_OPERAND_TYPE_REGISTER &&
             gprId(d.reg.value) == kRax);
        if (!writeDst(d, std::move(selDst), w)) return false;
        if (!dstIsRax) {
            // rax <- old dst on mismatch (ZF=0); unchanged on match
            // (ZF=1 — old dst == old rax anyway). Written after dst so
            // a src==rax operand still reads the pre-write accumulator.
            ExprPtr selRax =
                Expr::makeSelect(zf, pRax, regE(kScratchReg));
            writeGpr(kRax, std::move(selRax), w);
        }
        return true;
    }

    // ------------------------------------------------------------------
    // Rotates: rol/ror (imm + CL), rcl/rcr (imm only), shld/shrd
    // ------------------------------------------------------------------
    bool liftRotate(ZydisMnemonic m) {
        if (vis.empty()) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const int w = widthOf(d);
        if (w == 0) return false;
        ExprPtr pA = readOpPattern(d, w);
        if (!pA) return false;
        const bool isRol = (m == ZYDIS_MNEMONIC_ROL);
        const uint32_t cntMask = (w == 64) ? 63u : 31u;
        bool cntIsConst;
        uint64_t cntVal;
        ExprPtr cntExpr;
        countInfo(cntIsConst, cntVal, cntExpr, cntMask);
        // Masked count of 0 leaves dst VALUE and ALL flags unchanged,
        // but the operand-size write still happens: a 32-bit register
        // destination is zero-extended into its 64-bit register even
        // though the rotated value is unchanged (verified vs Unicorn:
        // `ror ecx,0` clears rcx[63:32]; `ror rcx,0`/`ror cx,0`/
        // `ror cl,0` are true nops). A MEMORY r/m operand is still
        // read (and written back unchanged) — the CPU faults on a bad
        // EA even when the rotate amount is 0 (verified vs Unicorn:
        // `rcl dword [bad],0x20` on w32 faults; same fix as the shift
        // path below).
        if (cntIsConst && cntVal == 0) {
            if (d.type == ZYDIS_OPERAND_TYPE_MEMORY || canWriteDst(d))
                return writeDst(d, std::move(pA), w);
            return true;
        }

        ExprPtr cntM = cntIsConst ? imm(static_cast<int64_t>(cntVal))
                                  : cntExpr;
        const int wM1 = w - 1;  // w is a power of two
        // eff = cnt mod w (rotate amount); b = (w - eff) mod w. Both stay
        // in [0, w-1] so no shift-by-width expression is ever built; for
        // eff == 0 the rotate formula degenerates to the identity, which
        // is exactly right for full-turn counts.
        ExprPtr eff = cntIsConst
                          ? imm(static_cast<int64_t>(cntVal & wM1))
                          : Expr::makeBin(BinOp::And, cntM, imm(wM1));
        ExprPtr b = Expr::makeBin(
            BinOp::And, Expr::makeBin(BinOp::Sub, imm(w), eff), imm(wM1));
        ExprPtr rot;
        if (isRol) {
            rot = Expr::makeBin(
                BinOp::Or, Expr::makeBin(BinOp::Shl, pA, eff),
                Expr::makeBin(BinOp::Shr, pA, b));
        } else {
            rot = Expr::makeBin(
                BinOp::Or, Expr::makeBin(BinOp::Shr, pA, eff),
                Expr::makeBin(BinOp::Shl, pA, b));
        }
        ExprPtr resZ = maskTo(std::move(rot), w);

        // CF = last bit rotated through the end: rol -> bit (w-eff) of the
        // OLD value (= b's index); ror -> bit (eff-1) -> index (eff-1)
        // mod w (the +w-1 keeps the index non-negative for eff == 0; that
        // case is discarded by the select anyway).
        ExprPtr cfIdx = isRol
                            ? b
                            : Expr::makeBin(
                                  BinOp::And,
                                  Expr::makeBin(BinOp::Add, eff, imm(wM1)),
                                  imm(wM1));
        // Extract, not And(Shr,1): the makeBin And-fold is only valid
        // in a 32-bit domain and would drop the mask on a 64-bit
        // operand for a shift count of exactly 31 (same fix as the
        // bt-family CF below).
        ExprPtr cfRaw = Expr::makeExtract(
            Expr::makeBin(BinOp::Shr, pA, cfIdx), 0, 1);
        ExprPtr cf = Expr::makeSelect(
            isZero(cntM), flagVal(kFlagCF),
            Expr::makeSelect(isZero(eff), imm(0), std::move(cfRaw)));
        assignFlag(kFlagCF, cf);
        // OF only defined for count == 1: msb(result) XOR CF. For
        // count > 1 OF is architecturally undefined — model 0.
        ExprPtr ofOne = logXor(Expr::makeExtract(resZ, w - 1, 1),
                               flagVal(kFlagCF));
        assignFlag(kFlagOF,
                   Expr::makeSelect(
                       isZero(cntM), flagVal(kFlagOF),
                       Expr::makeSelect(
                           Expr::makeBin(BinOp::Eq, cntM, imm(1)),
                           std::move(ofOne), imm(0))));
        // ZF/SF/PF are NOT affected by rotates — no assigns, so the
        // lazy flag model preserves their previous values.
        return writeDst(d, std::move(resZ), w);
    }

    bool liftRotateCarry(ZydisMnemonic m) {
        if (vis.empty()) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const int w = widthOf(d);
        if (w == 0 || !canWriteDst(d)) return false;
        const uint32_t cntMask = (w == 64) ? 63u : 31u;
        bool cntIsConst;
        uint64_t cntVal;
        ExprPtr cntExpr;
        countInfo(cntIsConst, cntVal, cntExpr, cntMask);
        // Snapshot the operand once up front: needed by every path
        // below, and a masked-to-0 count on a MEMORY dst still performs
        // the read+write-back (bad EA must fault — verified vs
        // Unicorn on `rcl dword [bad],0x20`).
        ExprPtr pA = readOpPattern(d, w);
        if (!pA) return false;
        if (cntVal == 0 && cntIsConst) {
            // Same contract as liftShift/liftRotate: a masked-to-0
            // count still performs the operand-size write, so a w32
            // register dst is zero-extended (verified vs Unicorn:
            // `rcl ecx,0` clears rcx[63:32]).
            if (d.type == ZYDIS_OPERAND_TYPE_MEMORY || canWriteDst(d))
                return writeDst(d, std::move(pA), w);
            return true;
        }
        const bool isRcl = (m == ZYDIS_MNEMONIC_RCL);
        if (!cntIsConst) {
            // CL-count rcl/rcr: the {CF:v} pair is a (w+1)-bit state and
            // each step is a rotate-by-1 of that state, so a masked
            // count c is a single rotate by c mod (w+1). Build it
            // directly instead of unrolling (the count is data-
            // dependent). The operand (already read once up front) is
            // snapshotted into the scratch pseudo so a memory dst is
            // loaded exactly once (pre-insn image).
            const int W = w + 1;
            assign(kScratchReg, std::move(pA));
            // Snapshot the incoming CF as well: `S` is re-evaluated by
            // the OF and writeDst stmts, which run AFTER the CF assign
            // below — a flagVal(kFlagCF) leaf would observe the new CF
            // there instead of the pre-insn one.
            assign(kScratchReg2, flagVal(kFlagCF));
            // S = CF:w bits -> (CF << w) | v, a W-bit value.
            ExprPtr cfW = zextTo(regE(kScratchReg2), W);
            ExprPtr vW = zextTo(regE(kScratchReg), W);
            ExprPtr S = maskTo(
                Expr::makeBin(
                    BinOp::Or,
                    Expr::makeBin(BinOp::Shl, std::move(cfW), imm(w)),
                    std::move(vW)),
                W);
            // cR = masked count mod (w+1); W - cR is the opposite
            // rotate amount (cR == 0 collapses to S either way).
            ExprPtr cR = Expr::makeBin(BinOp::RemU, cntExpr, imm(W));
            ExprPtr cL = Expr::makeBin(BinOp::Sub, imm(W), cR);
            ExprPtr rot = maskTo(
                isRcl
                    ? Expr::makeBin(
                          BinOp::Or, Expr::makeBin(BinOp::Shl, S, cR),
                          Expr::makeBin(BinOp::Shr, S, cL))
                    : Expr::makeBin(
                          BinOp::Or, Expr::makeBin(BinOp::Shr, S, cR),
                          Expr::makeBin(BinOp::Shl, S, cL)),
                W);
            // NB: maskTo is identity for w >= 64, but `rot` is W = w+1
            // bits — extract explicitly so the 64-bit case still drops
            // the carry bit.
            ExprPtr resZ = Expr::makeExtract(rot, 0, w);
            ExprPtr cfE = Expr::makeExtract(rot, w, 1);
            const ExprPtr c0 = isZero(cntExpr);
            assignFlag(kFlagCF,
                       Expr::makeSelect(c0, flagVal(kFlagCF), cfE));
            // OF only defined for count == 1: msb(result) XOR CF.
            ExprPtr ofOne = logXor(Expr::makeExtract(resZ, w - 1, 1), cfE);
            assignFlag(kFlagOF,
                       Expr::makeSelect(
                           c0, flagVal(kFlagOF),
                           Expr::makeSelect(
                               Expr::makeBin(BinOp::Eq, cntExpr, imm(1)),
                               std::move(ofOne), imm(0))));
            return writeDst(d, std::move(resZ), w);
        }
        // Snapshot the operand ONCE into the scratch pseudo: for a memory
        // dst the per-iteration writeDst stores would otherwise be
        // re-read by the Load nodes embedded in `lastV` (the rotated
        // value must come from the pre-insn memory image). For a
        // register dst this also pins the pre-insn value explicitly
        // instead of relying on gprShadow_. (pA was read once up front —
        // see the masked-count-0 path above.)
        assign(kScratchReg, std::move(pA));
        assign(kScratchReg2, flagVal(kFlagCF));
        // Bounded unroll threading both the value AND the carry through
        // pure expression chains: `lastV`/`lastCf` are Expr trees, not
        // pseudo-register reads. (The previous version funneled the
        // carry through kScratchReg, which is re-assigned every
        // iteration — iteration i+1 then re-evaluated iteration i's
        // `nv` with the NEW carry, corrupting every count > 1.) The
        // operand and the incoming CF are both snapshotted into scratch
        // pseudos first: `lastV`/`lastCf` leaves are re-evaluated by the
        // CF and OF assigns, which run after earlier flag writes — a
        // flagVal(kFlagCF) leaf would observe the NEW CF there (this
        // made rcr r/m,1 compute OF = 0 unconditionally).
        ExprPtr lastV = regE(kScratchReg);
        ExprPtr lastCf = regE(kScratchReg2);
        for (uint64_t i = 0; i < cntVal; ++i) {
            ExprPtr nv;
            ExprPtr ncf;
            if (isRcl) {
                nv = maskTo(
                    Expr::makeBin(BinOp::Add,
                                  Expr::makeBin(BinOp::Shl, lastV, imm(1)),
                                  lastCf),
                    w);
                ncf = Expr::makeExtract(lastV, w - 1, 1);
            } else {
                nv = maskTo(
                    Expr::makeBin(
                        BinOp::Or, Expr::makeBin(BinOp::Shr, lastV, imm(1)),
                        Expr::makeBin(BinOp::Shl, lastCf, imm(w - 1))),
                    w);
                ncf = Expr::makeExtract(lastV, 0, 1);
            }
            lastV = nv;
            lastCf = ncf;
            if (!writeDst(d, lastV, w)) return false;
        }
        // Commit the final carry (the per-step values were only needed
        // inside the expression chain above).
        assignFlag(kFlagCF, lastCf);
        // ZF/SF/PF/AF are NOT affected by rotates — no assigns, so the
        // lazy flag model preserves their previous values.
        if (cntVal == 1) {
            // OF = msb(result) XOR CF (CF here is the post-rotate value
            // committed just above).
            assignFlag(kFlagOF,
                       logXor(Expr::makeExtract(lastV, w - 1, 1),
                              flagVal(kFlagCF)));
        } else {
            assignFlag(kFlagOF, imm(0));  // OF undefined for count > 1
        }
        return true;
    }

    bool liftShiftDouble(ZydisMnemonic m) {
        if (vis.size() < 2 || vis.size() > 3) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const int w = widthOf(d);
        if (w == 0 || !canWriteDst(d)) return false;
        ExprPtr pD = readOpPattern(d, w);
        ExprPtr pS = readOpPattern(s, w);
        if (!pD || !pS) return false;
        const bool isShld = (m == ZYDIS_MNEMONIC_SHLD);
        // Count masking: 5 bits for 16/32-bit operands, 6 for 64-bit
        // (Intel SDM; verified vs Unicorn: w16 `shld bp,sp,0x20` counts
        // 32 & 31 = 0 -> nop, `...,0x21` counts 1 — a 4-bit mask would
        // give 0/1 too but `...,0x10` must reach the count==w source
        // path, which only a 5-bit mask does).
        const uint32_t cntMask = (w == 64) ? 63u : 31u;
        bool cntIsConst;
        uint64_t cntVal;
        ExprPtr cntExpr;
        countInfo(cntIsConst, cntVal, cntExpr, cntMask);
        // Masked count of 0 leaves dst and ALL flags unchanged. A
        // MEMORY dst is still read and written back — a bad EA must
        // fault (same contract as the shift/rotate paths).
        if (cntIsConst && cntVal == 0) {
            if (d.type != ZYDIS_OPERAND_TYPE_MEMORY) return true;
            return writeDst(d, std::move(pD), w);
        }

        ExprPtr cntM = cntIsConst ? imm(static_cast<int64_t>(cntVal))
                                  : cntExpr;
        const int wM1 = w - 1;
        // cL = cnt mod w, cR = (w - cnt) mod w — both in [0, w-1]. For
        // cnt in [1, w-1] they are exactly cnt and w-cnt.
        ExprPtr cL = Expr::makeBin(BinOp::And, cntM, imm(wM1));
        ExprPtr cR = Expr::makeBin(
            BinOp::And, Expr::makeBin(BinOp::Sub, imm(w), cntM), imm(wM1));
        // shld: dst = (dst << cnt) | (src >> (w - cnt)); shrd mirrors.
        // count >= w yields the source operand (documented approximation);
        // count == 0 preserves dst and every flag (Select-guarded).
        ExprPtr inner;
        if (isShld) {
            inner = maskTo(
                Expr::makeBin(
                    BinOp::Or, Expr::makeBin(BinOp::Shl, pD, cL),
                    Expr::makeBin(BinOp::Shr, pS, cR)),
                w);
        } else {
            inner = maskTo(
                Expr::makeBin(
                    BinOp::Or, Expr::makeBin(BinOp::Shr, pD, cL),
                    Expr::makeBin(BinOp::Shl, pS, cR)),
                w);
        }
        ExprPtr resZ = Expr::makeSelect(
            isZero(cntM), pD,
            Expr::makeSelect(Expr::makeBin(BinOp::GeU, cntM, imm(w)), pS,
                             std::move(inner)));

        // CF = last bit shifted out of the destination:
        //   shld -> dst bit (w - cnt) [= cR]; shrd -> dst bit (cnt - 1).
        ExprPtr cfIdx = isShld
                            ? cR
                            : Expr::makeBin(
                                  BinOp::And,
                                  Expr::makeBin(BinOp::Add, cntM, imm(wM1)),
                                  imm(wM1));
        // Extract, not And(Shr,1): the makeBin And-fold is only valid
        // in a 32-bit domain and would drop the mask on a 64-bit
        // operand for a shift count of exactly 31 (same fix as the
        // bt-family CF below).
        ExprPtr cfRaw = Expr::makeExtract(
            Expr::makeBin(BinOp::Shr, pD, cfIdx), 0, 1);
        assignFlag(kFlagCF,
                   keepFlagIfZero(
                       cntM, kFlagCF,
                       Expr::makeSelect(Expr::makeBin(BinOp::GeU, cntM,
                                                      imm(w)),
                                        imm(0), std::move(cfRaw))));
        // OF: only count == 1 is defined (msb(result) XOR CF); count > 1
        // is architecturally undefined -> model 0.
        ExprPtr ofOne = logXor(Expr::makeExtract(resZ, w - 1, 1),
                               flagVal(kFlagCF));
        assignFlag(kFlagOF,
                   Expr::makeSelect(
                       isZero(cntM), flagVal(kFlagOF),
                       Expr::makeSelect(
                           Expr::makeBin(BinOp::Eq, cntM, imm(1)),
                           std::move(ofOne), imm(0))));
        assignFlag(kFlagZF, keepFlagIfZero(cntM, kFlagZF, isZero(resZ)));
        assignFlag(kFlagSF,
                   keepFlagIfZero(cntM, kFlagSF,
                                  Expr::makeExtract(resZ, w - 1, 1)));
        assignFlag(kFlagPF, keepFlagIfZero(cntM, kFlagPF, parityFlag(resZ)));
        return writeDst(d, std::move(resZ), w);
    }

    // ------------------------------------------------------------------
    // mul / div / idiv (one explicit r/m source; implicit ax:dx pair)
    // ------------------------------------------------------------------
    bool liftMulDiv(ZydisMnemonic m) {
        if (vis.size() != 1) return false;
        const ZydisDecodedOperand& s = *vis[0];
        const int w = operandWidthBits(s);
        if (w != 8 && w != 16 && w != 32 && w != 64) return false;
        ExprPtr pS = readOpPattern(s, w);
        if (!pS) return false;

        if (m == ZYDIS_MNEMONIC_MUL) {
            // CF/OF = (high half != 0). ZF/SF/PF are architecturally
            // undefined but the oracle computes them from the low
            // w-bit result — mirrored (verified vs Unicorn).
            if (w == 64) {
                // rdx:rax = rax * src (unsigned 128-bit product): low via
                // BinOp::Mul, high via the mulhu intrinsic.
                ExprPtr a = readGprPattern(kRax, 64);
                ExprPtr low = Expr::makeBin(BinOp::Mul, a, pS);
                ExprPtr hi = Expr::makeIntrinsic(kIntrinsicMulHU64U,
                                                 {a, pS});
                assignFlag(kFlagCF, notZero(hi));
                assignFlag(kFlagOF, notZero(hi));
                emitLogicFlags(low, 64);
                assign(kRax, std::move(low));
                assign(kRdx, std::move(hi));
                return true;
            }
            // Narrow forms compute exactly in the 64-bit domain:
            // product < 2^(2w) <= 2^64 for w <= 32.
            ExprPtr a = readGprPattern(kRax, w);
            ExprPtr prod = Expr::makeBin(BinOp::Mul, zextTo(a, 64),
                                         zextTo(pS, 64));
            ExprPtr hi = maskTo(Expr::makeBin(BinOp::Shr, prod, imm(w)), w);
            ExprPtr resW = maskTo(prod, w);
            assignFlag(kFlagCF, notZero(hi));
            assignFlag(kFlagOF, notZero(hi));
            emitLogicFlags(resW, w);
            if (w == 8) {
                // mul r/m8: AX = AL * src; DX untouched.
                writeGpr(kRax, maskTo(prod, 16), 16);
            } else {
                writeGpr(kRax, resW, w);
                writeGpr(kRdx, std::move(hi), w);
            }
            return true;
        }

        // div / idiv: quotient -> ax/eax/rax, remainder -> dx/edx/rdx.
        // No flags affected; #DE (zero divisor / quotient overflow) is
        // modeled by the emu — the intrinsics fault instead of
        // producing a truncated quotient (verified vs Unicorn).
        const bool isIdiv = (m == ZYDIS_MNEMONIC_IDIV);
        if (w == 64) {
            // 128-bit dividend rdx:rax cannot be a BinOp operand ->
            // intrinsic helpers (documented opaque in emit).
            ExprPtr a = readGprPattern(kRax, 64);
            ExprPtr h = readGprPattern(kRdx, 64);
            const uint32_t qId =
                isIdiv ? kIntrinsicDivS128Q : kIntrinsicDivU128Q;
            const uint32_t rId =
                isIdiv ? kIntrinsicDivS128R : kIntrinsicDivU128R;
            assign(kRax, Expr::makeIntrinsic(qId, {a, h, pS}));
            assign(kRdx, Expr::makeIntrinsic(rId, {a, h, pS}));
            return true;
        }
        // Dividend hi:lo at width w (8-bit uses AH:AL inside rax).
        ExprPtr hiP;
        ExprPtr loP;
        if (w == 8) {
            loP = Expr::makeExtract(regE(kRax), 0, 8);
            hiP = Expr::makeExtract(regE(kRax), 8, 8);
        } else {
            loP = readGprPattern(kRax, w);
            hiP = readGprPattern(kRdx, w);
        }
        ExprPtr dividend = Expr::makeConcat(std::move(hiP), std::move(loP),
                                            static_cast<uint32_t>(w),
                                            static_cast<uint32_t>(w));
        // Widen to the 64-bit domain; idiv sign-extends the 2w-bit
        // dividend and the w-bit divisor, div zero-extends.
        ExprPtr dvd = isIdiv ? sextTo(std::move(dividend), 64)
                             : zextTo(std::move(dividend), 64);
        ExprPtr dvs = isIdiv ? sextTo(pS, 64) : zextTo(pS, 64);
        // #DE (zero divisor / quotient overflow) is modeled by the
        // interpreter: the narrow intrinsics carry the operand width
        // and signedness so it can fault exactly like the w==64 path
        // (verified vs Unicorn — a #DE raises UC_ERR_EXCEPTION there).
        ExprPtr quot = Expr::makeIntrinsic(kIntrinsicDivNQ,
            {dvd, dvs, imm(w), imm(isIdiv ? 1 : 0)});
        ExprPtr rem = Expr::makeIntrinsic(kIntrinsicDivNR,
            {dvd, dvs, imm(w), imm(isIdiv ? 1 : 0)});
        if (w == 8) {
            // div/idiv r/m8 writes AL=quotient AND AH=remainder — two
            // sibling writes to rax would each read the pre-insn
            // snapshot (gprShadow_) and clobber each other, so fuse
            // into ONE assign: rax[63:16] kept | AH=remainder | AL=quot.
            ExprPtr qW = maskTo(std::move(quot), 8);
            ExprPtr rW = maskTo(std::move(rem), 8);
            ExprPtr hi48 = Expr::makeExtract(regE(kRax), 16, 48);
            ExprPtr body = Expr::makeConcat(std::move(hi48),
                                            std::move(rW), 48, 8);
            assign(kRax, Expr::makeConcat(std::move(body),
                                          std::move(qW), 56, 8));
        } else {
            writeGpr(kRax, maskTo(std::move(quot), w), w);
            writeGpr(kRdx, maskTo(std::move(rem), w), w);
        }
        return true;
    }

    // ------------------------------------------------------------------
    // bt / bts / btr / btc
    // ------------------------------------------------------------------
    bool liftBitOp(ZydisMnemonic m) {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const int w = widthOf(d);
        if (w == 0) return false;
        const bool dstIsReg =
            (d.type == ZYDIS_OPERAND_TYPE_REGISTER &&
             gprId(d.reg.value) != 0 && !isHighByteReg(d.reg.value));
        if (!dstIsReg &&
            !(d.type == ZYDIS_OPERAND_TYPE_MEMORY &&
              d.mem.type == ZYDIS_MEMOP_TYPE_MEM)) {
            return false;
        }
        ExprPtr pA;
        ExprPtr idx;
        // memStoreAddr, when set, is the ADJUSTED effective address a
        // memory-destination writeback must use (register bit index on
        // a memory dst — see below).
        ExprPtr memStoreAddr;

        if (!dstIsReg &&
            s.type == ZYDIS_OPERAND_TYPE_REGISTER &&
            d.mem.type == ZYDIS_MEMOP_TYPE_MEM) {
            // bt/bts/btr/btc r/m, r with a MEMORY destination: the
            // register is a SIGNED bit offset into the bit string
            // anchored at the operand's effective address (verified
            // vs Unicorn/QEMU translate.c do_btx). The accessed
            // operand-sized window sits at
            //   EA + ((idx_sext_w >> log2(w)) << log2(w/8))
            // i.e. the offset is rounded down to a multiple of the
            // operand size, so the window may lie before OR after the
            // operand ("bit string extends into adjacent memory").
            // The index value is the low w bits of the 64-bit index
            // register sign-extended from w (gen_exts(ot)); w == 64
            // keeps the full register. The final access address is
            // truncated to the 52-bit physical address space by the
            // emu (Unicorn TARGET_PHYS_ADDR_SPACE_BITS), matching the
            // oracle's wrap.
            if (isHighByteReg(s.reg.value)) return false;
            const uint32_t sid = gprId(s.reg.value);
            if (sid == 0) return false;
            if (w != 16 && w != 32 && w != 64) return false;
            ExprPtr t1 = readGprPattern(sid, w);
            if (w < 64) t1 = Expr::makeSignExt(std::move(t1), 64);
            const int lg = w == 64 ? 6 : w == 32 ? 5 : 4;  // log2(w)
            ExprPtr byteOff = Expr::makeBin(
                BinOp::Shl,
                Expr::makeBin(BinOp::Sar, t1, imm(lg)),
                imm(lg - 3));
            ExprPtr a0 = addrExpr(d);
            if (!a0) return false;
            a0 = Expr::makeBin(BinOp::Add, std::move(a0),
                               std::move(byteOff));
            memStoreAddr = a0;
            pA = Expr::makeLoad(memStoreAddr,
                                static_cast<uint32_t>(w / 8), false);
            if (!pA) return false;
            idx = Expr::makeBin(BinOp::And, t1, imm(w - 1));
        } else {
            pA = readOpPattern(d, w);
            if (!pA) return false;

            // Bit index in [0, w): immediate or register, both masked
            // mod w — for an IMMEDIATE the mask applies to register
            // AND memory destinations alike (the imm form never
            // adjusts the address), and a register index is mod w
            // only for a register destination.
            if (s.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                const uint64_t iv = s.imm.value.u;
                idx = imm(static_cast<int64_t>(
                    iv % static_cast<uint64_t>(w)));
            } else if (s.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                if (!dstIsReg || isHighByteReg(s.reg.value)) return false;
                const uint32_t sid = gprId(s.reg.value);
                if (sid == 0) return false;
                const int sw = operandWidthBits(s);
                if (sw <= 0 || sw > 64) return false;
                ExprPtr pi = readGprPattern(sid, sw);
                idx = Expr::makeBin(BinOp::And, zextTo(pi, 64),
                                    imm(w - 1));
            } else {
                return false;
            }
        }

        // CF = the addressed bit of the PRE-write value; other flags are
        // unaffected by the whole bt family.
        // NB: Extract, not And(Shr,1) — Expr::makeBin's And-fold assumes
        // a 32-bit domain and drops the mask for (x >>u 31) & 1, which
        // is NOT identity on a 64-bit operand (verified vs Unicorn:
        // `bt qword [rax],0xdf` read CF=1 whenever any bit >=31 was
        // set). makeExtract does not fold.
        ExprPtr bit = Expr::makeExtract(
            Expr::makeBin(BinOp::Shr, pA, idx), 0, 1);
        assignFlag(kFlagCF, bit);
        if (m == ZYDIS_MNEMONIC_BT) return true;  // no writeback

        // The single-bit mask must live in the w-bit domain. A bare
        // Shl(imm,imm) constant-folds through evalBin's 32-bit wrap
        // (Expr::makeImm is an RV32 word, and wrap32 sign-extends bit
        // 31 into the int64 payload), so for an immediate index the
        // mask — and therefore BitNot — would be 32 bits wide:
        // `btr/btc r64|m64, imm<32` then cleared bits 32..63 of the
        // destination (verified vs Unicorn). zextTo(imm(1),64) keeps
        // the Shl symbolic (64-bit eval domain, count%64), and
        // maskTo+zextTo pin the mask to exactly w bits; for w==64
        // maskTo is identity but zextTo still emits the node.
        ExprPtr mask = zextTo(
            maskTo(Expr::makeBin(BinOp::Shl, zextTo(imm(1), 64), idx),
                   w),
            w);
        ExprPtr nv;
        if (m == ZYDIS_MNEMONIC_BTS) {
            nv = Expr::makeBin(BinOp::Or, pA, mask);
        } else if (m == ZYDIS_MNEMONIC_BTR) {
            nv = Expr::makeBin(BinOp::And, pA,
                               Expr::makeUn(UnOp::BitNot, mask));
        } else {  // BTC
            nv = Expr::makeBin(BinOp::Xor, pA, mask);
        }
        const ExprPtr val = maskTo(std::move(nv), w);
        if (memStoreAddr) {
            // Memory dst with a register bit index: the writeback goes
            // to the adjusted window base, not the plain EA.
            out.stmts.push_back(
                Stmt::makeStore(std::move(memStoreAddr), val,
                                static_cast<uint32_t>(w / 8)));
            return true;
        }
        return writeDst(d, std::move(val), w);
    }

    // ------------------------------------------------------------------
    // SSE moves (movss/movsd scalar merge, packed 128-bit, movd/movq)
    // ------------------------------------------------------------------
    static constexpr int kSimdBits = 128;
    static bool isXmmReg(const ZydisDecodedOperand& op) {
        return op.type == ZYDIS_OPERAND_TYPE_REGISTER &&
               xmmId(op.reg.value) != 0;
    }
    // MMX register operand (MM0..MM7). These alias the x87 physical
    // slots — see mmId() in x64_decode.cpp — so an mm register reads
    // and writes the same 64-bit pseudo-registers the x87 model uses.
    static bool isMmReg(const ZydisDecodedOperand& op) {
        return op.type == ZYDIS_OPERAND_TYPE_REGISTER &&
               mmId(op.reg.value) != 0;
    }
    // YMM register operand (YMM0..YMM15, VEX.256 only). A ymmN reads as
    // Concat(kYmmHiBase+N, xmmN) — 256 bits split across the xmm id and
    // its high-half pseudo (see kYmmHiBase in x64_common.hpp).
    static bool isYmmReg(const ZydisDecodedOperand& op) {
        return op.type == ZYDIS_OPERAND_TYPE_REGISTER &&
               ymmIndex(op.reg.value) >= 0;
    }
    // Packed-register width in bits for an operand: mm -> 64, xmm ->
    // 128, ymm -> 256, anything else -> 0. For memory operands the
    // decoded size decides (m64/m128/m256).
    static int vecBitsOf(const ZydisDecodedOperand& op) {
        if (isMmReg(op)) return 64;
        if (isXmmReg(op)) return kSimdBits;
        if (isYmmReg(op)) return 256;
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
            op.mem.type == ZYDIS_MEMOP_TYPE_MEM) {
            const int w = operandWidthBits(op);
            if (w == 64 || w == kSimdBits || w == 256) return w;
        }
        return 0;
    }
    // Width-agnostic packed read: mm reg / xmm reg / ymm reg / m64 /
    // m128 / m256. ymm reads concat the hi pseudo over the xmm id.
    ExprPtr readVec(const ZydisDecodedOperand& op) const {
        if (isMmReg(op)) return regE(mmId(op.reg.value));
        if (isXmmReg(op)) return regE(xmmId(op.reg.value));
        if (isYmmReg(op)) {
            const int n = ymmIndex(op.reg.value);
            return Expr::makeConcat(regE(kYmmHiBase + n),
                                    regE(xmmId(static_cast<ZydisRegister>(ZYDIS_REGISTER_XMM0 + n))),
                                    128, 128);
        }
        const int w = vecBitsOf(op);
        if (w != 0) {
            ExprPtr a = addrExpr(op);
            if (!a) return nullptr;
            return Expr::makeLoad(std::move(a),
                                  static_cast<uint32_t>(w / 8), false);
        }
        return nullptr;
    }
    // Read an operand that is architecturally a 256-bit ymm/m256 but
    // that Zydis reports as xmm/m128 — the VEX.256 widening converts
    // (vcvtps2pd/vcvtdq2pd with a ymm destination) come through this
    // way. Register sources map xmmN -> Concat(hiN, xmmN) since the
    // architectural register is the full ymmN; memory sources are
    // loaded as 32 bytes (the architectural operand is m256 even
    // though Zydis reports m128).
    ExprPtr readVec256(const ZydisDecodedOperand& op) const {
        if (isXmmReg(op)) {
            const int n = static_cast<int>(op.reg.value -
                                           ZYDIS_REGISTER_XMM0);
            return Expr::makeConcat(
                regE(kYmmHiBase + n), regE(xmmId(op.reg.value)), 128, 128);
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
            op.mem.type == ZYDIS_MEMOP_TYPE_MEM) {
            ExprPtr a = addrExpr(op);
            if (!a) return nullptr;
            return Expr::makeLoad(std::move(a), 32, false);
        }
        return readVec(op);
    }

    // Write a packed value into an mm/xmm/ymm register destination.
    // ymm writes split the value: xmmN <- bits [0,128), hiN <- [128,256).
    void assignVec(const ZydisDecodedOperand& op, ExprPtr val) {
        if (isMmReg(op)) {
            assign(mmId(op.reg.value), std::move(val));
        } else if (isYmmReg(op)) {
            const int n = ymmIndex(op.reg.value);
            assign(xmmId(static_cast<ZydisRegister>(ZYDIS_REGISTER_XMM0 + n)),
                   Expr::makeExtract(val, 0, kSimdBits));
            assign(kYmmHiBase + n,
                   Expr::makeExtract(std::move(val), kSimdBits, kSimdBits));
        } else {
            assign(xmmId(op.reg.value), std::move(val));
        }
    }
    // True when the operand is a packed register (mm or xmm) — used to
    // reject lane widths that have no MMX form (the q* packed ops).
    static bool isVecReg(const ZydisDecodedOperand& op) {
        return isMmReg(op) || isXmmReg(op);
    }

    // 128-bit register-or-memory read for packed moves.
    ExprPtr readXmm128(const ZydisDecodedOperand& op) const {
        if (isXmmReg(op)) return regE(xmmId(op.reg.value));
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
            op.mem.type == ZYDIS_MEMOP_TYPE_MEM) {
            ExprPtr a = addrExpr(op);
            if (!a) return nullptr;
            return Expr::makeLoad(std::move(a), 16, false);
        }
        return nullptr;
    }

    bool writeXmm128(const ZydisDecodedOperand& op, ExprPtr val) {
        if (isXmmReg(op)) {
            assign(xmmId(op.reg.value), std::move(val));
            return true;
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY)
            return writeMem(op, std::move(val), 128);
        return false;
    }

    // VEX scalar move (vmovss/vmovsd xmm, xmm, xmm/m32|m64): low
    // element from src2, upper bits merged from src1. The two-operand
    // memory forms are separate instructions architecturally: the load
    // form `vmovsd xmm, m64` zeroes bits [127:64] rather than merging,
    // and the store form `vmovsd m64, xmm` writes the low element.
    bool liftVmovScalar(ZydisMnemonic m) {
        const int ebits = (m == ZYDIS_MNEMONIC_VMOVSS) ? 32 : 64;
        const int eb = ebits / 8;
        if (vis.size() == 2) {
            const ZydisDecodedOperand& d = *vis[0];
            const ZydisDecodedOperand& s = *vis[1];
            if (isXmmReg(d) && s.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                s.mem.type == ZYDIS_MEMOP_TYPE_MEM &&
                operandWidthBits(s) == ebits) {
                ExprPtr a = addrExpr(s);
                if (!a) return false;
                ExprPtr lo = Expr::makeLoad(std::move(a),
                                            static_cast<uint32_t>(eb), false,
                                            static_cast<uint32_t>(eb));
                ExprPtr hi = Expr::makeImm(0);
                assign(xmmId(d.reg.value),
                       Expr::makeConcat(std::move(hi), std::move(lo),
                                        128 - ebits, ebits));
                return true;
            }
            if (d.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                d.mem.type == ZYDIS_MEMOP_TYPE_MEM &&
                operandWidthBits(d) == ebits && isXmmReg(s)) {
                ExprPtr v = Expr::makeExtract(regE(xmmId(s.reg.value)), 0,
                                              ebits);
                return writeMem(d, std::move(v), ebits);
            }
            return false;
        }
        if (vis.size() != 3) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s1 = *vis[1];
        const ZydisDecodedOperand& s2 = *vis[2];
        if (!isXmmReg(d) || !isXmmReg(s1)) return false;
        const uint32_t did = xmmId(d.reg.value);
        ExprPtr lo;
        if (isXmmReg(s2)) {
            lo = Expr::makeExtract(regE(xmmId(s2.reg.value)), 0, ebits);
        } else if (s2.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                   s2.mem.type == ZYDIS_MEMOP_TYPE_MEM &&
                   operandWidthBits(s2) == ebits) {
            ExprPtr a = addrExpr(s2);
            if (!a) return false;
            lo = Expr::makeLoad(std::move(a),
                                static_cast<uint32_t>(eb), false,
                                static_cast<uint32_t>(eb));
        } else {
            return false;
        }
        ExprPtr hi = Expr::makeExtract(regE(xmmId(s1.reg.value)), ebits,
                                       128 - ebits);
        assign(did, Expr::makeConcat(std::move(hi), std::move(lo)));
        return true;
    }

    bool liftXmmMove(ZydisMnemonic m) {
        if (m == ZYDIS_MNEMONIC_VMOVSS || m == ZYDIS_MNEMONIC_VMOVSD) {
            return liftVmovScalar(m);
        }
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];

        // Packed 128-bit moves: plain copy/load/store. The movnt*
        // variants and lddqu are architecturally identical stores/
        // loads for decompilation purposes.
        switch (m) {
            case ZYDIS_MNEMONIC_MOVUPS:
            case ZYDIS_MNEMONIC_MOVUPD:
            case ZYDIS_MNEMONIC_MOVAPS:
            case ZYDIS_MNEMONIC_MOVAPD:
            case ZYDIS_MNEMONIC_MOVDQA:
            case ZYDIS_MNEMONIC_MOVDQU:
            case ZYDIS_MNEMONIC_MOVNTDQ:
            case ZYDIS_MNEMONIC_MOVNTPS:
            case ZYDIS_MNEMONIC_MOVNTPD:
            case ZYDIS_MNEMONIC_MOVNTDQA:
            case ZYDIS_MNEMONIC_LDDQU:
            case ZYDIS_MNEMONIC_VMOVUPS:
            case ZYDIS_MNEMONIC_VMOVUPD:
            case ZYDIS_MNEMONIC_VMOVAPS:
            case ZYDIS_MNEMONIC_VMOVAPD:
            case ZYDIS_MNEMONIC_VMOVDQA:
            case ZYDIS_MNEMONIC_VMOVDQU:
            case ZYDIS_MNEMONIC_VMOVNTDQ:
            case ZYDIS_MNEMONIC_VMOVNTDQA:
            case ZYDIS_MNEMONIC_VMOVNTPD:
            case ZYDIS_MNEMONIC_VMOVNTPS: {
                // VEX.256 (ymm/m256) packed moves: whole-register copy.
                if (isYmmReg(d) || isYmmReg(s) || vecBitsOf(d) == 256 ||
                    vecBitsOf(s) == 256) {
                    if (vecBitsOf(s) != 256) return false;
                    ExprPtr v = readVec(s);
                    if (!v) return false;
                    if (d.type == ZYDIS_OPERAND_TYPE_MEMORY)
                        return writeMem(d, std::move(v), 256);
                    if (!isYmmReg(d)) return false;
                    assignVec(d, std::move(v));
                    return true;
                }
                ExprPtr v = readXmm128(s);
                if (!v) return false;
                return writeXmm128(d, std::move(v));
            }
            default:
                break;
        }

        const bool dXmm = isXmmReg(d);
        const bool sXmm = isXmmReg(s);

        if (m == ZYDIS_MNEMONIC_MOVSS || m == ZYDIS_MNEMONIC_MOVSD ||
            m == ZYDIS_MNEMONIC_MOVNTSS || m == ZYDIS_MNEMONIC_MOVNTSD) {
            const int eb = (m == ZYDIS_MNEMONIC_MOVSS ||
                            m == ZYDIS_MNEMONIC_MOVNTSS) ? 4 : 8;
            const int ebits = eb * 8;
            if (d.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                // store form: [mem] <- low ebits of the xmm source.
                if (!sXmm) return false;
                ExprPtr v = Expr::makeExtract(regE(xmmId(s.reg.value)), 0,
                                              ebits);
                return writeMem(d, std::move(v), ebits);
            }
            if (!dXmm) return false;
            const uint32_t did = xmmId(d.reg.value);
            ExprPtr lo;
            if (sXmm) {
                lo = Expr::makeExtract(regE(xmmId(s.reg.value)), 0, ebits);
            } else if (s.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                       s.mem.type == ZYDIS_MEMOP_TYPE_MEM) {
                ExprPtr a = addrExpr(s);
                if (!a) return false;
                lo = Expr::makeExtract(
                    Expr::makeLoad(std::move(a), static_cast<uint32_t>(eb),
                                   false, static_cast<uint32_t>(eb)),
                    0, ebits);
            } else {
                return false;
            }
            // Legacy-SSE merge: destination bits [ebits,128) preserved.
            ExprPtr hi = Expr::makeExtract(regE(did), ebits, 128 - ebits);
            assign(did, Expr::makeConcat(std::move(hi), std::move(lo)));
            return true;
        }

        if (m == ZYDIS_MNEMONIC_MOVD || m == ZYDIS_MNEMONIC_MOVQ ||
            m == ZYDIS_MNEMONIC_MOVNTQ || m == ZYDIS_MNEMONIC_VMOVD ||
            m == ZYDIS_MNEMONIC_VMOVQ) {
            const int eb = (m == ZYDIS_MNEMONIC_MOVD ||
                            m == ZYDIS_MNEMONIC_VMOVD) ? 4 : 8;
            const int ebits = eb * 8;
            // MMX forms: movq mm, mm/m64 ; movq mm/m64, mm ;
            // movd mm, r/m32 ; movd r/m32, mm ; movntq m64, mm.
            // The mm register aliases an x87 phys slot (64-bit value).
            if (isMmReg(d) || isMmReg(s)) {
                if (m == ZYDIS_MNEMONIC_MOVNTQ) {
                    // Store-only form: m64 <- mm.
                    if (!isMmReg(s) ||
                        d.type != ZYDIS_OPERAND_TYPE_MEMORY ||
                        operandWidthBits(d) != 64) {
                        return false;
                    }
                    return writeMem(d, regE(mmId(s.reg.value)), 64);
                }
                if (isMmReg(d)) {
                    ExprPtr v;
                    if (isMmReg(s)) {
                        v = regE(mmId(s.reg.value));
                    } else {
                        // GPR/memory source: movd is 32-bit (zero-extended
                        // into the mm reg), movq is 64-bit.
                        if (operandWidthBits(s) != ebits) return false;
                        v = readOpPattern(s, ebits);
                        if (!v) return false;
                        v = ebits == 32 ? zextTo(std::move(v), 64)
                                        : maskTo(std::move(v), 64);
                    }
                    assign(mmId(d.reg.value), std::move(v));
                    return true;
                }
                // mm source -> GPR/memory destination (low ebits).
                if (!isMmReg(s)) return false;
                ExprPtr v = maskTo(regE(mmId(s.reg.value)), ebits);
                return writeDst(d, std::move(v), ebits);
            }
            if (dXmm) {
                const uint32_t did = xmmId(d.reg.value);
                ExprPtr v;
                if (sXmm) {
                    v = Expr::makeExtract(regE(xmmId(s.reg.value)), 0,
                                          ebits);
                } else {
                    if (operandWidthBits(s) != ebits) return false;
                    v = readOpPattern(s, ebits);
                    if (!v) return false;
                }
                // movd/movq xmm <- src zeroes bits [ebits,128).
                assign(did, zextTo(std::move(v), 128));
                return true;
            }
            if (sXmm) {
                // movd/movq r/m <- xmm: low ebits of the xmm source.
                ExprPtr v = Expr::makeExtract(regE(xmmId(s.reg.value)), 0,
                                              ebits);
                return writeDst(d, std::move(v), ebits);
            }
            return false;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // SSE/AVX helpers — 128-bit lane modeling
    // ------------------------------------------------------------------
    // XMM registers hold one 128-bit value; YMM registers are the
    // xmm id plus the kYmmHiBase pseudo for bits [255:128] (see
    // kYmmHiBase in x64_common.hpp). Packed ops are expressed
    // lane-wise via Extract/Concat over eb-bit elements; scalar (ss/sd)
    // ops touch the low element and merge the rest exactly like
    // liftXmmMove: legacy forms preserve the destination's upper bits,
    // VEX forms merge them from the src1 operand. VEX.128 writes to an
    // xmm destination additionally clear the ymm upper half — the
    // post-pass at the end of run() appends `hiN = 0` for every xmm
    // Assign produced by a VEX-encoded instruction (ymm writes already
    // emit their own hi assign, which the post-pass detects and skips).
    // Legacy SSE writes never touch the upper half. x87, MMX, AVX-512
    // and EVEX masked forms remain opaque (EVEX/MVEX are rejected up
    // front on insn.attributes).

    // 128-bit packed read: xmm register or m128 memory operand. YMM
    // registers and every other operand kind are rejected.
    ExprPtr readSimd128(const ZydisDecodedOperand& op) const {
        if (isXmmReg(op)) return regE(xmmId(op.reg.value));
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
            op.mem.type == ZYDIS_MEMOP_TYPE_MEM &&
            operandWidthBits(op) == kSimdBits) {
            ExprPtr a = addrExpr(op);
            if (!a) return nullptr;
            return Expr::makeLoad(std::move(a), 16, false);
        }
        return nullptr;
    }

    // Scalar FP element read: the low `bits` (32 or 64) of an xmm
    // register or an m32/m64 memory operand.
    ExprPtr readFpElem(const ZydisDecodedOperand& op, int bits) const {
        if (isXmmReg(op)) {
            return Expr::makeExtract(regE(xmmId(op.reg.value)), 0, bits);
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
            op.mem.type == ZYDIS_MEMOP_TYPE_MEM &&
            operandWidthBits(op) == bits) {
            ExprPtr a = addrExpr(op);
            if (!a) return nullptr;
            return Expr::makeLoad(std::move(a),
                                  static_cast<uint32_t>(bits / 8), false);
        }
        return nullptr;
    }

    // Element i (0 = least significant) of a 128-bit value.
    static ExprPtr simdLane(const ExprPtr& v, int i, int eb) {
        return Expr::makeExtract(v, i * eb, eb);
    }

    // eb-bit zero lane (keeps Concat lane widths uniform).
    static ExprPtr simdZero(int eb) { return maskTo(imm(0), eb); }

    // Best-effort width of one uniform SIMD lane expression. Imm/Reg/Bin
    // `bits` is legacy heuristic metadata, while Extract/extension/Load/FP
    // nodes structurally define their width. Integer binops inherit the
    // wider known operand width: lane constants commonly fold back to Imm
    // when a width-carrying Extract/ZeroExt is constructed around them. The
    // memo is shared across all lanes of one join because their Extract and
    // arithmetic DAGs overlap heavily.
    static unsigned simdLaneExprWidthRec(
            const ExprPtr& e,
            std::unordered_map<const Expr*, unsigned>& memo, int depth) {
        if (!e || depth > 24) return 0;
        const Expr* key = e.get();
        if (const auto it = memo.find(key); it != memo.end()) return it->second;
        unsigned result = 0;
        switch (e->kind) {
            case Expr::Kind::Extract:
            case Expr::Kind::ZeroExt:
            case Expr::Kind::SignExt:
                result = e->bits;
                break;
            case Expr::Kind::Load:
            case Expr::Kind::FImm:
            case Expr::Kind::Fma:
                result = e->width ? e->width * 8 : 0;
                break;
            case Expr::Kind::Select: {
                const unsigned a = simdLaneExprWidthRec(e->rhs, memo, depth + 1);
                const unsigned b = simdLaneExprWidthRec(e->selElse, memo, depth + 1);
                if (a == 0) result = b;
                else if (b == 0) result = a;
                else result = std::max(a, b);
                break;
            }
            case Expr::Kind::Bin: {
                if (isFpBinOp(e->binOp)) {
                    result = fpBinWidth(e->binOp) * 8;
                    break;
                }
                const unsigned a = simdLaneExprWidthRec(e->lhs, memo, depth + 1);
                if (e->binOp == BinOp::Shl || e->binOp == BinOp::Shr ||
                    e->binOp == BinOp::Sar) {
                    result = a;
                    break;
                }
                const unsigned b = simdLaneExprWidthRec(e->rhs, memo, depth + 1);
                if (a == 0) result = b;
                else if (b == 0) result = a;
                else result = std::max(a, b);
                break;
            }
            case Expr::Kind::Un:
                switch (e->unOp) {
                    case UnOp::FCvtSH: case UnOp::FCvtSB:
                    case UnOp::FCvtSD: case UnOp::FCvtSW:
                    case UnOp::FCvtSWU: case UnOp::FCvtWS:
                    case UnOp::FCvtWUS: case UnOp::FCvtTO:
                    case UnOp::FSqrtS: case UnOp::FClassS:
                    case UnOp::FClassD: case UnOp::FMvXW:
                    case UnOp::FMvWX:
                        result = 32;
                        break;
                    case UnOp::FCvtHS: case UnOp::FCvtBS:
                        result = 16;
                        break;
                    case UnOp::FCvtDS: case UnOp::FCvtDW:
                    case UnOp::FCvtDWU: case UnOp::FCvtWD:
                    case UnOp::FCvtWUD: case UnOp::FSqrtD:
                        result = 64;
                        break;
                    default:
                        result = simdLaneExprWidthRec(e->lhs, memo, depth + 1);
                        break;
                }
                break;
            case Expr::Kind::Concat:
                if (e->concatHiBits != 0 && e->concatLoBits != 0)
                    result = static_cast<unsigned>(e->concatHiBits) +
                             static_cast<unsigned>(e->concatLoBits);
                break;
            default:
                break;
        }
        memo.emplace(key, result);
        return result;
    }

    // Join per-lane exprs (element 0 first) into one vector value. The high
    // operand of each nested Concat is the accumulated upper subvector, so
    // its width grows by one lane per step. Recording that layout is what
    // lets emission and evaluation survive width-wrapper constant folding.
    static ExprPtr simdJoin(std::vector<ExprPtr> lanes, int laneBits = 0) {
        if (laneBits == 0) {
            unsigned uniform = 0;
            bool conflict = false;
            std::unordered_map<const Expr*, unsigned> widthMemo;
            for (const auto& lane : lanes) {
                const unsigned w = simdLaneExprWidthRec(lane, widthMemo, 0);
                if (w == 0) continue;
                if (uniform == 0) {
                    uniform = w;
                } else if (uniform != w) {
                    conflict = true;
                    break;
                }
            }
            if (!conflict) laneBits = static_cast<int>(uniform);
        }
        ExprPtr acc;
        uint32_t accBits = 0;
        for (size_t i = lanes.size(); i-- > 0;) {
            if (!acc) {
                acc = std::move(lanes[i]);
                accBits = static_cast<uint32_t>(laneBits);
            } else if (laneBits != 0 && accBits != 0 &&
                       accBits + static_cast<uint32_t>(laneBits) <= 0xffff) {
                acc = Expr::makeConcat(std::move(acc),
                                       std::move(lanes[i]), accBits,
                                       static_cast<uint32_t>(laneBits));
                accBits += static_cast<uint32_t>(laneBits);
            } else {
                acc = Expr::makeConcat(std::move(acc),
                                       std::move(lanes[i]));
                accBits = 0;
            }
        }
        return acc ? acc : imm(0);
    }

    // Two-source operand resolution shared by the packed/scalar SIMD
    // ops: legacy SSE is [dst, src] with dst doubling as src1; VEX is
    // [dst, src1, src2]. `d` is always the write destination.
    bool simdBinOps(const ZydisDecodedOperand*& d,
                    const ZydisDecodedOperand*& a,
                    const ZydisDecodedOperand*& b) const {
        if (vis.size() == 2) {
            d = vis[0];
            a = vis[0];
            b = vis[1];
        } else if (vis.size() == 3) {
            d = vis[0];
            a = vis[1];
            b = vis[2];
        } else {
            return false;
        }
        return true;
    }

    // Scalar single/double FP ops: add/sub/mul/div, min/max, sqrt —
    // legacy SSE and VEX scalar forms.
    bool liftSseFpScalar(ZydisMnemonic m) {
        int eb = 0;
        BinOp bop = BinOp::Add;
        UnOp uop = UnOp::Neg;
        int mode = 0;  // 0 = arith binop, 1 = min/max, 2 = sqrt
        bool isMax = false;
        switch (m) {
            case ZYDIS_MNEMONIC_ADDSS: case ZYDIS_MNEMONIC_VADDSS:
                eb = 32; bop = BinOp::FAddS; break;
            case ZYDIS_MNEMONIC_ADDSD: case ZYDIS_MNEMONIC_VADDSD:
                eb = 64; bop = BinOp::FAddD; break;
            case ZYDIS_MNEMONIC_SUBSS: case ZYDIS_MNEMONIC_VSUBSS:
                eb = 32; bop = BinOp::FSubS; break;
            case ZYDIS_MNEMONIC_SUBSD: case ZYDIS_MNEMONIC_VSUBSD:
                eb = 64; bop = BinOp::FSubD; break;
            case ZYDIS_MNEMONIC_MULSS: case ZYDIS_MNEMONIC_VMULSS:
                eb = 32; bop = BinOp::FMulS; break;
            case ZYDIS_MNEMONIC_MULSD: case ZYDIS_MNEMONIC_VMULSD:
                eb = 64; bop = BinOp::FMulD; break;
            case ZYDIS_MNEMONIC_DIVSS: case ZYDIS_MNEMONIC_VDIVSS:
                eb = 32; bop = BinOp::FDivS; break;
            case ZYDIS_MNEMONIC_DIVSD: case ZYDIS_MNEMONIC_VDIVSD:
                eb = 64; bop = BinOp::FDivD; break;
            case ZYDIS_MNEMONIC_MINSS: case ZYDIS_MNEMONIC_VMINSS:
                eb = 32; mode = 1; isMax = false; break;
            case ZYDIS_MNEMONIC_MINSD: case ZYDIS_MNEMONIC_VMINSD:
                eb = 64; mode = 1; isMax = false; break;
            case ZYDIS_MNEMONIC_MAXSS: case ZYDIS_MNEMONIC_VMAXSS:
                eb = 32; mode = 1; isMax = true; break;
            case ZYDIS_MNEMONIC_MAXSD: case ZYDIS_MNEMONIC_VMAXSD:
                eb = 64; mode = 1; isMax = true; break;
            case ZYDIS_MNEMONIC_SQRTSS: case ZYDIS_MNEMONIC_VSQRTSS:
                eb = 32; mode = 2; uop = UnOp::FSqrtS; break;
            case ZYDIS_MNEMONIC_SQRTSD: case ZYDIS_MNEMONIC_VSQRTSD:
                eb = 64; mode = 2; uop = UnOp::FSqrtD; break;
            default:
                return false;
        }
        const ZydisDecodedOperand *d, *s1, *s2;
        if (!simdBinOps(d, s1, s2)) return false;
        if (!isXmmReg(*d)) return false;
        const uint32_t did = xmmId(d->reg.value);
        const bool vex = (vis.size() == 3);
        ExprPtr lo;
        if (mode == 2) {
            // sqrt: single source element is the LAST operand.
            ExprPtr x = readFpElem(*s2, eb);
            if (!x) return false;
            lo = Expr::makeUn(uop, std::move(x));
        } else {
            ExprPtr a = readFpElem(*s1, eb);
            ExprPtr b = readFpElem(*s2, eb);
            if (!a || !b) return false;
            if (mode == 1) {
                // x86 min/max return the SECOND operand when the
                // comparison is unordered (NaN) or equal:
                //   min = (a < b) ? a : b ;  max = (a > b) ? a : b.
                // FLt* yields 0 on unordered input, so the select's
                // else branch picks b — exactly the x86 rule.
                const BinOp lt = (eb == 32) ? BinOp::FLtS : BinOp::FLtD;
                ExprPtr cond = isMax ? Expr::makeBin(lt, b, a)
                                     : Expr::makeBin(lt, a, b);
                lo = Expr::makeSelect(std::move(cond), std::move(a),
                                      std::move(b));
            } else {
                lo = Expr::makeBin(bop, std::move(a), std::move(b));
            }
        }
        // Merge: VEX takes bits [eb,128) from src1; legacy preserves
        // the old destination's upper bits.
        ExprPtr merge;
        if (vex) {
            if (!isXmmReg(*s1)) return false;
            merge = regE(xmmId(s1->reg.value));
        } else {
            merge = regE(did);
        }
        ExprPtr hi = Expr::makeExtract(merge, eb, kSimdBits - eb);
        assign(did, Expr::makeConcat(std::move(hi), std::move(lo)));
        return true;
    }

    // ucomiss/ucomisd/comiss/comisd (+ VEX VUCOMISS/VUCOMISD/VCOMISS/
    // VCOMISD — the VEX forms share the two-operand shape). Sets
    // ZF/PF/CF from the unordered / less-than / equal outcome exactly
    // like the architecture; comiss* additionally clears OF/SF (AF is
    // untracked, DF untouched).
    bool liftSseFpCmp(ZydisMnemonic m) {
        int eb = 0;
        bool isCom = false;
        switch (m) {
            case ZYDIS_MNEMONIC_UCOMISS: case ZYDIS_MNEMONIC_VUCOMISS:
                eb = 32; break;
            case ZYDIS_MNEMONIC_UCOMISD: case ZYDIS_MNEMONIC_VUCOMISD:
                eb = 64; break;
            case ZYDIS_MNEMONIC_COMISS: case ZYDIS_MNEMONIC_VCOMISS:
                eb = 32; isCom = true; break;
            case ZYDIS_MNEMONIC_COMISD: case ZYDIS_MNEMONIC_VCOMISD:
                eb = 64; isCom = true; break;
            default:
                return false;
        }
        if (vis.size() != 2) return false;
        ExprPtr a = readFpElem(*vis[0], eb);
        ExprPtr b = readFpElem(*vis[1], eb);
        if (!a || !b) return false;
        const BinOp lt = (eb == 32) ? BinOp::FLtS : BinOp::FLtD;
        const BinOp eq = (eb == 32) ? BinOp::FEqS : BinOp::FEqD;
        ExprPtr l = Expr::makeBin(lt, a, b);   // a < b (ordered)
        ExprPtr g = Expr::makeBin(lt, b, a);   // a > b (ordered)
        ExprPtr e = Expr::makeBin(eq, a, b);   // a == b (ordered)
        // Unordered = none of the three ordered relations hold.
        ExprPtr unord = logNot(logOr(logOr(l, g), e));
        assignFlag(kFlagZF, logOr(e, unord));
        assignFlag(kFlagCF, logOr(l, unord));
        assignFlag(kFlagPF, unord);
        if (isCom) {
            assignFlag(kFlagOF, imm(0));
            assignFlag(kFlagSF, imm(0));
        }
        return true;
    }

    // FP -> int conversion for one element (shared by the scalar
    // cvt{,t}{s,d}2si forms and the packed cvtps2dq/cvtpd2dq family).
    // `fv` is the raw eb-bit FP value (32 ss / 64 sd), `dw` the int
    // width (32/64). Returns a dw-bit pattern expr.
    ExprPtr fpToIntExpr(ExprPtr fv, int eb, int dw, bool trunc) {
        ExprPtr iv;
        if (trunc) {
            // Truncation toward zero has no IR node: dc_x86-local
            // intrinsic. It yields the full dst-width result with the
            // x86 integer-indefinite value on invalid input.
            const uint32_t iid =
                eb == 32 ? (dw == 32 ? kIntrinsicCvttF32I32
                                     : kIntrinsicCvttF32I64)
                         : (dw == 32 ? kIntrinsicCvttF64I32
                                     : kIntrinsicCvttF64I64);
            iv = Expr::makeIntrinsic(iid, {std::move(fv)});
        } else {
            // Rounded (default MXCSR = round-to-nearest-even):
            // FCvtWS/FCvtWD implement nearbyint, but they saturate like
            // RISC-V fcvt while x86 returns the integer indefinite
            // 0x80000000.. on NaN/overflow — patch with a Select.
            // (Documented approximation: the range check uses exact
            // powers of two, so values within half a ULP of the
            // +/-2^31 boundary may classify differently than HW.)
            ExprPtr rounded = Expr::makeUn(
                eb == 32 ? UnOp::FCvtWS : UnOp::FCvtWD, fv);
            const BinOp lt = eb == 32 ? BinOp::FLtS : BinOp::FLtD;
            const BinOp eq = eb == 32 ? BinOp::FEqS : BinOp::FEqD;
            ExprPtr fbig = Expr::makeFImm(
                eb == 32 ? int64_t{0x4F000000}
                         : int64_t{0x41E0000000000000LL}, eb / 8);
            ExprPtr fnbig = Expr::makeFImm(
                eb == 32 ? int64_t{static_cast<uint32_t>(0xCF000000)}
                         : static_cast<int64_t>(
                               uint64_t{0xC1E0000000000000ULL}),
                eb / 8);
            ExprPtr nan = isZero(Expr::makeBin(eq, fv, fv));
            ExprPtr ge = isZero(Expr::makeBin(lt, fv, fbig));
            ExprPtr under = Expr::makeBin(lt, fv, fnbig);
            ExprPtr invalid = logOr(
                std::move(nan), logOr(std::move(ge), std::move(under)));
            if (dw == 32) {
                iv = Expr::makeSelect(std::move(invalid), imm(0x80000000),
                                      std::move(rounded));
            } else {
                ExprPtr r64 = Expr::makeSignExt(rounded, 64);
                iv = Expr::makeSelect(
                    std::move(invalid),
                    imm(std::numeric_limits<int64_t>::min()),
                    std::move(r64));
            }
        }
        if (dw == 32) iv = maskTo(std::move(iv), 32);
        return iv;
    }

    // cvtsi2ss/cvtsi2sd (int -> low FP element, scalar merge) and
    // cvtss2si/cvtsd2si/cvttss2si/cvttsd2si (FP -> gpr), legacy + VEX.
    bool liftSseCvt(ZydisMnemonic m) {
        int eb = 0;         // FP element width: 32 ss / 64 sd
        bool toFp = false;  // cvtsi2* direction
        bool trunc = false; // cvtt* truncation
        switch (m) {
            case ZYDIS_MNEMONIC_CVTSI2SS: case ZYDIS_MNEMONIC_VCVTSI2SS:
                eb = 32; toFp = true; break;
            case ZYDIS_MNEMONIC_CVTSI2SD: case ZYDIS_MNEMONIC_VCVTSI2SD:
                eb = 64; toFp = true; break;
            case ZYDIS_MNEMONIC_CVTSS2SI: case ZYDIS_MNEMONIC_VCVTSS2SI:
                eb = 32; break;
            case ZYDIS_MNEMONIC_CVTSD2SI: case ZYDIS_MNEMONIC_VCVTSD2SI:
                eb = 64; break;
            case ZYDIS_MNEMONIC_CVTTSS2SI: case ZYDIS_MNEMONIC_VCVTTSS2SI:
                eb = 32; trunc = true; break;
            case ZYDIS_MNEMONIC_CVTTSD2SI: case ZYDIS_MNEMONIC_VCVTTSD2SI:
                eb = 64; trunc = true; break;
            default:
                return false;
        }
        if (toFp) {
            // vis: legacy [dst xmm, src]; VEX [dst, src1 xmm, src2].
            const ZydisDecodedOperand *d, *s1, *s2;
            if (!simdBinOps(d, s1, s2)) return false;
            if (!isXmmReg(*d)) return false;
            const int sw = operandWidthBits(*s2);
            if (sw != 32 && sw != 64) return false;
            ExprPtr iv = readOpPattern(*s2, sw);
            if (!iv) return false;
            ExprPtr fv;
            if (sw == 32) {
                // int32 -> float/double: FCvtSW/FCvtDW take the low
                // 32 bits as a signed int32 (matches x86).
                fv = Expr::makeUn(eb == 32 ? UnOp::FCvtSW : UnOp::FCvtDW,
                                  std::move(iv));
            } else {
                // int64 -> float/double has no IR node: intrinsic.
                fv = Expr::makeIntrinsic(
                    eb == 32 ? kIntrinsicI64ToF32 : kIntrinsicI64ToF64,
                    {std::move(iv)});
            }
            const bool vex = (vis.size() == 3);
            const uint32_t did = xmmId(d->reg.value);
            ExprPtr merge;
            if (vex) {
                if (!isXmmReg(*s1)) return false;
                merge = regE(xmmId(s1->reg.value));
            } else {
                merge = regE(did);
            }
            ExprPtr hi = Expr::makeExtract(merge, eb, kSimdBits - eb);
            assign(did, Expr::makeConcat(std::move(hi), std::move(fv)));
            return true;
        }
        // FP -> int: dst is a GPR (r32 or r64), src is xmm/m32/m64.
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(d.reg.value)) {
            return false;
        }
        const uint32_t id = gprId(d.reg.value);
        if (id == 0) return false;
        const int dw = widthOf(d);
        if (dw != 32 && dw != 64) return false;
        ExprPtr fv = readFpElem(s, eb);
        if (!fv) return false;
        ExprPtr iv = fpToIntExpr(std::move(fv), eb, dw, trunc);
        writeGpr(id, std::move(iv), dw);
        return true;
    }

    // ------------------------------------------------------------------
    // Packed integer ops: padd/psub (incl. saturating), pcmpeq/pcmpgt
    // ------------------------------------------------------------------
    // kind: 0 = add, 1 = sub, 2 = compare-equal mask, 3 = signed-gt
    //       mask, 4 = signed-saturating add, 5 = unsigned-saturating
    //       add, 6 = signed-saturating sub, 7 = unsigned-saturating
    //       sub. Lane results are masked to eb bits; compare masks are
    //       all-ones. Operates on mm (64-bit) and xmm (128-bit)
    //       operands — MMX has no q-lane forms.
    bool liftSimdAlu(ZydisMnemonic m) {
        int eb = 0;
        int kind = 0;
        switch (m) {
            case ZYDIS_MNEMONIC_PADDB: case ZYDIS_MNEMONIC_VPADDB:
                eb = 8; kind = 0; break;
            case ZYDIS_MNEMONIC_PADDW: case ZYDIS_MNEMONIC_VPADDW:
                eb = 16; kind = 0; break;
            case ZYDIS_MNEMONIC_PADDD: case ZYDIS_MNEMONIC_VPADDD:
                eb = 32; kind = 0; break;
            case ZYDIS_MNEMONIC_PADDQ: case ZYDIS_MNEMONIC_VPADDQ:
                eb = 64; kind = 0; break;
            case ZYDIS_MNEMONIC_PSUBB: case ZYDIS_MNEMONIC_VPSUBB:
                eb = 8; kind = 1; break;
            case ZYDIS_MNEMONIC_PSUBW: case ZYDIS_MNEMONIC_VPSUBW:
                eb = 16; kind = 1; break;
            case ZYDIS_MNEMONIC_PSUBD: case ZYDIS_MNEMONIC_VPSUBD:
                eb = 32; kind = 1; break;
            case ZYDIS_MNEMONIC_PSUBQ: case ZYDIS_MNEMONIC_VPSUBQ:
                eb = 64; kind = 1; break;
            case ZYDIS_MNEMONIC_PCMPEQB: case ZYDIS_MNEMONIC_VPCMPEQB:
                eb = 8; kind = 2; break;
            case ZYDIS_MNEMONIC_PCMPEQW: case ZYDIS_MNEMONIC_VPCMPEQW:
                eb = 16; kind = 2; break;
            case ZYDIS_MNEMONIC_PCMPEQD: case ZYDIS_MNEMONIC_VPCMPEQD:
                eb = 32; kind = 2; break;
            case ZYDIS_MNEMONIC_PCMPEQQ: case ZYDIS_MNEMONIC_VPCMPEQQ:
                eb = 64; kind = 2; break;
            case ZYDIS_MNEMONIC_PCMPGTB: case ZYDIS_MNEMONIC_VPCMPGTB:
                eb = 8; kind = 3; break;
            case ZYDIS_MNEMONIC_PCMPGTW: case ZYDIS_MNEMONIC_VPCMPGTW:
                eb = 16; kind = 3; break;
            case ZYDIS_MNEMONIC_PCMPGTD: case ZYDIS_MNEMONIC_VPCMPGTD:
                eb = 32; kind = 3; break;
            case ZYDIS_MNEMONIC_PCMPGTQ: case ZYDIS_MNEMONIC_VPCMPGTQ:
                eb = 64; kind = 3; break;
            // Saturating add/sub (SSE2 xmm + MMX mm forms).
            case ZYDIS_MNEMONIC_PADDSB: case ZYDIS_MNEMONIC_VPADDSB:
                eb = 8; kind = 4; break;
            case ZYDIS_MNEMONIC_PADDSW: case ZYDIS_MNEMONIC_VPADDSW:
                eb = 16; kind = 4; break;
            case ZYDIS_MNEMONIC_PADDUSB: case ZYDIS_MNEMONIC_VPADDUSB:
                eb = 8; kind = 5; break;
            case ZYDIS_MNEMONIC_PADDUSW: case ZYDIS_MNEMONIC_VPADDUSW:
                eb = 16; kind = 5; break;
            case ZYDIS_MNEMONIC_PSUBSB: case ZYDIS_MNEMONIC_VPSUBSB:
                eb = 8; kind = 6; break;
            case ZYDIS_MNEMONIC_PSUBSW: case ZYDIS_MNEMONIC_VPSUBSW:
                eb = 16; kind = 6; break;
            case ZYDIS_MNEMONIC_PSUBUSB: case ZYDIS_MNEMONIC_VPSUBUSB:
                eb = 8; kind = 7; break;
            case ZYDIS_MNEMONIC_PSUBUSW: case ZYDIS_MNEMONIC_VPSUBUSW:
                eb = 16; kind = 7; break;
            default:
                return false;
        }
        const ZydisDecodedOperand *d, *a, *b;
        if (!simdBinOps(d, a, b)) return false;
        if (!isVecReg(*d) && !isYmmReg(*d)) return false;
        // MMX has no 64-bit-lane packed ops (paddq/psubq/pcmpeqq/
        // pcmpgtq are xmm-only encodings).
        if (isMmReg(*d) && eb == 64) return false;
        const int vbits = vecBitsOf(*d);
        ExprPtr va = readVec(*a);
        ExprPtr vb = readVec(*b);
        if (!va || !vb) return false;
        const int lanes = vbits / eb;
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(lanes));
        for (int i = 0; i < lanes; ++i) {
            ExprPtr x = simdLane(va, i, eb);
            ExprPtr y = simdLane(vb, i, eb);
            ExprPtr r;
            switch (kind) {
                case 0:
                    r = maskTo(Expr::makeBin(BinOp::Add, x, y), eb);
                    break;
                case 1:
                    r = maskTo(Expr::makeBin(BinOp::Sub, x, y), eb);
                    break;
                case 2:
                    r = maskTo(Expr::makeSelect(Expr::makeBin(BinOp::Eq, x, y),
                                                imm(-1), imm(0)), eb);
                    break;
                case 4: case 5: case 6: case 7: {
                    // Saturating add/sub: compute in the 64-bit domain
                    // (exact — lane sums fit in 65 bits signed), then
                    // clamp to the lane's signed/unsigned range.
                    const bool isAdd = (kind == 4 || kind == 5);
                    const bool isSigned = (kind == 4 || kind == 6);
                    ExprPtr xs = isSigned ? sextTo(x, 64)
                                          : zextTo(x, 64);
                    ExprPtr ys = isSigned ? sextTo(y, 64)
                                          : zextTo(y, 64);
                    ExprPtr t = isAdd ? Expr::makeBin(BinOp::Add, xs, ys)
                                      : Expr::makeBin(BinOp::Sub, xs, ys);
                    r = isSigned ? satSigned64(std::move(t), eb)
                                 : satUnsigned64(std::move(t), eb);
                    break;
                }
                default: {
                    // Signed greater-than: sign-extend lanes to 64 bits
                    // (identity for eb == 64, where the pattern IS the
                    // signed value).
                    ExprPtr xs = eb >= 64 ? x
                                          : Expr::makeSignExt(x, 64);
                    ExprPtr ys = eb >= 64 ? y
                                          : Expr::makeSignExt(y, 64);
                    r = maskTo(Expr::makeSelect(
                                   Expr::makeBin(BinOp::Gt, xs, ys),
                                   imm(-1), imm(0)), eb);
                    break;
                }
            }
            laneVec.push_back(std::move(r));
        }
        assignVec(*d, simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // Packed shifts: psll*/psrl*/psra* (imm8 or xmm/m128 count)
    // ------------------------------------------------------------------
    // dir: 0 = left, 1 = right; sra selects arithmetic (sign) shift.
    // The count operand is always the LAST visible operand: an imm8 or
    // an xmm/m128 whose low qword is the count. For the register-count
    // form a count > eb-1 yields zero (not masked like GPR shifts).
    bool liftSimdShift(ZydisMnemonic m) {
        int eb = 0;
        int dir = 0;
        bool sra = false;
        switch (m) {
            case ZYDIS_MNEMONIC_PSLLW: case ZYDIS_MNEMONIC_VPSLLW:
                eb = 16; dir = 0; break;
            case ZYDIS_MNEMONIC_PSLLD: case ZYDIS_MNEMONIC_VPSLLD:
                eb = 32; dir = 0; break;
            case ZYDIS_MNEMONIC_PSLLQ: case ZYDIS_MNEMONIC_VPSLLQ:
                eb = 64; dir = 0; break;
            case ZYDIS_MNEMONIC_PSRLW: case ZYDIS_MNEMONIC_VPSRLW:
                eb = 16; dir = 1; break;
            case ZYDIS_MNEMONIC_PSRLD: case ZYDIS_MNEMONIC_VPSRLD:
                eb = 32; dir = 1; break;
            case ZYDIS_MNEMONIC_PSRLQ: case ZYDIS_MNEMONIC_VPSRLQ:
                eb = 64; dir = 1; break;
            case ZYDIS_MNEMONIC_PSRAW: case ZYDIS_MNEMONIC_VPSRAW:
                eb = 16; dir = 1; sra = true; break;
            case ZYDIS_MNEMONIC_PSRAD: case ZYDIS_MNEMONIC_VPSRAD:
                eb = 32; dir = 1; sra = true; break;
            default:
                return false;
        }
        if (vis.size() < 2 || vis.size() > 3) return false;
        const ZydisDecodedOperand* dOp = vis[0];
        const ZydisDecodedOperand* dataOp =
            vis.size() == 3 ? vis[1] : vis[0];
        const ZydisDecodedOperand* cntOp = vis.back();
        if (!isVecReg(*dOp) && !isYmmReg(*dOp)) return false;
        const int vbits = vecBitsOf(*dOp);
        ExprPtr vd = readVec(*dataOp);
        if (!vd) return false;
        const int lanes = vbits / eb;
        const int ebM1 = eb - 1;
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(lanes));
        if (cntOp->type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            const uint64_t c = cntOp->imm.value.u & 0xFF;
            for (int i = 0; i < lanes; ++i) {
                ExprPtr x = simdLane(vd, i, eb);
                ExprPtr r;
                if (c == 0) {
                    r = x;  // count 0: lane unchanged
                } else if (c >= static_cast<uint64_t>(eb)) {
                    r = simdZero(eb);
                } else if (dir == 0) {
                    r = maskTo(Expr::makeBin(BinOp::Shl, x, imm(c)), eb);
                } else if (!sra) {
                    r = maskTo(Expr::makeBin(BinOp::Shr, x, imm(c)), eb);
                } else {
                    r = maskTo(Expr::makeBin(
                                   BinOp::Sar,
                                   Expr::makeSignExt(x, 64), imm(c)), eb);
                }
                laneVec.push_back(std::move(r));
            }
        } else {
            ExprPtr vc = readVec(*cntOp);
            if (!vc) return false;
            // COUNT := low qword of the count operand; > eb-1 -> zero.
            // For an mm count operand the value IS the low qword.
            ExprPtr cnt = (vecBitsOf(*cntOp) == 64)
                              ? std::move(vc)
                              : Expr::makeExtract(std::move(vc), 0, 64);
            ExprPtr over =
                Expr::makeBin(BinOp::GtU, cnt, imm(static_cast<int64_t>(eb - 1)));
            ExprPtr cntM =
                Expr::makeBin(BinOp::And, cnt, imm(ebM1));
            for (int i = 0; i < lanes; ++i) {
                ExprPtr x = simdLane(vd, i, eb);
                ExprPtr sh;
                if (dir == 0) {
                    sh = maskTo(Expr::makeBin(BinOp::Shl, x, cntM), eb);
                } else if (!sra) {
                    sh = maskTo(Expr::makeBin(BinOp::Shr, x, cntM), eb);
                } else {
                    sh = maskTo(Expr::makeBin(
                                    BinOp::Sar,
                                    Expr::makeSignExt(x, 64), cntM), eb);
                }
                laneVec.push_back(maskTo(Expr::makeSelect(over, simdZero(eb),
                                                      std::move(sh)), eb));
            }
        }
        assignVec(*dOp, simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // vpsllv*/vpsrlv*/vpsrav* — AVX2 per-lane variable shifts. VEX only:
    // [dst, src1, src2] where src2 supplies one count per lane (same
    // width as the data). A count > eb-1 yields zero for the logical
    // shifts; for psravd it yields the sign bit replicated.
    // ------------------------------------------------------------------
    bool liftSimdVarShift(ZydisMnemonic m) {
        int eb = 0;
        int dir = 0;
        bool sra = false;
        switch (m) {
            case ZYDIS_MNEMONIC_VPSLLVD: eb = 32; dir = 0; break;
            case ZYDIS_MNEMONIC_VPSLLVQ: eb = 64; dir = 0; break;
            case ZYDIS_MNEMONIC_VPSRLVD: eb = 32; dir = 1; break;
            case ZYDIS_MNEMONIC_VPSRLVQ: eb = 64; dir = 1; break;
            case ZYDIS_MNEMONIC_VPSRAVD: eb = 32; dir = 1; sra = true; break;
            default:
                return false;
        }
        if (vis.size() != 3) return false;
        const ZydisDecodedOperand* dOp = vis[0];
        const ZydisDecodedOperand* dataOp = vis[1];
        const ZydisDecodedOperand* cntOp = vis[2];
        if (!isXmmReg(*dOp) && !isYmmReg(*dOp)) return false;
        const int vbits = vecBitsOf(*dOp);
        ExprPtr vd = readVec(*dataOp);
        ExprPtr vc = readVec(*cntOp);
        if (!vd || !vc || vecBitsOf(*cntOp) != vbits) return false;
        const int lanes = vbits / eb;
        const int ebM1 = eb - 1;
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(lanes));
        for (int i = 0; i < lanes; ++i) {
            ExprPtr x = simdLane(vd, i, eb);
            ExprPtr c = simdLane(vc, i, eb);
            // c is eb bits; compare as unsigned against eb-1.
            ExprPtr over =
                Expr::makeBin(BinOp::GtU, c, imm(static_cast<int64_t>(eb - 1)));
            ExprPtr cm = Expr::makeBin(BinOp::And, c, imm(ebM1));
            ExprPtr sh;
            if (dir == 0) {
                sh = maskTo(Expr::makeBin(BinOp::Shl, x, cm), eb);
            } else if (!sra) {
                sh = maskTo(Expr::makeBin(BinOp::Shr, x, cm), eb);
            } else {
                sh = maskTo(Expr::makeBin(
                                BinOp::Sar, Expr::makeSignExt(x, 64), cm),
                            eb);
            }
            // over -> 0 for logical; for sra the HW result is the sign
            // bit replicated across the lane (sar by >= eb-1).
            ExprPtr ov;
            if (!sra) {
                ov = simdZero(eb);
            } else {
                // count > eb-1 on psravd yields the sign bit replicated
                // across the lane: (0 - sign) is 0 or -1, i.e. all
                // zeros or all ones in the lane.
                ExprPtr sign = Expr::makeExtract(x, eb - 1, 1);
                ov = maskTo(
                    Expr::makeBin(BinOp::Sub, imm(0),
                                  Expr::makeZeroExt(sign, 64)),
                    eb);
            }
            laneVec.push_back(maskTo(
                Expr::makeSelect(std::move(over), std::move(ov),
                                 std::move(sh)),
                eb));
        }
        assignVec(*dOp, simdJoin(std::move(laneVec)));
        return true;
    }

    // pslldq/psrldq: byte-granular 128-bit shifts (imm8 count only).
    bool liftSimdByteShift(ZydisMnemonic m) {
        const bool isShl =
            (m == ZYDIS_MNEMONIC_PSLLDQ || m == ZYDIS_MNEMONIC_VPSLLDQ);
        const bool isShr =
            (m == ZYDIS_MNEMONIC_PSRLDQ || m == ZYDIS_MNEMONIC_VPSRLDQ);
        if (!isShl && !isShr) return false;
        if (vis.size() < 2 || vis.size() > 3) return false;
        const ZydisDecodedOperand* dOp = vis[0];
        const ZydisDecodedOperand* dataOp =
            vis.size() == 3 ? vis[1] : vis[0];
        const ZydisDecodedOperand* cntOp = vis.back();
        if (cntOp->type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        if (!isXmmReg(*dOp) && !isYmmReg(*dOp)) return false;
        const int vbits = vecBitsOf(*dOp);
        ExprPtr vd = readVec(*dataOp);
        if (!vd || vecBitsOf(*dataOp) != vbits) return false;
        const uint64_t bytes = cntOp->imm.value.u & 0xFF;
        // pslldq/psrldq are per-128-bit-lane shifts: ymm shifts each
        // 128-bit lane independently (count >= 16 zeroes that lane).
        std::vector<ExprPtr> laneVec;
        for (int l = 0; l < vbits / kSimdBits; ++l) {
            ExprPtr src = vbits == kSimdBits
                              ? vd
                              : Expr::makeExtract(vd, l * kSimdBits,
                                                  kSimdBits);
            ExprPtr res;
            if (bytes == 0) {
                res = std::move(src);  // count 0: dst = src
            } else if (bytes >= 16) {
                res = simdZero(kSimdBits);
            } else {
                const int k = static_cast<int>(bytes) * 8;
                if (isShl) {
                    res = Expr::makeConcat(
                        Expr::makeExtract(src, 0, kSimdBits - k),
                        simdZero(k));
                } else {
                    res = Expr::makeConcat(
                        simdZero(k),
                        Expr::makeExtract(src, k, kSimdBits - k));
                }
            }
            laneVec.push_back(std::move(res));
        }
        assignVec(*dOp,
                  laneVec.size() == 1 ? std::move(laneVec[0])
                                      : simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // punpck* interleave
    // ------------------------------------------------------------------
    // low variants interleave elements [0, lanes/2) of each source into
    // the full 128-bit result; high variants use [lanes/2, lanes).
    bool liftSimdUnpack(ZydisMnemonic m) {
        int eb = 0;
        bool hi = false;
        switch (m) {
            case ZYDIS_MNEMONIC_PUNPCKLBW: case ZYDIS_MNEMONIC_VPUNPCKLBW:
                eb = 8; break;
            case ZYDIS_MNEMONIC_PUNPCKLWD: case ZYDIS_MNEMONIC_VPUNPCKLWD:
                eb = 16; break;
            case ZYDIS_MNEMONIC_PUNPCKLDQ: case ZYDIS_MNEMONIC_VPUNPCKLDQ:
                eb = 32; break;
            case ZYDIS_MNEMONIC_PUNPCKLQDQ: case ZYDIS_MNEMONIC_VPUNPCKLQDQ:
                eb = 64; break;
            case ZYDIS_MNEMONIC_PUNPCKHBW: case ZYDIS_MNEMONIC_VPUNPCKHBW:
                eb = 8; hi = true; break;
            case ZYDIS_MNEMONIC_PUNPCKHWD: case ZYDIS_MNEMONIC_VPUNPCKHWD:
                eb = 16; hi = true; break;
            case ZYDIS_MNEMONIC_PUNPCKHDQ: case ZYDIS_MNEMONIC_VPUNPCKHDQ:
                eb = 32; hi = true; break;
            case ZYDIS_MNEMONIC_PUNPCKHQDQ: case ZYDIS_MNEMONIC_VPUNPCKHQDQ:
                eb = 64; hi = true; break;
            default:
                return false;
        }
        const ZydisDecodedOperand *d, *a, *b;
        if (!simdBinOps(d, a, b)) return false;
        if (!isVecReg(*d) && !isYmmReg(*d)) return false;
        // MMX has no qdq unpack form.
        if (isMmReg(*d) && eb == 64) return false;
        const int vbits = vecBitsOf(*d);
        ExprPtr va = readVec(*a);
        ExprPtr vb = readVec(*b);
        if (!va || !vb) return false;
        // Unpack is per-lane: mm is one 64-bit lane, xmm one 128-bit
        // lane, ymm two independent 128-bit lanes (the high variant
        // selects the upper half of EACH lane, not of the whole reg).
        const int laneBits = isMmReg(*d) ? 64 : kSimdBits;
        const int laneElems = laneBits / eb;
        const int half = laneElems / 2;
        const int off = hi ? half : 0;
        const int nlanes = vbits / laneBits;
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(nlanes * laneElems));
        for (int l = 0; l < nlanes; ++l) {
            for (int i = 0; i < half; ++i) {
                laneVec.push_back(
                    simdLane(va, l * laneElems + off + i, eb));
                laneVec.push_back(
                    simdLane(vb, l * laneElems + off + i, eb));
            }
        }
        assignVec(*d, simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // Shuffle ops: pshufd/pshuflw/pshufhw, shufps/shufpd (+ VEX)
    // ------------------------------------------------------------------
    // All take a trailing imm8. pshufd selects all four dst dwords from
    // one source; pshuflw/hw shuffle one quadword and merge the other
    // from dst (legacy) or src1 (VEX); shufps/shufpd take two sources.
    bool liftSimdShuffle(ZydisMnemonic m) {
        if (vis.size() < 3 || vis.size() > 4) return false;
        const ZydisDecodedOperand* dOp = vis[0];
        const ZydisDecodedOperand* immOp = vis.back();
        if (immOp->type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        if (!isXmmReg(*dOp) && !isYmmReg(*dOp)) return false;
        const int vbits = vecBitsOf(*dOp);
        const int nlanes = vbits / kSimdBits;  // 128-bit shuffle lanes
        const uint64_t imm8 = immOp->imm.value.u & 0xFF;
        const bool vex = (vis.size() == 4);

        // pshufd: per 128-bit lane, dst dword i = src lane dword
        // imm8[2i+1:2i].
        if (m == ZYDIS_MNEMONIC_PSHUFD ||
            m == ZYDIS_MNEMONIC_VPSHUFD) {
            if (vis.size() != 3) return false;
            ExprPtr vs = readVec(*vis[1]);
            if (!vs) return false;
            std::vector<ExprPtr> laneVec;
            for (int l = 0; l < nlanes; ++l)
                for (int i = 0; i < 4; ++i)
                    laneVec.push_back(simdLane(
                        vs, l * 4 + ((imm8 >> (2 * i)) & 3), 32));
            assignVec(*dOp, simdJoin(std::move(laneVec)));
            return true;
        }

        // pshuflw/pshufhw: per 128-bit lane, one quadword shuffled from
        // src, the other merged from dst (legacy) or src1 (VEX).
        const bool isLw =
            (m == ZYDIS_MNEMONIC_PSHUFLW || m == ZYDIS_MNEMONIC_VPSHUFLW);
        const bool isHw =
            (m == ZYDIS_MNEMONIC_PSHUFHW || m == ZYDIS_MNEMONIC_VPSHUFHW);
        if (isLw || isHw) {
            const ZydisDecodedOperand* mergeOp = vex ? vis[1] : vis[0];
            const ZydisDecodedOperand* srcOp = vis[vis.size() - 2];
            ExprPtr vm = readVec(*mergeOp);
            ExprPtr vs = readVec(*srcOp);
            if (!vm || !vs) return false;
            std::vector<ExprPtr> laneVec(vbits / 16);
            for (int i = 0; i < vbits / 16; ++i)
                laneVec[i] = simdLane(vm, i, 16);
            for (int l = 0; l < nlanes; ++l) {
                for (int i = 0; i < 4; ++i) {
                    const int sel = static_cast<int>((imm8 >> (2 * i)) & 3);
                    if (isLw) {
                        laneVec[l * 8 + i] = simdLane(vs, l * 8 + sel, 16);
                    } else {
                        laneVec[l * 8 + 4 + i] =
                            simdLane(vs, l * 8 + 4 + sel, 16);
                    }
                }
            }
            assignVec(*dOp, simdJoin(std::move(laneVec)));
            return true;
        }

        // shufps/shufpd: two sources, imm8 selects elements — per
        // 128-bit lane for ymm.
        const bool isPd =
            (m == ZYDIS_MNEMONIC_SHUFPD || m == ZYDIS_MNEMONIC_VSHUFPD);
        const bool isPs =
            (m == ZYDIS_MNEMONIC_SHUFPS || m == ZYDIS_MNEMONIC_VSHUFPS);
        if (!isPd && !isPs) return false;
        const ZydisDecodedOperand* aOp = vex ? vis[1] : vis[0];
        const ZydisDecodedOperand* bOp = vex ? vis[2] : vis[1];
        ExprPtr va = readVec(*aOp);
        ExprPtr vb = readVec(*bOp);
        if (!va || !vb) return false;
        std::vector<ExprPtr> laneVec;
        if (isPs) {
            // per lane: dst[0]=a[imm0], dst[1]=a[imm1],
            //           dst[2]=b[imm2], dst[3]=b[imm3] (dwords)
            for (int l = 0; l < nlanes; ++l) {
                laneVec.push_back(
                    simdLane(va, l * 4 + (imm8 & 3), 32));
                laneVec.push_back(
                    simdLane(va, l * 4 + ((imm8 >> 2) & 3), 32));
                laneVec.push_back(
                    simdLane(vb, l * 4 + ((imm8 >> 4) & 3), 32));
                laneVec.push_back(
                    simdLane(vb, l * 4 + ((imm8 >> 6) & 3), 32));
            }
        } else {
            // per lane: dst.lo = a[imm8[0]], dst.hi = b[imm8[1]]
            for (int l = 0; l < nlanes; ++l) {
                laneVec.push_back(
                    simdLane(va, l * 2 + (imm8 & 1), 64));
                laneVec.push_back(
                    simdLane(vb, l * 2 + ((imm8 >> 1) & 1), 64));
            }
        }
        assignVec(*dOp, simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // movhps/movhpd/movlps/movlpd — 64-bit moves into/out of one half of
    // an xmm, preserving the other half. Load: xmm,m64 merge; store:
    // m64,xmm extract; reg-reg forms alias the movlhps/movhlps semantics
    // (zydis keeps the memory mnemonic for them).
    // ------------------------------------------------------------------
    bool liftMovHiLo(ZydisMnemonic m) {
        const bool high = (m == ZYDIS_MNEMONIC_MOVHPS ||
                           m == ZYDIS_MNEMONIC_MOVHPD ||
                           m == ZYDIS_MNEMONIC_VMOVHPS ||
                           m == ZYDIS_MNEMONIC_VMOVHPD);
        const bool vex = (m == ZYDIS_MNEMONIC_VMOVHPS ||
                          m == ZYDIS_MNEMONIC_VMOVHPD ||
                          m == ZYDIS_MNEMONIC_VMOVLPS ||
                          m == ZYDIS_MNEMONIC_VMOVLPD);
        // VEX load: [dst, src1(keep), mem] — 3 operands; everything else
        // is 2-operand.
        if (vex && vis.size() == 3 && isXmmReg(*vis[0]) &&
            isXmmReg(*vis[1]) && vis[2]->type == ZYDIS_OPERAND_TYPE_MEMORY) {
            const uint32_t did = xmmId(vis[0]->reg.value);
            const uint32_t kid = xmmId(vis[1]->reg.value);
            ExprPtr mem = readOpPattern(*vis[2], 64);
            if (!mem) return false;
            ExprPtr keep = Expr::makeExtract(regE(kid), high ? 0 : 64, 64);
            ExprPtr res = high ? Expr::makeConcat(std::move(mem),
                                                  std::move(keep), 64, 64)
                               : Expr::makeConcat(std::move(keep),
                                                  std::move(mem), 64, 64);
            assign(did, std::move(res));
            return true;
        }
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (isXmmReg(d) && s.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            // Load-merge: one 64-bit half replaced, the other preserved.
            const uint32_t did = xmmId(d.reg.value);
            ExprPtr mem = readOpPattern(s, 64);
            if (!mem) return false;
            ExprPtr keep = Expr::makeExtract(regE(did), high ? 0 : 64, 64);
            ExprPtr res = high ? Expr::makeConcat(std::move(mem),
                                                  std::move(keep), 64, 64)
                               : Expr::makeConcat(std::move(keep),
                                                  std::move(mem), 64, 64);
            assign(did, std::move(res));
            return true;
        }
        if (d.type == ZYDIS_OPERAND_TYPE_MEMORY && isXmmReg(s)) {
            // Store the selected half.
            const uint32_t sid = xmmId(s.reg.value);
            ExprPtr half = Expr::makeExtract(regE(sid), high ? 64 : 0, 64);
            return writeMem(d, std::move(half), 64);
        }
        if (isXmmReg(d) && isXmmReg(s)) {
            // Reg-reg alias: movhps xmm,xmm == movlhps semantics
            // (dst hi <- src lo); movlps xmm,xmm == movhlps (dst lo <-
            // src hi). Both preserve the other half of dst.
            const uint32_t did = xmmId(d.reg.value);
            const uint32_t sid = xmmId(s.reg.value);
            ExprPtr vd = regE(did);
            ExprPtr vs = regE(sid);
            ExprPtr res =
                high ? Expr::makeConcat(Expr::makeExtract(vs, 0, 64),
                                        Expr::makeExtract(vd, 0, 64))
                     : Expr::makeConcat(Expr::makeExtract(vd, 64, 64),
                                        Expr::makeExtract(vs, 64, 64));
            assign(did, std::move(res));
            return true;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // movhlps / movlhps (xmm,xmm only)
    // ------------------------------------------------------------------
    bool liftMovHL(ZydisMnemonic m) {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (!isXmmReg(d) || !isXmmReg(s)) return false;
        const uint32_t did = xmmId(d.reg.value);
        const uint32_t sid = xmmId(s.reg.value);
        ExprPtr vd = regE(did);
        ExprPtr vs = regE(sid);
        ExprPtr res;
        if (m == ZYDIS_MNEMONIC_MOVHLPS) {
            // dst[63:0] = src[127:64]; dst[127:64] preserved.
            res = Expr::makeConcat(Expr::makeExtract(vd, 64, 64),
                                   Expr::makeExtract(vs, 64, 64));
        } else {
            // dst[127:64] = src[63:0]; dst[63:0] preserved.
            res = Expr::makeConcat(Expr::makeExtract(vs, 0, 64),
                                   Expr::makeExtract(vd, 0, 64));
        }
        assign(did, std::move(res));
        return true;
    }

    // ------------------------------------------------------------------
    // extractps / pextrb/d/q and insertps / pinsrb/d/q
    // ------------------------------------------------------------------
    // Legacy: [dst, xmm, imm8]; VEX extract: same 3-op shape; VEX
    // insert: [dst, src1, src2, imm8].
    bool liftSimdExtract(ZydisMnemonic m) {
        if (vis.size() != 3) return false;
        const ZydisDecodedOperand* dOp = vis[0];
        const ZydisDecodedOperand* sOp = vis[1];
        const ZydisDecodedOperand* immOp = vis[2];
        if (immOp->type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        const uint64_t imm8 = immOp->imm.value.u & 0xFF;
        ExprPtr vs = readVec(*sOp);
        if (!vs) return false;
        const int srcBits = vecBitsOf(*sOp);

        if (m == ZYDIS_MNEMONIC_EXTRACTPS ||
            m == ZYDIS_MNEMONIC_VEXTRACTPS) {
            // imm8[7:6] = dword index; imm8[3] zeroes the dst upper bits
            // (only observable for a 64-bit GPR destination).
            ExprPtr val = simdLane(vs, (imm8 >> 6) & 3, 32);
            if (dOp->type == ZYDIS_OPERAND_TYPE_MEMORY)
                return writeMem(*dOp, std::move(val), 32);
            if (dOp->type != ZYDIS_OPERAND_TYPE_REGISTER ||
                isHighByteReg(dOp->reg.value)) {
                return false;
            }
            const uint32_t id = gprId(dOp->reg.value);
            if (id == 0) return false;
            const int dw = widthOf(*dOp);
            if (dw == 64 && !(imm8 & 0x8)) {
                // Preserve bits [63:32] of the 64-bit destination.
                ExprPtr hi = Expr::makeExtract(regE(id), 32, 32);
                assign(id, Expr::makeConcat(std::move(hi),
                                            std::move(val), 32, 32));
                return true;
            }
            writeGpr(id, std::move(val), dw == 64 ? 32 : dw);
            return true;
        }

        int eb = 0;
        uint64_t idxMask = 0;
        switch (m) {
            case ZYDIS_MNEMONIC_PEXTRB: case ZYDIS_MNEMONIC_VPEXTRB:
                eb = 8; idxMask = srcBits == 256 ? 0x1F : 0xF; break;
            case ZYDIS_MNEMONIC_PEXTRW: case ZYDIS_MNEMONIC_VPEXTRW:
                eb = 16; idxMask = srcBits == 256 ? 0xF : 0x7; break;
            case ZYDIS_MNEMONIC_PEXTRD: case ZYDIS_MNEMONIC_VPEXTRD:
                eb = 32; idxMask = srcBits == 256 ? 0x7 : 0x3; break;
            case ZYDIS_MNEMONIC_PEXTRQ: case ZYDIS_MNEMONIC_VPEXTRQ:
                eb = 64; idxMask = srcBits == 256 ? 0x3 : 0x1; break;
            default:
                return false;
        }
        // Lane-count guard: an mm source has half the lanes of an xmm
        // (pextrw mm has 4 words, not 8) — an out-of-range index is an
        // invalid encoding, keep it opaque.
        const int srcLanes = srcBits / eb;
        const int laneIdx = static_cast<int>(imm8 & idxMask);
        if (laneIdx >= srcLanes) return false;
        ExprPtr val = simdLane(vs, laneIdx, eb);
        if (dOp->type == ZYDIS_OPERAND_TYPE_MEMORY) {
            // pextrb stores a byte; pextrd a dword; pextrq a qword.
            // writeMem takes the width in BITS.
            return writeMem(*dOp, std::move(val), eb);
        }
        if (dOp->type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(dOp->reg.value)) {
            return false;
        }
        const uint32_t id = gprId(dOp->reg.value);
        if (id == 0) return false;
        const int dw = widthOf(*dOp);
        // pextrb/w/d zero-extend into a 32-bit GPR; pextrq -> r64.
        const int vw = (eb == 64) ? 64 : 32;
        if (dw != 32 && dw != 64) return false;
        if (eb == 64 && dw != 64) return false;
        writeGpr(id, std::move(val), vw);
        return true;
    }

    bool liftSimdInsert(ZydisMnemonic m) {
        const bool isInsertPs =
            (m == ZYDIS_MNEMONIC_INSERTPS ||
             m == ZYDIS_MNEMONIC_VINSERTPS);
        int eb = 0;
        uint64_t idxMask = 0;
        if (!isInsertPs) {
            // Lane-index field widens with the destination width
            // (ymm has twice the lanes of xmm).
            const bool wide = !vis.empty() && isYmmReg(*vis[0]);
            switch (m) {
                case ZYDIS_MNEMONIC_PINSRW: case ZYDIS_MNEMONIC_VPINSRW:
                    eb = 16; idxMask = wide ? 0xF : 0x7; break;
                case ZYDIS_MNEMONIC_PINSRB: case ZYDIS_MNEMONIC_VPINSRB:
                    eb = 8; idxMask = wide ? 0x1F : 0xF; break;
                case ZYDIS_MNEMONIC_PINSRD: case ZYDIS_MNEMONIC_VPINSRD:
                    eb = 32; idxMask = wide ? 0x7 : 0x3; break;
                case ZYDIS_MNEMONIC_PINSRQ: case ZYDIS_MNEMONIC_VPINSRQ:
                    eb = 64; idxMask = wide ? 0x3 : 0x1; break;
                default:
                    return false;
            }
        } else {
            eb = 32;
        }
        // Legacy [dst, src, imm8] (3); VEX [dst, src1, src2, imm8] (4).
        if (vis.size() != 3 && vis.size() != 4) return false;
        const ZydisDecodedOperand* dOp = vis[0];
        const ZydisDecodedOperand* immOp = vis.back();
        if (immOp->type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        // Only pinsrw has an MMX (mm) form; the xmm-only inserts reject
        // mm destinations outright. YMM destinations take the VEX forms.
        if ((!isVecReg(*dOp) && !isYmmReg(*dOp)) ||
            (isMmReg(*dOp) && m != ZYDIS_MNEMONIC_PINSRW)) {
            return false;
        }
        const uint64_t imm8 = immOp->imm.value.u & 0xFF;
        const bool vex = (vis.size() == 4);
        const ZydisDecodedOperand* baseOp = vex ? vis[1] : vis[0];
        const ZydisDecodedOperand* srcOp = vis[vis.size() - 2];
        ExprPtr vb = readVec(*baseOp);
        if (!vb) return false;
        const int lanes = vecBitsOf(*dOp) / eb;

        ExprPtr srcVal;
        int idx;
        if (isInsertPs) {
            // imm8[7:6]=COUNT_S (src dword, xmm src only),
            // imm8[5:4]=COUNT_D (dest dword), imm8[3:0]=ZMASK.
            const int countS = (imm8 >> 6) & 3;
            idx = (imm8 >> 4) & 3;
            if (isXmmReg(*srcOp)) {
                ExprPtr vs = readSimd128(*srcOp);
                if (!vs) return false;
                srcVal = simdLane(vs, countS, 32);
            } else {
                srcVal = readFpElem(*srcOp, 32);
                if (!srcVal) return false;
            }
        } else {
            idx = static_cast<int>(imm8 & idxMask);
            const int sw = operandWidthBits(*srcOp);
            if (sw <= 0) return false;
            ExprPtr p = readOpPattern(*srcOp, sw);
            if (!p) return false;
            srcVal = maskTo(std::move(p), eb);
        }
        // Out-of-range lane index (possible for mm pinsrw/pextrw,
        // which have 4 words not 8) is an invalid encoding.
        if (idx >= lanes) return false;

        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(lanes));
        for (int i = 0; i < lanes; ++i) {
            if (i == idx) {
                laneVec.push_back(std::move(srcVal));
            } else {
                laneVec.push_back(simdLane(vb, i, eb));
            }
        }
        if (isInsertPs) {
            // ZMASK zeroes elements AFTER the insert (zero wins even
            // over the just-inserted element).
            const uint64_t zmask = imm8 & 0xF;
            for (int i = 0; i < 4; ++i) {
                if ((zmask >> i) & 1) laneVec[i] = simdZero(32);
            }
        }
        assignVec(*dOp, simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // Packed FP: add/sub/mul/div/min/max/sqrt (ps/pd) + bitwise logic
    // ------------------------------------------------------------------
    // FP lanes reuse the scalar BinOp/UnOp nodes; min/max use the same
    // Select(FLt) construction as the scalar forms (NaN -> second
    // operand). Bitwise ops are whole-register And/Or/Xor(/AndNot).
    bool liftSimdFp(ZydisMnemonic m) {
        int eb = 0;
        BinOp bop = BinOp::Add;
        UnOp uop = UnOp::Neg;
        int mode = 0;  // 0 = arith, 1 = min/max, 2 = sqrt, 3 = bitwise
        bool isMax = false;
        int bitOp = 0;  // 0 and, 1 or, 2 xor, 3 andnot
        switch (m) {
            case ZYDIS_MNEMONIC_ADDPS: case ZYDIS_MNEMONIC_VADDPS:
                eb = 32; bop = BinOp::FAddS; break;
            case ZYDIS_MNEMONIC_ADDPD: case ZYDIS_MNEMONIC_VADDPD:
                eb = 64; bop = BinOp::FAddD; break;
            case ZYDIS_MNEMONIC_SUBPS: case ZYDIS_MNEMONIC_VSUBPS:
                eb = 32; bop = BinOp::FSubS; break;
            case ZYDIS_MNEMONIC_SUBPD: case ZYDIS_MNEMONIC_VSUBPD:
                eb = 64; bop = BinOp::FSubD; break;
            case ZYDIS_MNEMONIC_MULPS: case ZYDIS_MNEMONIC_VMULPS:
                eb = 32; bop = BinOp::FMulS; break;
            case ZYDIS_MNEMONIC_MULPD: case ZYDIS_MNEMONIC_VMULPD:
                eb = 64; bop = BinOp::FMulD; break;
            case ZYDIS_MNEMONIC_DIVPS: case ZYDIS_MNEMONIC_VDIVPS:
                eb = 32; bop = BinOp::FDivS; break;
            case ZYDIS_MNEMONIC_DIVPD: case ZYDIS_MNEMONIC_VDIVPD:
                eb = 64; bop = BinOp::FDivD; break;
            case ZYDIS_MNEMONIC_MINPS: case ZYDIS_MNEMONIC_VMINPS:
                eb = 32; mode = 1; isMax = false; break;
            case ZYDIS_MNEMONIC_MINPD: case ZYDIS_MNEMONIC_VMINPD:
                eb = 64; mode = 1; isMax = false; break;
            case ZYDIS_MNEMONIC_MAXPS: case ZYDIS_MNEMONIC_VMAXPS:
                eb = 32; mode = 1; isMax = true; break;
            case ZYDIS_MNEMONIC_MAXPD: case ZYDIS_MNEMONIC_VMAXPD:
                eb = 64; mode = 1; isMax = true; break;
            case ZYDIS_MNEMONIC_SQRTPS: case ZYDIS_MNEMONIC_VSQRTPS:
                eb = 32; mode = 2; uop = UnOp::FSqrtS; break;
            case ZYDIS_MNEMONIC_SQRTPD: case ZYDIS_MNEMONIC_VSQRTPD:
                eb = 64; mode = 2; uop = UnOp::FSqrtD; break;
            case ZYDIS_MNEMONIC_ANDPS: case ZYDIS_MNEMONIC_VANDPS:
            case ZYDIS_MNEMONIC_ANDPD: case ZYDIS_MNEMONIC_VANDPD:
                mode = 3; bitOp = 0; break;
            case ZYDIS_MNEMONIC_ORPS: case ZYDIS_MNEMONIC_VORPS:
            case ZYDIS_MNEMONIC_ORPD: case ZYDIS_MNEMONIC_VORPD:
                mode = 3; bitOp = 1; break;
            case ZYDIS_MNEMONIC_XORPS: case ZYDIS_MNEMONIC_VXORPS:
            case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_VXORPD:
                mode = 3; bitOp = 2; break;
            case ZYDIS_MNEMONIC_ANDNPS: case ZYDIS_MNEMONIC_VANDNPS:
            case ZYDIS_MNEMONIC_ANDNPD: case ZYDIS_MNEMONIC_VANDNPD:
                mode = 3; bitOp = 3; break;
            default:
                return false;
        }
        const ZydisDecodedOperand *d, *a, *b;
        if (!simdBinOps(d, a, b)) return false;
        if (!isXmmReg(*d) && !isYmmReg(*d)) return false;
        ExprPtr va = readVec(*a);
        ExprPtr vb = readVec(*b);
        if (!va || !vb) return false;
        const int vbits = vecBitsOf(*d);
        ExprPtr res;
        if (mode == 3) {
            // Whole-register bitwise logic (operands are raw bits).
            switch (bitOp) {
                case 0: res = Expr::makeBin(BinOp::And, va, vb); break;
                case 1: res = Expr::makeBin(BinOp::Or, va, vb); break;
                case 2: res = Expr::makeBin(BinOp::Xor, va, vb); break;
                default:
                    res = Expr::makeBin(
                        BinOp::And, Expr::makeUn(UnOp::BitNot, va), vb);
                    break;
            }
        } else {
            const int lanes = vbits / eb;
            std::vector<ExprPtr> laneVec;
            laneVec.reserve(static_cast<size_t>(lanes));
            for (int i = 0; i < lanes; ++i) {
                ExprPtr x = simdLane(va, i, eb);
                ExprPtr y;
                ExprPtr r;
                if (mode == 2) {
                    y = simdLane(vb, i, eb);
                    r = Expr::makeUn(uop, std::move(y));
                } else {
                    y = simdLane(vb, i, eb);
                    if (mode == 1) {
                        const BinOp lt =
                            eb == 32 ? BinOp::FLtS : BinOp::FLtD;
                        ExprPtr cond = isMax
                                           ? Expr::makeBin(lt, y, x)
                                           : Expr::makeBin(lt, x, y);
                        r = Expr::makeSelect(std::move(cond),
                                             std::move(x), std::move(y));
                    } else {
                        r = Expr::makeBin(bop, std::move(x),
                                          std::move(y));
                    }
                }
                laneVec.push_back(std::move(r));
            }
            res = simdJoin(std::move(laneVec));
        }
        assignVec(*d, std::move(res));
        return true;
    }

    // ------------------------------------------------------------------
    // Broadcasts: vbroadcastss/sd, vpbroadcastb/w/d/q, vbroadcasti128.
    // dst is xmm or ymm; the source element (low bits of an xmm reg or
    // an m8/m16/m32/m64 operand) is replicated across every lane.
    // ------------------------------------------------------------------
    bool liftSimdBroadcast(ZydisMnemonic m) {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand* dOp = vis[0];
        const ZydisDecodedOperand* sOp = vis[1];
        if (!isXmmReg(*dOp) && !isYmmReg(*dOp)) return false;
        const int vbits = vecBitsOf(*dOp);
        int eb = 0;  // element width in bits; 0 = 128-bit lane copy
        switch (m) {
            case ZYDIS_MNEMONIC_VBROADCASTSS:
            case ZYDIS_MNEMONIC_VPBROADCASTD:
                eb = 32; break;
            case ZYDIS_MNEMONIC_VBROADCASTSD:
            case ZYDIS_MNEMONIC_VPBROADCASTQ:
                eb = 64; break;
            case ZYDIS_MNEMONIC_VPBROADCASTW:
                eb = 16; break;
            case ZYDIS_MNEMONIC_VPBROADCASTB:
                eb = 8; break;
            case ZYDIS_MNEMONIC_VBROADCASTI128:
                eb = 0; break;
            default:
                return false;
        }
        if (eb == 0) {
            // vbroadcasti128: both 128-bit lanes <- src xmm/m128.
            ExprPtr v = readSimd128(*sOp);
            if (!v) return false;
            ExprPtr res = Expr::makeConcat(v, v, 128, 128);
            assignVec(*dOp, std::move(res));
            return true;
        }
        // Source: low `eb` bits of an xmm register or an m{eb} memory
        // operand (vbroadcastss/sd also accept m32/m64).
        ExprPtr elem;
        if (isXmmReg(*sOp)) {
            elem = Expr::makeExtract(regE(xmmId(sOp->reg.value)), 0, eb);
        } else if (sOp->type == ZYDIS_OPERAND_TYPE_MEMORY &&
                   sOp->mem.type == ZYDIS_MEMOP_TYPE_MEM &&
                   operandWidthBits(*sOp) == eb) {
            ExprPtr a = addrExpr(*sOp);
            if (!a) return false;
            elem = Expr::makeLoad(std::move(a),
                                  static_cast<uint32_t>(eb / 8), false);
        } else {
            return false;
        }
        const int lanes = vbits / eb;
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(lanes));
        for (int i = 0; i < lanes; ++i) laneVec.push_back(elem);
        assignVec(*dOp, simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // pmovmskb: GPR <- sign bits of the 16 xmm bytes
    // ------------------------------------------------------------------
    bool liftPmovmskb(ZydisMnemonic m) {
        if (m != ZYDIS_MNEMONIC_PMOVMSKB &&
            m != ZYDIS_MNEMONIC_VPMOVMSKB) {
            return false;
        }
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        // MMX form: pmovmskb r32, mm — 8 sign bits instead of 16.
        // YMM form (VEX only): 32 sign bits into a 32-bit GPR.
        const bool mmSrc = isMmReg(s);
        const bool ymmSrc = isYmmReg(s);
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(d.reg.value) ||
            (!isXmmReg(s) && !mmSrc && !ymmSrc)) {
            return false;
        }
        const uint32_t id = gprId(d.reg.value);
        if (id == 0) return false;
        const int dw = widthOf(d);
        if (dw != 32 && dw != 64) return false;
        ExprPtr v = mmSrc ? regE(mmId(s.reg.value))
                          : (ymmSrc ? readVec(s)
                                    : regE(xmmId(s.reg.value)));
        if (!v) return false;
        const int nbytes = mmSrc ? 8 : (ymmSrc ? 32 : 16);
        // bit i of the result = bit 7 of byte i.
        ExprPtr acc = imm(0);
        for (int i = 0; i < nbytes; ++i) {
            ExprPtr bit = Expr::makeExtract(v, i * 8 + 7, 1);
            acc = Expr::makeBin(
                BinOp::Or, std::move(acc),
                Expr::makeBin(BinOp::Shl,
                              Expr::makeZeroExt(bit, 64), imm(i)));
        }
        writeGpr(id, maskTo(std::move(acc), nbytes), dw);
        return true;
    }

    // ------------------------------------------------------------------
    // maskmovq / maskmovdqu — masked byte stores to [rdi].
    // For each byte i: if bit 7 of mask byte i is set, store data byte
    // i to [rdi+i]. Modelled as a read-modify-write of the whole block
    // (unselected bytes keep their old value — equivalent semantics).
    // ------------------------------------------------------------------
    bool liftMaskmov(ZydisMnemonic m) {
        const bool isQ = (m == ZYDIS_MNEMONIC_MASKMOVQ);
        const int nbytes = isQ ? 8 : 16;
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& dataOp = *vis[0];
        const ZydisDecodedOperand& maskOp = *vis[1];
        // Both operands are registers; maskmovq takes mm regs, the dqu
        // form xmm regs (VEX form does not exist).
        if (dataOp.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            maskOp.type != ZYDIS_OPERAND_TYPE_REGISTER) {
            return false;
        }
        ExprPtr data = readVec(dataOp);
        ExprPtr mask = readVec(maskOp);
        if (!data || !mask) return false;
        if (isMmReg(dataOp) != isMmReg(maskOp) ||
            isXmmReg(dataOp) != isXmmReg(maskOp)) {
            return false;
        }
        ExprPtr old = Expr::makeLoad(regE(kRdi),
                                     static_cast<uint32_t>(nbytes), false);
        std::vector<ExprPtr> byteVec;
        byteVec.reserve(static_cast<size_t>(nbytes));
        for (int i = 0; i < nbytes; ++i) {
            ExprPtr sel = Expr::makeExtract(mask, i * 8 + 7, 1);
            ExprPtr take = Expr::makeExtract(data, i * 8, 8);
            ExprPtr keep = Expr::makeExtract(old, i * 8, 8);
            byteVec.push_back(Expr::makeSelect(std::move(sel),
                                               std::move(take),
                                               std::move(keep)));
        }
        out.stmts.push_back(Stmt::makeStore(
            regE(kRdi), simdJoin(std::move(byteVec)),
            static_cast<uint32_t>(nbytes * 8)));
        return true;
    }

    // ------------------------------------------------------------------
    // movbe / crc32 / rdpid / cpuid / xgetbv / cmpxchg16b
    // ------------------------------------------------------------------
    bool liftMovbe() {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const int w = widthOf(d);
        if (w != 16 && w != 32 && w != 64) return false;
        ExprPtr p = readOpPattern(s, w);
        if (!p) return false;
        ExprPtr sw;
        if (w == 64) {
            sw = Expr::makeUn(UnOp::Rev8, std::move(p));
        } else if (w == 32) {
            // rev8 of the zero-extended value puts the reversed dword
            // in bits [63:32] (same trick as liftBswap).
            ExprPtr r = Expr::makeUn(UnOp::Rev8, zextTo(std::move(p), 64));
            sw = Expr::makeExtract(std::move(r), 32, 32);
        } else {
            // 16-bit: swap the two bytes via Concat.
            sw = Expr::makeConcat(Expr::makeExtract(p, 0, 8),
                                  Expr::makeExtract(p, 8, 8));
        }
        return writeDst(d, std::move(sw), w);
    }

    bool liftCrc32() {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(d.reg.value)) {
            return false;
        }
        const uint32_t id = gprId(d.reg.value);
        if (id == 0) return false;
        const int dw = widthOf(d);
        const int sw = operandWidthBits(s);
        // crc32 r32, r/m8|16|32 ; crc32 r64, r/m8 (F0) or r/m64 (F1).
        if (dw == 32) {
            if (sw != 8 && sw != 16 && sw != 32) return false;
        } else if (dw == 64) {
            if (sw != 8 && sw != 64) return false;
        } else {
            return false;
        }
        ExprPtr old = readGprPattern(id, dw);
        ExprPtr src = readOpPattern(s, sw);
        if (!src) return false;
        // The CRC engine has no IR node: intrinsic (old dst, src,
        // width-tag). Result is a 32-bit CRC, zero-extended for r64.
        ExprPtr r = Expr::makeIntrinsic(kIntrinsicCrc32,
                                        {std::move(old), std::move(src),
                                         imm(sw)});
        r = zextTo(maskTo(std::move(r), 32), 64);
        writeGpr(id, std::move(r), dw);
        return true;
    }

    bool liftRdpid() {
        if (vis.size() != 1) return false;
        const ZydisDecodedOperand& d = *vis[0];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(d.reg.value)) {
            return false;
        }
        const uint32_t id = gprId(d.reg.value);
        if (id == 0) return false;
        const int w = widthOf(d);
        if (w != 32 && w != 64) return false;
        // IA32_TSC_AUX has no architectural value in the IR: opaque
        // intrinsic result (documented).
        assign(id, Expr::makeIntrinsic(kIntrinsicRdpid, {}));
        return true;
    }

    // cpuid / xgetbv: model the known register clobbers with Opaque
    // values (the results depend on CPU state the IR cannot see).
    // cpuid reads eax/ecx (leaf selectors) — reads are implicit.
    bool liftCpuid() {
        // eax, ebx, ecx, edx <- opaque (32-bit writes zero-extend).
        for (uint32_t id : {kRax, kRbx, kRcx, kRdx})
            writeGpr(id, Expr::makeOpaque(), 32);
        return true;
    }

    bool liftXgetbv() {
        // edx:eax <- xcr0 (opaque); ecx is the xcr index input.
        writeGpr(kRax, Expr::makeOpaque(), 32);
        writeGpr(kRdx, Expr::makeOpaque(), 32);
        return true;
    }

    // cmpxchg16b m128: compares rdx:rax with the memory quadword; on
    // equal stores rcx:rbx, else loads rdx:rax from memory. Only ZF is
    // defined. The IR has no predicated store, so the store always
    // executes but writes the OLD value back on mismatch (documented
    // approximation — value-identical, no observable change).
    bool liftCmpxchg16b() {
        if (vis.size() != 1) return false;
        const ZydisDecodedOperand& d = *vis[0];
        if (d.type != ZYDIS_OPERAND_TYPE_MEMORY ||
            d.mem.type != ZYDIS_MEMOP_TYPE_MEM) {
            return false;
        }
        ExprPtr a = addrExpr(d);
        if (!a) return false;
        ExprPtr old = Expr::makeLoad(std::move(a), 16, false);
        ExprPtr lo = Expr::makeExtract(old, 0, 64);
        ExprPtr hi = Expr::makeExtract(old, 64, 64);
        ExprPtr ra = readGprPattern(kRax, 64);
        ExprPtr rd = readGprPattern(kRdx, 64);
        if (!ra || !rd) return false;
        ExprPtr eq = logAnd(Expr::makeBin(BinOp::Eq, ra, lo),
                            Expr::makeBin(BinOp::Eq, rd, hi));
        assignFlag(kFlagZF, eq);
        // Store rcx:rbx on match; on mismatch rewrite the value just
        // loaded (value-identical, so the unconditional store is exact
        // — the IR has no predicated store).
        ExprPtr newV = Expr::makeConcat(regE(kRcx), regE(kRbx));
        ExprPtr storeV = Expr::makeSelect(eq, std::move(newV), old);
        ExprPtr a2 = addrExpr(d);
        if (!a2) return false;
        out.stmts.push_back(Stmt::makeStore(std::move(a2),
                                            std::move(storeV), 16));
        // On mismatch rdx:rax <- mem; on match unchanged.
        assign(kRax, Expr::makeSelect(eq, ra, lo));
        assign(kRdx, Expr::makeSelect(eq, rd, hi));
        return true;
    }

    // ------------------------------------------------------------------
    // cmpxchg8b m64: edx:eax vs m64; on equal stores ecx:ebx, else loads
    // edx:eax. Same select-modeled shape as cmpxchg16b (only ZF).
    // ------------------------------------------------------------------
    bool liftCmpxchg8b() {
        if (vis.size() != 1) return false;
        const ZydisDecodedOperand& d = *vis[0];
        if (d.type != ZYDIS_OPERAND_TYPE_MEMORY ||
            d.mem.type != ZYDIS_MEMOP_TYPE_MEM) {
            return false;
        }
        ExprPtr a = addrExpr(d);
        if (!a) return false;
        ExprPtr old = Expr::makeLoad(std::move(a), 8, false);
        ExprPtr lo = Expr::makeExtract(old, 0, 32);
        ExprPtr hi = Expr::makeExtract(old, 32, 32);
        ExprPtr ra = readGprPattern(kRax, 32);
        ExprPtr rd = readGprPattern(kRdx, 32);
        if (!ra || !rd) return false;
        ExprPtr eq = logAnd(Expr::makeBin(BinOp::Eq, ra, lo),
                            Expr::makeBin(BinOp::Eq, rd, hi));
        assignFlag(kFlagZF, eq);
        // Store ecx:ebx on match; on mismatch rewrite the loaded value
        // (value-identical, no observable change — the IR has no
        // predicated store).
        ExprPtr newV = Expr::makeConcat(readGprPattern(kRcx, 32),
                                        readGprPattern(kRbx, 32));
        ExprPtr storeV = Expr::makeSelect(eq, std::move(newV), old);
        ExprPtr a2 = addrExpr(d);
        if (!a2) return false;
        out.stmts.push_back(Stmt::makeStore(std::move(a2),
                                            std::move(storeV), 8));
        assign(kRax, Expr::makeSelect(eq, ra, lo));
        assign(kRdx, Expr::makeSelect(eq, rd, hi));
        return true;
    }

    // ------------------------------------------------------------------
    // x87 FPU — rotating 8-slot stack on pseudo registers
    // ------------------------------------------------------------------
    // Model: kX87Top = physical index (0..7) of logical st(0); phys
    // slots kX87PhysBase+0..7 each hold a 64-bit IEEE-double bit
    // pattern. Logical st(i) lives at phys[(top+i) mod 8]; reads are
    // 8-way Select muxes, writes are per-slot Selects. Single-slot
    // writes need no operand snapshot: assigns run in slot order and
    // only the selected slot changes value, so the selected assign
    // still sees all pre-instruction values (untaken Select arms are
    // dead). Two-slot updates (fxch) snapshot through kX87Tmp0/1.
    //
    // PRECISION: x87 computes in 80-bit extended precision; this model
    // keeps only double precision. fld m32 widens exactly (FCvtDS),
    // fild widens exactly, fst/fstp m32 round double->single, and every
    // arithmetic/transcendental result is a double — low mantissa bits
    // beyond 53 can differ from hardware. Rounding of fist/fistp/fst
    // assumes the reset FCW (round-to-nearest); fldcw is a nop because
    // FCW is unmodeled. m80 (tbyte) loads/stores are rejected.
    //
    // STATE NOT MODELED: FCW (fldcw nop, fnstcw stores Opaque), FIP/FDP,
    // tag word (ffree/ffreep degrade to nop/pop), exception flags
    // (fnclex nop). fnstsw stores the C0..C3 image in bits 8/10/14 plus
    // the live TOP in bits 11..13; ES/B/exception bits read 0.
    // fnstenv/fldenv/fnsave/frstor/fxsave/fxrstor store and reload the
    // modeled FSW/TOP/phys-reg state in the architectural layouts (see
    // liftX87Env* below); FCW/FTW/pointers/MXCSR are constants on save
    // and ignored on load, and the 80-bit ST fields carry our 64-bit
    // double patterns in their low 8 bytes.
    // fbstp/fbld/fxam/fsincos/xsave*/xrstor* stay opaque.

    static bool isStReg(const ZydisDecodedOperand& op) {
        return op.type == ZYDIS_OPERAND_TYPE_REGISTER &&
               op.reg.value >= ZYDIS_REGISTER_ST0 &&
               op.reg.value <= ZYDIS_REGISTER_ST7;
    }
    static int stIdx(const ZydisDecodedOperand& op) {
        return static_cast<int>(op.reg.value - ZYDIS_REGISTER_ST0);
    }
    // ST register operands in operand order (x87status/x87control and
    // rflags pseudo operands are not ST-class and are skipped).
    std::vector<const ZydisDecodedOperand*> stOperands() const {
        std::vector<const ZydisDecodedOperand*> r;
        for (int k = 0; k < nops; ++k)
            if (isStReg(ops[k])) r.push_back(&ops[k]);
        return r;
    }
    // First explicit (vis==EXPLICIT) memory operand, or nullptr.
    const ZydisDecodedOperand* explicitMem() const {
        for (int k = 0; k < nops; ++k)
            if (ops[k].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                ops[k].visibility == ZYDIS_OPERAND_VISIBILITY_EXPLICIT)
                return &ops[k];
        return nullptr;
    }

    // Physical offset expr of logical st(i): (TOP + i) mod 8.
    ExprPtr x87Off(int i) const {
        ExprPtr t = regE(kX87Top);
        if (i == 0) return t;
        return maskTo(Expr::makeBin(BinOp::Add, std::move(t), imm(i)), 3);
    }
    // 8-way read mux over the physical slots.
    ExprPtr readStOff(const ExprPtr& off) const {
        ExprPtr acc = regE(kX87PhysBase + 7);
        for (int k = 6; k >= 0; --k) {
            acc = Expr::makeSelect(
                Expr::makeBin(BinOp::Eq, off, imm(k)),
                regE(kX87PhysBase + static_cast<uint32_t>(k)),
                std::move(acc));
        }
        return acc;
    }
    ExprPtr readSt(int i) const { return readStOff(x87Off(i)); }
    // Write `val` into the slot selected by `off` (see header note on
    // ordering — no snapshot needed for single-slot writes).
    void writeStOff(const ExprPtr& off, const ExprPtr& val) {
        for (int k = 0; k < 8; ++k) {
            assign(kX87PhysBase + static_cast<uint32_t>(k),
                   Expr::makeSelect(
                       Expr::makeBin(BinOp::Eq, off, imm(k)),
                       val,
                       regE(kX87PhysBase + static_cast<uint32_t>(k))));
        }
    }
    void writeSt(int i, const ExprPtr& val) { writeStOff(x87Off(i), val); }
    // TOP <- (TOP + delta) mod 8, delta in {-2,-1,1}.
    void x87TopAdd(int delta) {
        const int64_t d = delta < 0
                              ? static_cast<int64_t>(delta + 8)
                              : static_cast<int64_t>(delta);
        assign(kX87Top,
               maskTo(Expr::makeBin(BinOp::Add, regE(kX87Top), imm(d)), 3));
    }
    // Push: TOP <- TOP-1, then write st(0). Phys writes precede the TOP
    // assign so the offset expr sees the OLD top.
    void x87Push(const ExprPtr& val) {
        ExprPtr nt = maskTo(
            Expr::makeBin(BinOp::Add, regE(kX87Top), imm(7)), 3);
        writeStOff(nt, val);
        assign(kX87Top, std::move(nt));
    }
    void x87Pop() { x87TopAdd(-1); }
    void x87Pop2() { x87TopAdd(-2); }

    // Memory operand -> 64-bit double bit pattern (fld m32/m64). m80
    // and other widths return nullptr.
    ExprPtr x87MemDouble(const ZydisDecodedOperand& m) const {
        const int w = operandWidthBits(m);
        ExprPtr p = readOpPattern(m, w);
        if (!p) return nullptr;
        if (w == 64) return p;
        if (w == 32) return Expr::makeUn(UnOp::FCvtDS, std::move(p));
        return nullptr;
    }
    // Integer memory operand (m16/m32/m64, signed) -> double bits
    // (fild/fi*/ficmp sources).
    ExprPtr x87MemIntToDouble(const ZydisDecodedOperand& m) const {
        const int w = operandWidthBits(m);
        ExprPtr iv = readOpPattern(m, w);
        if (!iv) return nullptr;
        if (w == 16)
            return Expr::makeUn(UnOp::FCvtDW, sextTo(std::move(iv), 32));
        if (w == 32)
            return Expr::makeUn(UnOp::FCvtDW, std::move(iv));
        if (w == 64)
            return Expr::makeIntrinsic(kIntrinsicI64ToF64, {std::move(iv)});
        return nullptr;
    }

    // C0/C2/C3 condition codes for an FP compare a vs b (a is the
    // st(0)-side operand). Mirrors liftSseFpCmp's unordered mapping.
    struct X87Cond {
        ExprPtr c0, c2, c3;
    };
    static X87Cond x87CondBits(const ExprPtr& a, const ExprPtr& b) {
        const BinOp lt = BinOp::FLtD;
        const BinOp eq = BinOp::FEqD;
        ExprPtr l = Expr::makeBin(lt, a, b);
        ExprPtr g = Expr::makeBin(lt, b, a);
        ExprPtr e = Expr::makeBin(eq, a, b);
        ExprPtr unord = logNot(logOr(logOr(l, g), e));
        return {logOr(l, unord), unord, logOr(e, unord)};
    }
    // fcom/fucom family -> FSW image (C0->bit8, C2->bit10, C3->bit14;
    // C1 stays 0). kX87FSW holds ONLY this image; fnstsw adds TOP.
    void x87WriteFSW(const X87Cond& c) {
        ExprPtr byte = logOr(
            c.c0,
            logOr(Expr::makeBin(BinOp::Shl, c.c2, imm(2)),
                  Expr::makeBin(BinOp::Shl, c.c3, imm(6))));
        assign(kX87FSW, Expr::makeBin(BinOp::Shl, byte, imm(8)));
    }
    // fcomi/fucomi family -> EFLAGS CF=C0, PF=C2, ZF=C3.
    void x87WriteEflags(const X87Cond& c) {
        assignFlag(kFlagCF, c.c0);
        assignFlag(kFlagPF, c.c2);
        assignFlag(kFlagZF, c.c3);
    }

    bool x87PushConst(int64_t bits) {
        x87Push(imm(bits));
        return true;
    }

    // fld m32/m64, fld st(i), fld1/z/pi/l2e/l2t/lg2.
    bool liftX87Fld(ZydisMnemonic m) {
        if (const ZydisDecodedOperand* mem = explicitMem()) {
            // m80 (80-bit extended precision): the slot model holds 64-bit
            // double bit patterns, but long-double copies dominate real
            // usage (printf/strtold marshalling). Model the exact bit
            // pattern as Concat(load16 at +8, load64 at +0) so fldt/fstpt
            // pairs round-trip byte-exactly. Arithmetic on m80-sourced
            // slots is outside the double model — an accepted honest
            // limitation, strictly better than the former ebreak.
            if (operandWidthBits(*mem) == 80) {
                if (mem->mem.type != ZYDIS_MEMOP_TYPE_MEM) return false;
                ExprPtr al = addrExpr(*mem);
                if (!al) return false;
                ExprPtr ah = addrExpr(*mem);
                ah = Expr::makeBin(BinOp::Add, std::move(ah), imm(8));
                ExprPtr lo = Expr::makeLoad(std::move(al), 8, false);
                ExprPtr hi = Expr::makeLoad(std::move(ah), 2, false);
                x87Push(Expr::makeConcat(std::move(hi), std::move(lo), 16, 64));
                return true;
            }
            ExprPtr v = x87MemDouble(*mem);
            if (!v) return false;
            x87Push(std::move(v));
            return true;
        }
        // fld st(i): the explicit ST operand is the source (the hidden
        // st0 operand marks the push destination).
        for (const auto& op : stOperands()) {
            if (op->visibility == ZYDIS_OPERAND_VISIBILITY_EXPLICIT) {
                x87Push(readSt(stIdx(*op)));
                return true;
            }
        }
        // Constants (no explicit operands).
        switch (m) {
            case ZYDIS_MNEMONIC_FLD1:
                return x87PushConst(0x3FF0000000000000LL);
            case ZYDIS_MNEMONIC_FLDZ:
                return x87PushConst(0);
            case ZYDIS_MNEMONIC_FLDPI:
                return x87PushConst(0x400921FB54442D18LL);
            case ZYDIS_MNEMONIC_FLDL2E:
                return x87PushConst(0x3FF71547652B82FELL);
            case ZYDIS_MNEMONIC_FLDL2T:
                return x87PushConst(0x400A934F0979A371LL);
            case ZYDIS_MNEMONIC_FLDLG2:
                return x87PushConst(0x3FD34413509F79FFLL);
            default:
                return false;
        }
    }

    // fild m16/m32/m64.
    bool liftX87Fild() {
        const ZydisDecodedOperand* mem = explicitMem();
        if (!mem) return false;
        ExprPtr v = x87MemIntToDouble(*mem);
        if (!v) return false;
        x87Push(std::move(v));
        return true;
    }

    // fst/fstp: m32/m64 store, or st(i) copy (+pop for fstp).
    bool liftX87Fst(ZydisMnemonic m) {
        const bool pop = (m == ZYDIS_MNEMONIC_FSTP ||
                          m == ZYDIS_MNEMONIC_FSTPNCE);
        if (const ZydisDecodedOperand* mem = explicitMem()) {
            const int w = operandWidthBits(*mem);
            ExprPtr st0 = readSt(0);
            if (!st0) return false;
            ExprPtr v;
            if (w == 80) {
                // m80 store: split into power-of-2 pieces — low 8 bytes at
                // mem, upper 2 bytes at mem+8. Byte-exact for fldt-copied
                // values (the dominant real use); conversion semantics for
                // double-sourced slots are outside the model.
                if (mem->mem.type != ZYDIS_MEMOP_TYPE_MEM) return false;
                ExprPtr al = addrExpr(*mem);
                if (!al) return false;
                ExprPtr ah = addrExpr(*mem);
                ah = Expr::makeBin(BinOp::Add, std::move(ah), imm(8));
                out.stmts.push_back(Stmt::makeStore(
                    std::move(al), Expr::makeExtract(st0, 0, 64), 8));
                out.stmts.push_back(Stmt::makeStore(
                    std::move(ah), Expr::makeExtract(st0, 64, 16), 2));
                if (pop) x87Pop();
                return true;
            }
            if (w == 64) {
                v = std::move(st0);
            } else if (w == 32) {
                v = Expr::makeUn(UnOp::FCvtSD, std::move(st0));
            } else {
                return false;
            }
            if (!writeMem(*mem, std::move(v), w)) {
                return false;
            }
            if (pop) x87Pop();
            return true;
        }
        // fst/fstp st(i): copy st(0) into st(i) using PRE-POP indexing.
        for (const auto& op : stOperands()) {
            if (op->visibility == ZYDIS_OPERAND_VISIBILITY_EXPLICIT) {
                writeSt(stIdx(*op), readSt(0));
                if (pop) x87Pop();
                return true;
            }
        }
        return false;
    }

    // fxam: classify st(0) into the FSW condition bits — exact for the
    // slot model's 64-bit double bit patterns (m80-sourced slots
    // misclassify; accepted limitation, strictly better than ebreak).
    // Encoding (Intel SDM vol 1 table 8-5 — unsupported/empty cannot
    // occur for real values):
    //   zero:     C3=1 C2=0 C0=0    infinity: C3=0 C2=1 C0=1
    //   denormal: C3=1 C2=1 C0=0    NaN:      C3=0 C2=0 C0=1
    //   normal:   C3=0 C2=1 C0=0
    // C1 = the sign of st(0).
    bool liftX87Fxam() {
        ExprPtr v = readSt(0);
        if (!v) return false;
        ExprPtr ex = Expr::makeExtract(v, 52, 11);
        ExprPtr mant = Expr::makeExtract(v, 0, 52);
        ExprPtr sign = Expr::makeExtract(v, 63, 1);
        ExprPtr expZero = Expr::makeBin(BinOp::Eq, ex, imm(0));
        ExprPtr expMax = Expr::makeBin(
            BinOp::Eq, Expr::makeExtract(v, 52, 11), imm(0x7ff));
        ExprPtr mantZero = Expr::makeBin(BinOp::Eq, mant, imm(0));
        ExprPtr isZero = logAnd(expZero, mantZero);
        ExprPtr isDenorm = logAnd(Expr::makeBin(BinOp::Eq, ex, imm(0)),
                                  logNot(mantZero));
        ExprPtr isInf = logAnd(Expr::makeBin(BinOp::Eq,
                                             Expr::makeExtract(v, 52, 11),
                                             imm(0x7ff)),
                               Expr::makeBin(BinOp::Eq,
                                             Expr::makeExtract(v, 0, 52),
                                             imm(0)));
        ExprPtr isNan = logAnd(expMax, logNot(Expr::makeBin(
            BinOp::Eq, Expr::makeExtract(v, 0, 52), imm(0))));
        ExprPtr isNormal = logAnd(logNot(Expr::makeBin(
                                      BinOp::Eq, Expr::makeExtract(v, 52, 11),
                                      imm(0))),
                                  logNot(Expr::makeBin(
                                      BinOp::Eq, Expr::makeExtract(v, 52, 11),
                                      imm(0x7ff))));
        ExprPtr c3 = logOr(isZero, isDenorm);
        ExprPtr c2 = logOr(isDenorm, logOr(isInf, isNormal));
        ExprPtr c0 = logOr(isInf, isNan);
        // FSW image: C0->bit0, C1->bit1, C2->bit2, C3->bit6 of the high
        // byte (shifted << 8 like x87WriteFSW).
        ExprPtr byte = logOr(
            c0,
            logOr(Expr::makeBin(BinOp::Shl, sign, imm(1)),
                  logOr(Expr::makeBin(BinOp::Shl, c2, imm(2)),
                        Expr::makeBin(BinOp::Shl, c3, imm(6)))));
        assign(kX87FSW, Expr::makeBin(BinOp::Shl, std::move(byte), imm(8)));
        return true;
    }

    // fist/fistp/fisttp m16/m32/m64: st(0) -> integer store (+pop).
    bool liftX87Fist(ZydisMnemonic m) {
        const bool pop = (m != ZYDIS_MNEMONIC_FIST);
        const bool trunc = (m == ZYDIS_MNEMONIC_FISTTP);
        const ZydisDecodedOperand* mem = explicitMem();
        if (!mem) return false;
        const int w = operandWidthBits(*mem);
        if (w != 16 && w != 32 && w != 64) return false;
        ExprPtr fv = readSt(0);
        ExprPtr iv;
        if (w == 64) {
            iv = trunc
                     ? Expr::makeIntrinsic(kIntrinsicCvttF64I64,
                                           {std::move(fv)})
                     : Expr::makeIntrinsic(kIntrinsicF64ToI64RN,
                                           {std::move(fv)});
        } else {
            // m16/m32 go through the i32 path; m16 keeps the low half
            // (the integer-indefinite edge reads 0 instead of 0x8000 —
            // documented).
            iv = fpToIntExpr(std::move(fv), 64, 32, trunc);
            if (w == 16) iv = maskTo(std::move(iv), 16);
        }
        if (!writeMem(*mem, std::move(iv), w)) {
            return false;
        }
        if (pop) x87Pop();
        return true;
    }

    // fadd/fsub/fsubr/fmul/fdiv/fdivr (+P pop forms) and the fi*
    // integer-source variants. dst is the FIRST st operand (or st0 for
    // mem sources); R-variants swap the operands.
    bool liftX87Arith(ZydisMnemonic m) {
        int bop = 0;  // 0=add 1=sub 2=mul 3=div; R flag swaps operands
        bool pop = false;
        bool intSrc = false;
        switch (m) {
            case ZYDIS_MNEMONIC_FADD: case ZYDIS_MNEMONIC_FADDP:
                bop = 0; pop = (m == ZYDIS_MNEMONIC_FADDP); break;
            case ZYDIS_MNEMONIC_FSUB: case ZYDIS_MNEMONIC_FSUBP:
                bop = 1; pop = (m == ZYDIS_MNEMONIC_FSUBP); break;
            case ZYDIS_MNEMONIC_FSUBR: case ZYDIS_MNEMONIC_FSUBRP:
                bop = 1; pop = (m == ZYDIS_MNEMONIC_FSUBRP); break;
            case ZYDIS_MNEMONIC_FMUL: case ZYDIS_MNEMONIC_FMULP:
                bop = 2; pop = (m == ZYDIS_MNEMONIC_FMULP); break;
            case ZYDIS_MNEMONIC_FDIV: case ZYDIS_MNEMONIC_FDIVP:
                bop = 3; pop = (m == ZYDIS_MNEMONIC_FDIVP); break;
            case ZYDIS_MNEMONIC_FDIVR: case ZYDIS_MNEMONIC_FDIVRP:
                bop = 3; pop = (m == ZYDIS_MNEMONIC_FDIVRP); break;
            case ZYDIS_MNEMONIC_FIADD: bop = 0; intSrc = true; break;
            case ZYDIS_MNEMONIC_FISUB: bop = 1; intSrc = true; break;
            case ZYDIS_MNEMONIC_FISUBR: bop = 1; intSrc = true; break;
            case ZYDIS_MNEMONIC_FIMUL: bop = 2; intSrc = true; break;
            case ZYDIS_MNEMONIC_FIDIV: bop = 3; intSrc = true; break;
            case ZYDIS_MNEMONIC_FIDIVR: bop = 3; intSrc = true; break;
            default: return false;
        }
        const bool rev = (m == ZYDIS_MNEMONIC_FSUBR ||
                          m == ZYDIS_MNEMONIC_FSUBRP ||
                          m == ZYDIS_MNEMONIC_FDIVR ||
                          m == ZYDIS_MNEMONIC_FDIVRP ||
                          m == ZYDIS_MNEMONIC_FISUBR ||
                          m == ZYDIS_MNEMONIC_FIDIVR);
        int di = 0, si = -1;
        ExprPtr src;
        if (const ZydisDecodedOperand* mem = explicitMem()) {
            // mem source always targets st(0).
            src = intSrc ? x87MemIntToDouble(*mem)
                         : x87MemDouble(*mem);
            if (!src) return false;
        } else {
            auto st = stOperands();
            if (st.size() != 2) return false;
            di = stIdx(*st[0]);
            si = stIdx(*st[1]);
            ExprPtr a = readSt(di);
            ExprPtr b = readSt(si);
            if (!a || !b) return false;
            const BinOp op =
                bop == 0 ? BinOp::FAddD
                : bop == 1 ? BinOp::FSubD
                : bop == 2 ? BinOp::FMulD
                           : BinOp::FDivD;
            ExprPtr res = rev ? Expr::makeBin(op, std::move(b),
                                              std::move(a))
                              : Expr::makeBin(op, std::move(a),
                                              std::move(b));
            writeSt(di, std::move(res));
            if (pop) x87Pop();
            return true;
        }
        // mem-source path: dst is always st(0).
        ExprPtr a = readSt(0);
        if (!a) return false;
        const BinOp op =
            bop == 0 ? BinOp::FAddD
            : bop == 1 ? BinOp::FSubD
            : bop == 2 ? BinOp::FMulD
                       : BinOp::FDivD;
        ExprPtr res = rev ? Expr::makeBin(op, std::move(src),
                                          std::move(a))
                          : Expr::makeBin(op, std::move(a),
                                          std::move(src));
        writeSt(0, std::move(res));
        if (pop) x87Pop();
        return true;
    }

    // fcom/fucom/fcomp/fucomp (+ficom/ficomp int variants) and the
    // fcompp/fucompp double-pop forms -> FSW C-bits.
    bool liftX87Fcom(ZydisMnemonic m) {
        bool pop2 = (m == ZYDIS_MNEMONIC_FCOMPP ||
                     m == ZYDIS_MNEMONIC_FUCOMPP);
        const bool pop1 = !pop2 &&
            (m == ZYDIS_MNEMONIC_FCOMP || m == ZYDIS_MNEMONIC_FUCOMP ||
             m == ZYDIS_MNEMONIC_FICOMP);
        const bool intSrc = (m == ZYDIS_MNEMONIC_FICOM ||
                             m == ZYDIS_MNEMONIC_FICOMP);
        // Zydis has no FICOM/FICOMP register forms — mem only — but
        // accept an ST operand defensively via the shared path.
        ExprPtr b;
        if (const ZydisDecodedOperand* mem = explicitMem()) {
            b = intSrc ? x87MemIntToDouble(*mem) : x87MemDouble(*mem);
            if (!b) return false;
        } else {
            // comparand = first explicit ST operand; fcompp/fucompp
            // have none and compare st(0) vs st(1).
            int ci = pop2 ? 1 : -1;
            for (const auto& op : stOperands()) {
                if (op->visibility == ZYDIS_OPERAND_VISIBILITY_EXPLICIT) {
                    ci = stIdx(*op);
                    break;
                }
            }
            if (ci < 0) return false;
            b = readSt(ci);
            if (!b) return false;
        }
        ExprPtr a = readSt(0);
        if (!a) return false;
        x87WriteFSW(x87CondBits(a, b));
        if (pop2) x87Pop2();
        else if (pop1) x87Pop();
        return true;
    }

    // fcomi/fucomi/fcomip/fucomip -> EFLAGS CF/ZF/PF.
    bool liftX87Fcomi(ZydisMnemonic m) {
        const bool pop = (m == ZYDIS_MNEMONIC_FCOMIP ||
                          m == ZYDIS_MNEMONIC_FUCOMIP);
        auto st = stOperands();
        if (st.size() != 2) return false;
        // Operand order is [st(0), st(i)]: compare st0 against st(i).
        ExprPtr a = readSt(stIdx(*st[0]));
        ExprPtr b = readSt(stIdx(*st[1]));
        if (!a || !b) return false;
        x87WriteEflags(x87CondBits(a, b));
        if (pop) x87Pop();
        return true;
    }

    // fcmovb/be/u/ne/nb/nbe/nu/e st(i): conditional st(0) <- st(i).
    bool liftX87Fcmov(ZydisMnemonic m) {
        auto st = stOperands();
        if (st.size() != 2) return false;
        const int di = stIdx(*st[0]);
        const int si = stIdx(*st[1]);
        // Condition bits live in kX87FSW at FSW positions 8/10/14.
        const ExprPtr fsw = regE(kX87FSW);
        const ExprPtr c0 = Expr::makeExtract(fsw, 8, 1);
        const ExprPtr c2 = Expr::makeExtract(fsw, 10, 1);
        const ExprPtr c3 = Expr::makeExtract(fsw, 14, 1);
        const ExprPtr nC2 = logNot(c2);
        ExprPtr cond;
        switch (m) {
            case ZYDIS_MNEMONIC_FCMOVB:   cond = c0; break;
            case ZYDIS_MNEMONIC_FCMOVBE:  cond = logOr(c0, c3); break;
            case ZYDIS_MNEMONIC_FCMOVU:   cond = c2; break;
            case ZYDIS_MNEMONIC_FCMOVNE:  cond = logOr(logNot(c3), c2); break;
            case ZYDIS_MNEMONIC_FCMOVNB:  cond = logNot(c0); break;
            case ZYDIS_MNEMONIC_FCMOVNBE: cond = logAnd(logNot(c0), logNot(c3)); break;
            case ZYDIS_MNEMONIC_FCMOVNU:  cond = nC2; break;
            case ZYDIS_MNEMONIC_FCMOVE:   cond = logAnd(c3, nC2); break;
            default: return false;
        }
        ExprPtr cur = readSt(di);
        ExprPtr src = readSt(si);
        if (!cur || !src) return false;
        writeSt(di, Expr::makeSelect(std::move(cond), std::move(src),
                                     std::move(cur)));
        return true;
    }

    // fxch st(i): swap st(0) and st(i) through the scratch pair.
    bool liftX87Fxch() {
        int i = -1;
        for (const auto& op : stOperands()) {
            if (op->visibility == ZYDIS_OPERAND_VISIBILITY_EXPLICIT) {
                i = stIdx(*op);
                break;
            }
        }
        if (i < 0) return false;
        ExprPtr v0 = readSt(0);
        ExprPtr vi = readSt(i);
        if (!v0 || !vi) return false;
        assign(kX87Tmp0, std::move(v0));
        assign(kX87Tmp1, std::move(vi));
        writeSt(0, regE(kX87Tmp0));
        writeSt(i, regE(kX87Tmp1));
        return true;
    }

    // Unary/transcendental st(0) ops. fsqrt uses the exact IR node;
    // fchs/fabs are bit-exact; the rest go through kIntrinsicX87Fn.
    bool liftX87Unary(ZydisMnemonic m) {
        ExprPtr v = readSt(0);
        if (!v) return false;
        switch (m) {
            case ZYDIS_MNEMONIC_FCHS:
                writeSt(0, Expr::makeBin(BinOp::Xor, std::move(v),
                                         imm(INT64_C(0x8000000000000000))));
                return true;
            case ZYDIS_MNEMONIC_FABS:
                writeSt(0, Expr::makeBin(BinOp::And, std::move(v),
                                         imm(INT64_C(0x7FFFFFFFFFFFFFFF))));
                return true;
            case ZYDIS_MNEMONIC_FSQRT:
                writeSt(0, Expr::makeUn(UnOp::FSqrtD, std::move(v)));
                return true;
            case ZYDIS_MNEMONIC_FSIN: case ZYDIS_MNEMONIC_F2XM1:
            case ZYDIS_MNEMONIC_FCOS: {
                const uint32_t sub = m == ZYDIS_MNEMONIC_FSIN  ? 1
                                     : m == ZYDIS_MNEMONIC_F2XM1 ? 7 : 2;
                writeSt(0, Expr::makeIntrinsic(
                                kIntrinsicX87Fn,
                                {imm(sub), std::move(v), imm(0)}));
                return true;
            }
            case ZYDIS_MNEMONIC_FPREM: case ZYDIS_MNEMONIC_FPREM1:
            case ZYDIS_MNEMONIC_FSCALE: {
                const uint32_t sub = m == ZYDIS_MNEMONIC_FPREM  ? 4
                                     : m == ZYDIS_MNEMONIC_FPREM1 ? 5 : 3;
                ExprPtr s1 = readSt(1);
                if (!s1) return false;
                writeSt(0, Expr::makeIntrinsic(
                                kIntrinsicX87Fn,
                                {imm(sub), std::move(v), std::move(s1)}));
                return true;
            }
            case ZYDIS_MNEMONIC_FPTAN: {
                // st(0) <- tan(st0); push 1.0. The push writes the NEW
                // top slot, leaving tan in st(1).
                ExprPtr t = Expr::makeIntrinsic(
                    kIntrinsicX87Fn, {imm(8), std::move(v), imm(0)});
                writeSt(0, t);
                x87Push(imm(INT64_C(0x3FF0000000000000)));
                return true;
            }
            default:
                return false;
        }
    }

    // fyl2x/fyl2xp1/fpatan: st(1) <- f(st1, st0), then pop.
    bool liftX87BinaryPop(ZydisMnemonic m) {
        const uint32_t sub = m == ZYDIS_MNEMONIC_FYL2X    ? 6
                             : m == ZYDIS_MNEMONIC_FYL2XP1 ? 10 : 9;
        ExprPtr v0 = readSt(0);
        ExprPtr v1 = readSt(1);
        if (!v0 || !v1) return false;
        writeSt(1, Expr::makeIntrinsic(kIntrinsicX87Fn,
                                       {imm(sub), std::move(v0),
                                        std::move(v1)}));
        x87Pop();
        return true;
    }

    // fincstp/fdecstp: TOP +/- 1. fninit: TOP <- 0, FSW <- 0.
    bool liftX87Top(ZydisMnemonic m) {
        if (m == ZYDIS_MNEMONIC_FINCSTP) { x87TopAdd(1); return true; }
        if (m == ZYDIS_MNEMONIC_FDECSTP) { x87TopAdd(-1); return true; }
        if (m == ZYDIS_MNEMONIC_FNINIT) {
            assign(kX87Top, imm(0));
            assign(kX87FSW, imm(0));
            return true;
        }
        return false;
    }

    // fnstsw ax / fnstsw m16: store the FSW image with the live TOP
    // field (FSW bits 11..13) OR-ed in; other bits read 0.
    bool liftX87Fnstsw() {
        ExprPtr fsw = Expr::makeBin(
            BinOp::Or, regE(kX87FSW),
            Expr::makeBin(BinOp::Shl, regE(kX87Top), imm(11)));
        if (const ZydisDecodedOperand* mem = explicitMem()) {
            if (operandWidthBits(*mem) != 16) return false;
            return writeMem(*mem, std::move(fsw), 16);
        }
        // fnstsw ax (or r16): writeGpr preserves the upper bits.
        for (int k = 0; k < nops; ++k) {
            if (ops[k].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                ops[k].visibility == ZYDIS_OPERAND_VISIBILITY_IMPLICIT) {
                const uint32_t id = gprId(ops[k].reg.value);
                if (id == 0 || isHighByteReg(ops[k].reg.value))
                    return false;
                writeGpr(id, std::move(fsw), 16);
                return true;
            }
        }
        return false;
    }

    // fnstcw m16: the control word is unmodeled — store an Opaque
    // value so the store stays visible without inventing bits.
    bool liftX87Fnstcw() {
        const ZydisDecodedOperand* mem = explicitMem();
        if (!mem || operandWidthBits(*mem) != 16) return false;
        ExprPtr a = addrExpr(*mem);
        if (!a) return false;
        out.stmts.push_back(Stmt::makeStore(std::move(a),
                                            Expr::makeOpaque(), 2));
        return true;
    }

    // ffreep st(i): tag word is unmodeled; the only modeled effect is
    // the pop (ffreep pops st(0) after marking st(i) empty). ffree is
    // therefore a nop.
    bool liftX87Ffree(ZydisMnemonic m) {
        if (m == ZYDIS_MNEMONIC_FFREEP) { x87Pop(); return true; }
        return m == ZYDIS_MNEMONIC_FFREE;
    }

    bool liftX87(ZydisMnemonic m) {
        switch (m) {
            case ZYDIS_MNEMONIC_FLD:
            case ZYDIS_MNEMONIC_FLD1:
            case ZYDIS_MNEMONIC_FLDZ:
            case ZYDIS_MNEMONIC_FLDPI:
            case ZYDIS_MNEMONIC_FLDL2E:
            case ZYDIS_MNEMONIC_FLDL2T:
            case ZYDIS_MNEMONIC_FLDLG2:
                return liftX87Fld(m);
            case ZYDIS_MNEMONIC_FILD:
                return liftX87Fild();
            case ZYDIS_MNEMONIC_FST:
            case ZYDIS_MNEMONIC_FSTP:
            case ZYDIS_MNEMONIC_FSTPNCE:
                return liftX87Fst(m);
            case ZYDIS_MNEMONIC_FXAM:
                return liftX87Fxam();
            case ZYDIS_MNEMONIC_FIST:
            case ZYDIS_MNEMONIC_FISTP:
            case ZYDIS_MNEMONIC_FISTTP:
                return liftX87Fist(m);
            case ZYDIS_MNEMONIC_FADD:
            case ZYDIS_MNEMONIC_FADDP:
            case ZYDIS_MNEMONIC_FSUB:
            case ZYDIS_MNEMONIC_FSUBP:
            case ZYDIS_MNEMONIC_FSUBR:
            case ZYDIS_MNEMONIC_FSUBRP:
            case ZYDIS_MNEMONIC_FMUL:
            case ZYDIS_MNEMONIC_FMULP:
            case ZYDIS_MNEMONIC_FDIV:
            case ZYDIS_MNEMONIC_FDIVP:
            case ZYDIS_MNEMONIC_FDIVR:
            case ZYDIS_MNEMONIC_FDIVRP:
            case ZYDIS_MNEMONIC_FIADD:
            case ZYDIS_MNEMONIC_FISUB:
            case ZYDIS_MNEMONIC_FISUBR:
            case ZYDIS_MNEMONIC_FIMUL:
            case ZYDIS_MNEMONIC_FIDIV:
            case ZYDIS_MNEMONIC_FIDIVR:
                return liftX87Arith(m);
            case ZYDIS_MNEMONIC_FCOM:
            case ZYDIS_MNEMONIC_FUCOM:
            case ZYDIS_MNEMONIC_FCOMP:
            case ZYDIS_MNEMONIC_FUCOMP:
            case ZYDIS_MNEMONIC_FCOMPP:
            case ZYDIS_MNEMONIC_FUCOMPP:
            case ZYDIS_MNEMONIC_FICOM:
            case ZYDIS_MNEMONIC_FICOMP:
                return liftX87Fcom(m);
            case ZYDIS_MNEMONIC_FCOMI:
            case ZYDIS_MNEMONIC_FUCOMI:
            case ZYDIS_MNEMONIC_FCOMIP:
            case ZYDIS_MNEMONIC_FUCOMIP:
                return liftX87Fcomi(m);
            case ZYDIS_MNEMONIC_FCMOVB:
            case ZYDIS_MNEMONIC_FCMOVBE:
            case ZYDIS_MNEMONIC_FCMOVU:
            case ZYDIS_MNEMONIC_FCMOVNE:
            case ZYDIS_MNEMONIC_FCMOVNB:
            case ZYDIS_MNEMONIC_FCMOVNBE:
            case ZYDIS_MNEMONIC_FCMOVNU:
            case ZYDIS_MNEMONIC_FCMOVE:
                return liftX87Fcmov(m);
            case ZYDIS_MNEMONIC_FXCH:
                return liftX87Fxch();
            case ZYDIS_MNEMONIC_FCHS:
            case ZYDIS_MNEMONIC_FABS:
            case ZYDIS_MNEMONIC_FSQRT:
            case ZYDIS_MNEMONIC_FSIN:
            case ZYDIS_MNEMONIC_F2XM1:
            case ZYDIS_MNEMONIC_FCOS:
            case ZYDIS_MNEMONIC_FPREM:
            case ZYDIS_MNEMONIC_FPREM1:
            case ZYDIS_MNEMONIC_FSCALE:
            case ZYDIS_MNEMONIC_FPTAN:
                return liftX87Unary(m);
            case ZYDIS_MNEMONIC_FYL2X:
            case ZYDIS_MNEMONIC_FYL2XP1:
            case ZYDIS_MNEMONIC_FPATAN:
                return liftX87BinaryPop(m);
            case ZYDIS_MNEMONIC_FINCSTP:
            case ZYDIS_MNEMONIC_FDECSTP:
            case ZYDIS_MNEMONIC_FNINIT:
                return liftX87Top(m);
            case ZYDIS_MNEMONIC_FNSTSW:
                return liftX87Fnstsw();
            case ZYDIS_MNEMONIC_FNSTCW:
                return liftX87Fnstcw();
            case ZYDIS_MNEMONIC_FFREE:
            case ZYDIS_MNEMONIC_FFREEP:
                return liftX87Ffree(m);
            default:
                return false;
        }
    }

    // ------------------------------------------------------------------
    // x87 environment save/restore: FNSTENV/FLDENV, FNSAVE/FRSTOR,
    // FXSAVE/FXRSTOR (+64 variants).
    //
    // Layouts (Intel SDM):
    //   FNSTENV/FSTENV m28: 7 dwords — FCW,FSW,FTW,FIP,FCS|FOP<<16,FDP,FDS
    //   FNSTENV/FSTENV m14: 7 words  — FCW,FSW,FTW,FIP,FCS,FDP,FDS
    //   FNSAVE/FRSTOR: same env image + 8 x 10-byte ST regs (stack
    //     order, ST(0) first); m94 for 16-bit ops, m108 otherwise
    //   FXSAVE/FXRSTOR m512: FCW,FSW,FTW(1B),FOP,FIP(8),FDP(8),
    //     MXCSR,MXCSR_MASK, then 8x16B ST/MM slots @32, 16x16B XMM
    //     @160, reserved to 512.
    //
    // Fidelity notes: FCW is unmodeled -> stored as 0x037F and ignored
    // on load. FTW unmodeled -> all-valid on save (0xFF abridged /
    // 0x0000 full), ignored on load. FIP/FDP/FOP/FCS/FDS -> 0 on save,
    // ignored on load. ST regs are stored as our 64-bit double bit
    // pattern in the low 8 bytes of each slot (the 80-bit extended
    // high bytes are zeroed; our own FRSTOR/FXRSTOR reads the same
    // low 8 bytes back, so save/restore round-trips the modeled
    // state — foreign 80-bit images are approximated). MXCSR is
    // unmodeled -> 0x1F80/0xFFFF on fxsave, ignored on fxrstor.
    // XSAVE/XRSTOR stay opaque (variable xstate layout).
    // ------------------------------------------------------------------
    void storeAt(const ExprPtr& addr, int64_t off, ExprPtr val, int w) {
        ExprPtr a = off == 0
                        ? addr
                        : Expr::makeBin(BinOp::Add, addr, imm(off));
        out.stmts.push_back(Stmt::makeStore(
            std::move(a), std::move(val),
            static_cast<uint32_t>(w / 8)));
    }
    ExprPtr loadAt(const ExprPtr& addr, int64_t off, int w) const {
        ExprPtr a = off == 0
                        ? addr
                        : Expr::makeBin(BinOp::Add, addr, imm(off));
        return Expr::makeLoad(std::move(a),
                              static_cast<uint32_t>(w / 8), false);
    }
    // The FSW word as hardware sees it: our C-bits image plus TOP at
    // bits 11..13. kX87FSW itself keeps TOP out (fnstsw adds it).
    ExprPtr x87FswWord() const {
        return maskTo(
            Expr::makeBin(BinOp::Or, regE(kX87FSW),
                          Expr::makeBin(BinOp::Shl, regE(kX87Top),
                                        imm(11))),
            16);
    }
    // Store the FNSTENV/FNSAVE env image. `dwords` selects the 28-byte
    // (32-bit ops) vs 14-byte (16-bit ops) layout; FTW written as the
    // all-valid pattern for the layout's tag width.
    bool storeX87Env(const ExprPtr& addr, bool dwords) {
        if (dwords) {
            storeAt(addr, 0, imm(0x037F), 32);    // FCW
            storeAt(addr, 4, zextTo(x87FswWord(), 32), 32);  // FSW dword
            storeAt(addr, 8, imm(0), 32);         // FTW (full, all valid)
            storeAt(addr, 12, imm(0), 32);        // FIP
            storeAt(addr, 16, imm(0), 32);        // FOP<<16 | FCS
            storeAt(addr, 20, imm(0), 32);        // FDP
            storeAt(addr, 24, imm(0), 32);        // FDS
        } else {
            storeAt(addr, 0, imm(0x037F), 16);    // FCW
            storeAt(addr, 2, x87FswWord(), 16);   // FSW
            storeAt(addr, 4, imm(0), 16);         // FTW (all valid)
            storeAt(addr, 6, imm(0), 16);         // FIP
            storeAt(addr, 8, imm(0), 16);         // FCS
            storeAt(addr, 10, imm(0), 16);        // FDP
            storeAt(addr, 12, imm(0), 16);        // FDS
        }
        return true;
    }
    // Load the env image's FSW: TOP -> kX87Top, remaining bits ->
    // kX87FSW with the TOP field cleared (fnstsw re-adds live TOP).
    void loadX87Fsw(const ExprPtr& fswW) {
        ExprPtr fsw16 = maskTo(std::move(fswW), 16);
        ExprPtr top = maskTo(
            Expr::makeBin(BinOp::Shr,
                          Expr::makeBin(BinOp::And, fsw16, imm(0x3800)),
                          imm(11)),
            3);
        assign(kX87Top, std::move(top));
        assign(kX87FSW,
               Expr::makeBin(BinOp::And, std::move(fsw16), imm(0xC7FF)));
    }
    // True for the 28-byte/108-byte (dword) env layouts. The 14/94-byte
    // word layouts are only produced by the 66h operand-size prefix;
    // an unknown decoded size defaults to the dword layout (the
    // 32-bit-operand-size default in 64-bit mode).
    static bool envIsDwords(const ZydisDecodedOperand& m) {
        const int w = operandWidthBits(m);
        // m14byte=112, m94byte=752 -> words; anything else -> dwords.
        return w != 112 && w != 752;
    }

    // FNSAVE: env image, then 8 x 10-byte ST slots (stack order,
    // ST(0) first). Each slot gets our 64-bit double pattern in the
    // low 8 bytes and zeros in the 2 high bytes (the 80-bit ext
    // fraction/exponent fields — our model keeps doubles only, and
    // FRSTOR reads the same low 8 bytes back). After the store the
    // unit is re-initialized: TOP <- 0, FSW <- 0.
    bool liftFnsave(const ExprPtr& addr, bool dwords) {
        if (!storeX87Env(addr, dwords)) return false;
        const int64_t envBytes = dwords ? 28 : 14;
        for (int i = 0; i < 8; ++i) {
            ExprPtr st = readSt(i);
            if (!st) return false;
            const int64_t off = envBytes + i * 10;
            storeAt(addr, off, std::move(st), 64);
            storeAt(addr, off + 8, imm(0), 16);
        }
        assign(kX87Top, imm(0));
        assign(kX87FSW, imm(0));
        return true;
    }
    // FRSTOR: load env image, then the 8 ST slots (low 8 bytes of
    // each 10-byte field -> logical st(i)).
    bool liftFrstor(const ExprPtr& addr, bool dwords) {
        const int64_t envBytes = dwords ? 28 : 14;
        // FSW field: dword layout -> offset 4, word layout -> offset 2.
        ExprPtr fsw = loadAt(addr, dwords ? 4 : 2, 16);
        if (!fsw) return false;
        loadX87Fsw(std::move(fsw));
        for (int i = 0; i < 8; ++i) {
            ExprPtr v = loadAt(addr, envBytes + i * 10, 64);
            if (!v) return false;
            writeSt(i, std::move(v));
        }
        return true;
    }
    // FLDENV: only the FSW is modeled; everything else is ignored.
    bool liftFldenv(const ExprPtr& addr, bool dwords) {
        ExprPtr fsw = loadAt(addr, dwords ? 4 : 2, 16);
        if (!fsw) return false;
        loadX87Fsw(std::move(fsw));
        return true;
    }

    bool liftX87EnvSave(ZydisMnemonic m) {
        const ZydisDecodedOperand* mem = explicitMem();
        if (!mem) return false;
        ExprPtr addr = addrExpr(*mem);
        if (!addr) return false;
        const bool dwords = envIsDwords(*mem);
        if (m == ZYDIS_MNEMONIC_FNSTENV) {
            return storeX87Env(addr, dwords);
        }
        if (m == ZYDIS_MNEMONIC_FNSAVE) {
            return liftFnsave(addr, dwords);
        }
        return false;
    }
    bool liftX87EnvLoad(ZydisMnemonic m) {
        const ZydisDecodedOperand* mem = explicitMem();
        if (!mem) return false;
        ExprPtr addr = addrExpr(*mem);
        if (!addr) return false;
        const bool dwords = envIsDwords(*mem);
        if (m == ZYDIS_MNEMONIC_FLDENV) return liftFldenv(addr, dwords);
        if (m == ZYDIS_MNEMONIC_FRSTOR) return liftFrstor(addr, dwords);
        return false;
    }
    // FXSAVE/FXRSTOR (+64): fixed 512-byte image. The ST/MM slots hold
    // our 64-bit double pattern in the low 8 bytes of each 16-byte
    // slot; XMM slots are exact 128-bit copies; MXCSR is stored as the
    // reset image and ignored on load.
    bool liftFxsave(const ExprPtr& addr) {
        storeAt(addr, 0, imm(0x037F), 16);          // FCW
        storeAt(addr, 2, x87FswWord(), 16);         // FSW
        storeAt(addr, 4, imm(0xFF), 8);             // FTW abridged
        storeAt(addr, 6, imm(0), 16);               // FOP
        storeAt(addr, 8, imm(0), 64);               // FIP
        storeAt(addr, 16, imm(0), 64);              // FDP
        storeAt(addr, 24, imm(0x1F80), 32);         // MXCSR
        storeAt(addr, 28, imm(0xFFFF), 32);         // MXCSR_MASK
        for (int i = 0; i < 8; ++i) {
            ExprPtr st = readSt(i);
            if (!st) return false;
            // 16-byte slot: low 8 bytes = double bits, high 8 = 0.
            storeAt(addr, 32 + i * 16,
                    Expr::makeConcat(imm(0), std::move(st)), 128);
        }
        for (int i = 0; i < 16; ++i) {
            const uint32_t id = 0x4000u + static_cast<uint32_t>(i);
            storeAt(addr, 160 + i * 16, regE(id), 128);
        }
        // Reserved tail (416..511): XMM hi halves / avail — store 0.
        for (int off = 416; off < 512; off += 16)
            storeAt(addr, off, Expr::makeConcat(imm(0), imm(0)), 128);
        return true;
    }
    bool liftFxrstor(const ExprPtr& addr) {
        // FSW first: TOP must be live before the ST slot writes.
        ExprPtr fsw = loadAt(addr, 2, 16);
        if (!fsw) return false;
        loadX87Fsw(std::move(fsw));
        for (int i = 0; i < 8; ++i) {
            ExprPtr v = loadAt(addr, 32 + i * 16, 64);
            if (!v) return false;
            writeSt(i, std::move(v));
        }
        for (int i = 0; i < 16; ++i) {
            const uint32_t id = 0x4000u + static_cast<uint32_t>(i);
            ExprPtr v = loadAt(addr, 160 + i * 16, 128);
            if (!v) return false;
            assign(id, std::move(v));
        }
        return true;
    }
    bool liftX87EnvFx(ZydisMnemonic m) {
        const ZydisDecodedOperand* mem = explicitMem();
        if (!mem) return false;
        ExprPtr addr = addrExpr(*mem);
        if (!addr) return false;
        switch (m) {
            case ZYDIS_MNEMONIC_FXSAVE:
            case ZYDIS_MNEMONIC_FXSAVE64:
                return liftFxsave(addr);
            case ZYDIS_MNEMONIC_FXRSTOR:
            case ZYDIS_MNEMONIC_FXRSTOR64:
            // xrstor/xrstor64/xrstors: the first 512 bytes of the xsave
            // area are the fxsave legacy layout exactly, so the fxrstor
            // reload applies. Approximation: RFBM (edx:eax) and the
            // xstate-header bitmap are ignored — every legacy component
            // is restored whether or not the bitmap requests it, and
            // extended components (ymm/zmm/MPX/PKRU state) are never
            // restored. Honest for the dominant glibc ld.so use;
            // strictly better than the former ebreak.
            case ZYDIS_MNEMONIC_XRSTOR:
            case ZYDIS_MNEMONIC_XRSTOR64:
            case ZYDIS_MNEMONIC_XRSTORS:
            case ZYDIS_MNEMONIC_XRSTORS64:
                return liftFxrstor(addr);
            default:
                return false;
        }
    }

    // ------------------------------------------------------------------
    // ADCX/ADOX — carry-chain add: adcx reads/writes CF only, adox
    // reads/writes OF only; all other flags preserved.
    // ------------------------------------------------------------------
    bool liftAdcxAdoX(ZydisMnemonic m) {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const int w = widthOf(d);
        if (w != 32 && w != 64) return false;
        if (!canWriteDst(d)) return false;
        ExprPtr pA = readOpPattern(d, w);
        ExprPtr pB = readOpPattern(s, w);
        if (!pA || !pB) return false;
        const bool useCF = (m == ZYDIS_MNEMONIC_ADCX);
        // Snapshot the carry-in BEFORE the flag write (same
        // double-emit hazard as adc/sbb).
        assign(kScratchReg, flagVal(useCF ? kFlagCF : kFlagOF));
        const ExprPtr cin = regE(kScratchReg);
        ExprPtr sum = Expr::makeBin(BinOp::Add, pA, pB);
        ExprPtr resZ = maskTo(Expr::makeBin(BinOp::Add, std::move(sum),
                                            cin),
                              w);
        if (w >= 64) {
            if (useCF) {
                ExprPtr cf = Expr::makeFlag(FlagOp::CarryAdd, pA, pB);
                const ExprPtr edge = Expr::makeBin(
                    BinOp::Eq,
                    Expr::makeBin(BinOp::Add, pA, pB), imm(-1));
                cf = logOr(std::move(cf), logAnd(std::move(edge), cin));
                assignFlag(kFlagCF, std::move(cf));
            } else {
                // OF ignores the carry-in (same documented corner as
                // adc/sbb at 64 bits).
                assignFlag(kFlagOF, Expr::makeFlag(FlagOp::OverflowAdd,
                                                    pA, pB));
            }
        } else {
            const uint64_t mask = maskFor(w);
            const ExprPtr aS = signedView(pA, w);
            const ExprPtr bS = signedView(pB, w);
            const ExprPtr resS = sextTo(resZ, 64);
            // Same carry-out fix as emitArithFlags — including the
            // explicit maskTo: the IR BinOp result width is
            // max(operand nbits) and Imm counts as 64, so an
            // Add(x,x)->Shl(x,1) canonicalization would evaluate
            // unwrapped and fold the compare to 0.
            const ExprPtr t = maskTo(
                Expr::makeBin(BinOp::Add, pA, pB), w);
            const ExprPtr t64 = Expr::makeBin(
                BinOp::Add, zextTo(pA, 64), zextTo(pB, 64));
            const ExprPtr carry1 = Expr::makeBin(BinOp::Ne, t64,
                                                 zextTo(t, 64));
            const ExprPtr edge =
                Expr::makeBin(BinOp::Eq, t, imm(static_cast<int64_t>(mask)));
            if (useCF) {
                assignFlag(kFlagCF,
                           logOr(std::move(carry1),
                                 logAnd(std::move(edge), cin)));
            } else {
                const ExprPtr sumS = Expr::makeBin(
                    BinOp::Add, aS, Expr::makeBin(BinOp::Add, bS, cin));
                assignFlag(kFlagOF,
                           Expr::makeBin(BinOp::Ne, std::move(sumS),
                                         resS));
            }
        }
        return writeDst(d, std::move(resZ), w);
    }

    // ------------------------------------------------------------------
    // rdtsc/rdtscp/rdrand/rdseed — opaque values, no IR state
    // ------------------------------------------------------------------
    bool liftRdt(bool hasTscAux) {
        // edx:eax <- counter; rdrand/rdseed have no ecx output.
        writeGpr(kRax, Expr::makeOpaque(), 32);
        writeGpr(kRdx, Expr::makeOpaque(), 32);
        if (hasTscAux) writeGpr(kRcx, Expr::makeOpaque(), 32);
        return true;
    }

    bool liftRand(bool isSeed) {
        if (vis.size() != 1) return false;
        const ZydisDecodedOperand& d = *vis[0];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(d.reg.value)) {
            return false;
        }
        const uint32_t id = gprId(d.reg.value);
        if (id == 0) return false;
        const int w = widthOf(d);
        if (w != 16 && w != 32 && w != 64) return false;
        // Random bits have no architectural source: opaque value.
        // CF reports success/failure — also opaque (documented).
        writeGpr(id, Expr::makeOpaque(), w);
        assignFlag(kFlagCF, Expr::makeOpaque());
        (void)isSeed;
        return true;
    }

    // ------------------------------------------------------------------
    // movdiri m8/16/32/64, r — non-temporal store; identical value
    // model to a regular store.
    // ------------------------------------------------------------------
    bool liftMovdiri() {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (d.type != ZYDIS_OPERAND_TYPE_MEMORY ||
            d.mem.type != ZYDIS_MEMOP_TYPE_MEM) {
            return false;
        }
        const int w = operandWidthBits(d);
        if (w != 8 && w != 16 && w != 32 && w != 64) return false;
        ExprPtr v = readOpPattern(s, w);
        if (!v) return false;
        return writeMem(d, std::move(v), w);
    }
    // movdir64b r64, m512 — 64-byte non-temporal direct store. The
    // destination address is a GPR (an ES offset); model the store as
    // four 16-byte chunks at that address.
    bool liftMovdir64b() {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(d.reg.value)) {
            return false;
        }
        const uint32_t did = gprId(d.reg.value);
        if (did == 0) return false;
        if (s.type != ZYDIS_OPERAND_TYPE_MEMORY ||
            s.mem.type != ZYDIS_MEMOP_TYPE_MEM) {
            return false;
        }
        ExprPtr sa = addrExpr(s);
        if (!sa) return false;
        ExprPtr da = regE(did);
        for (int off = 0; off < 64; off += 16) {
            ExprPtr a = off == 0
                            ? sa
                            : Expr::makeBin(BinOp::Add, sa, imm(off));
            ExprPtr v = Expr::makeLoad(std::move(a), 16, false);
            ExprPtr b = off == 0
                            ? da
                            : Expr::makeBin(BinOp::Add, da, imm(off));
            out.stmts.push_back(Stmt::makeStore(std::move(b),
                                                std::move(v), 16));
        }
        return true;
    }
    // rdpru — AMD-only: reads the MPERF/APERF counter selected by ECX
    // into EDX:EAX (0F 01 FD, no explicit operands). Opaque values;
    // CF is documented as modified without a defined value.
    bool liftRdpru() {
        if (vis.size() != 0) return false;
        writeGpr(kRax, Expr::makeOpaque(), 32);
        writeGpr(kRdx, Expr::makeOpaque(), 32);
        assignFlag(kFlagCF, Expr::makeOpaque());
        return true;
    }

    // ------------------------------------------------------------------
    // lfs/lgs/lss — far pointer load: model the GPR offset only; the
    // segment selector write is ignored (consistent with the
    // segment-override policy).
    // ------------------------------------------------------------------
    bool liftFarLoad() {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& m = *vis[1];
        if (d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            m.type != ZYDIS_OPERAND_TYPE_MEMORY ||
            m.mem.type != ZYDIS_MEMOP_TYPE_MEM) {
            return false;
        }
        const int w = widthOf(d);
        if (w != 32 && w != 64) return false;
        ExprPtr a = addrExpr(m);
        if (!a) return false;
        // The far pointer is offset(4|8) + selector(2); only the
        // offset reaches a GPR.
        ExprPtr off = Expr::makeLoad(std::move(a),
                                     static_cast<uint32_t>(w / 8), false);
        writeGpr(gprId(d.reg.value), std::move(off), w);
        return true;
    }

    // sahf: AH -> SF/ZF/PF/CF (AF untracked). lahf: flags -> AH.
    bool liftFlagByteH(ZydisMnemonic m) {
        if (m == ZYDIS_MNEMONIC_SAHF) {
            // AH = rax[15:8]; CF=AH0, PF=AH2, ZF=AH6, SF=AH7.
            assignFlag(kFlagCF, Expr::makeExtract(regE(kRax), 8, 1));
            assignFlag(kFlagPF, Expr::makeExtract(regE(kRax), 10, 1));
            assignFlag(kFlagZF, Expr::makeExtract(regE(kRax), 14, 1));
            assignFlag(kFlagSF, Expr::makeExtract(regE(kRax), 15, 1));
            return true;
        }
        // lahf: AH = SF:ZF:0:AF:0:PF:1:CF (AF reads 0, bit1 always 1).
        const auto shlF = [](uint32_t f, int b) {
            return Expr::makeBin(BinOp::Shl, Expr::makeReg(f), imm(b));
        };
        ExprPtr ah = imm(2);  // bit 1
        ah = logOr(std::move(ah), shlF(kFlagCF, 0));
        ah = logOr(std::move(ah), shlF(kFlagPF, 2));
        ah = logOr(std::move(ah), shlF(kFlagZF, 6));
        ah = logOr(std::move(ah), shlF(kFlagSF, 7));
        writeGprBits(kRax, 8, 8, std::move(ah));
        return true;
    }

    // xlat(b): al = [rbx + al] (DS segment ignored).
    bool liftXlat() {
        ExprPtr al = Expr::makeExtract(regE(kRax), 0, 8);
        ExprPtr a = Expr::makeBin(BinOp::Add, regE(kRbx), std::move(al));
        ExprPtr v = Expr::makeLoad(std::move(a), 1, false);
        // AL-only write preserving the upper 56 bits — writeGprBits
        // requires bitOff > 0 (bitOff == 0 builds a zero-width Extract
        // that interns as Opaque).
        writeGpr(kRax, std::move(v), 8);
        return true;
    }

    // ------------------------------------------------------------------
    // BMI1/BMI2 (VEX-only, no flag effects except where noted)
    // ------------------------------------------------------------------
    // Operand orders follow the Intel/Zydis operand list:
    //   andn   dst, src1, src2      dst = ~src1 & src2
    //   bzhi   dst, src, index      keep low index[7:0] bits of src
    //   bextr  dst, src, control    extract LEN bits at START (control
    //                               may be a register OR the imm8 of
    //                               the TBM bextr form)
    //   blsi/blsmsk/blsr  dst, src single-source forms
    //   pdep/pext  dst, src, mask   (intrinsic — no IR node)
    //   shlx/shrx/sarx  dst, src, count  (count is op[2], the vvvv op)
    //   mulx   dstHi, dstLo, src    product rdx * src (unsigned)
    //   rorx   dst, src, imm8       rotate right, no flags
    bool liftBmi(ZydisMnemonic m) {
        switch (m) {
            case ZYDIS_MNEMONIC_ANDN:
            case ZYDIS_MNEMONIC_BZHI:
            case ZYDIS_MNEMONIC_BEXTR:
            case ZYDIS_MNEMONIC_SHLX:
            case ZYDIS_MNEMONIC_SHRX:
            case ZYDIS_MNEMONIC_SARX:
            case ZYDIS_MNEMONIC_PDEP:
            case ZYDIS_MNEMONIC_PEXT: {
                if (vis.size() != 3) return false;
                const ZydisDecodedOperand& d = *vis[0];
                if (!canWriteDst(d)) return false;
                const int w = widthOf(d);
                if (w != 32 && w != 64) return false;
                ExprPtr p1 = readOpPattern(*vis[1], w);
                ExprPtr p2 = readOpPattern(*vis[2], w);
                if (!p1 || !p2) return false;
                ExprPtr res;
                switch (m) {
                    case ZYDIS_MNEMONIC_ANDN:
                        res = Expr::makeBin(
                            BinOp::And,
                            Expr::makeUn(UnOp::BitNot, p1), p2);
                        break;
                    case ZYDIS_MNEMONIC_BZHI: {
                        // N = index[7:0]; N < w clears bits [N,w);
                        // N >= w leaves src unchanged. CF = (N > w-1);
                        // ZF/SF from result, OF = 0 (PF/AF undefined).
                        ExprPtr n = Expr::makeExtract(p2, 0, 8);
                        ExprPtr nW = zextTo(n, 64);
                        // mask keeping low N bits: N>=w -> all ones,
                        // else (1<<N)-1. N is clamped to <=63 for the
                        // shift (the N>=w arm discards that value).
                        ExprPtr nGe = Expr::makeBin(BinOp::GeU, nW,
                                                     imm(w));
                        ExprPtr nC = Expr::makeBin(BinOp::And, nW, imm(63));
                        ExprPtr nMask = Expr::makeSelect(
                            nGe,
                            maskTo(imm(static_cast<int64_t>(maskFor(w))),
                                   w),
                            maskTo(Expr::makeBin(
                                       BinOp::Sub,
                                       Expr::makeBin(BinOp::Shl, imm(1),
                                                     nC),
                                       imm(1)),
                                   w));
                        res = maskTo(Expr::makeBin(BinOp::And, p1, nMask),
                                     w);
                        assignFlag(kFlagCF, std::move(nGe));
                        assignFlag(kFlagOF, imm(0));
                        ExprPtr resZ = res;
                        assignFlag(kFlagZF, isZero(resZ));
                        assignFlag(kFlagSF,
                                   Expr::makeExtract(resZ, w - 1, 1));
                        break;
                    }
                    case ZYDIS_MNEMONIC_BEXTR: {
                        // START = control[7:0], LEN = control[15:8].
                        // START >= w -> 0; LEN==0 or LEN>=w handled by
                        // the mask; bits above w-1 read as 0. ZF only.
                        if (vis[2]->type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                            return false;  // TBM imm form: stay opaque
                        }
                        ExprPtr start = Expr::makeExtract(p2, 0, 8);
                        ExprPtr startW = zextTo(start, 64);
                        ExprPtr len = Expr::makeExtract(p2, 8, 8);
                        ExprPtr lenW = zextTo(len, 64);
                        ExprPtr lenGe = Expr::makeBin(BinOp::GeU, lenW,
                                                       imm(w));
                        ExprPtr lenC = Expr::makeBin(BinOp::And, lenW,
                                                     imm(63));
                        ExprPtr lenMask = Expr::makeSelect(
                            lenGe,
                            maskTo(imm(static_cast<int64_t>(maskFor(w))),
                                   w),
                            maskTo(Expr::makeBin(
                                       BinOp::Sub,
                                       Expr::makeBin(BinOp::Shl, imm(1),
                                                     lenC),
                                       imm(1)),
                                   w));
                        // Shift amount clamped to < 64 for the IR; the
                        // start>=w guard discards the result anyway.
                        ExprPtr startC = Expr::makeBin(BinOp::And, start,
                                                        imm(63));
                        ExprPtr sh = Expr::makeBin(
                            BinOp::Shr, p1, startC);
                        ExprPtr inner = maskTo(
                            Expr::makeBin(BinOp::And, sh, lenMask), w);
                        res = Expr::makeSelect(
                            Expr::makeBin(BinOp::GeU, startW, imm(w)),
                            maskTo(imm(0), w), std::move(inner));
                        assignFlag(kFlagZF, isZero(res));
                        break;
                    }
                    case ZYDIS_MNEMONIC_SHLX:
                    case ZYDIS_MNEMONIC_SHRX:
                    case ZYDIS_MNEMONIC_SARX: {
                        // p1 = data, p2 = count; count masked to w-1
                        // (like countInfo: low 8 bits And mask).
                        const int wM1 = w - 1;
                        ExprPtr cnt = Expr::makeBin(
                            BinOp::And, Expr::makeExtract(p2, 0, 8),
                            imm(wM1));
                        ExprPtr r;
                        if (m == ZYDIS_MNEMONIC_SHLX) {
                            r = Expr::makeBin(BinOp::Shl, p1, cnt);
                        } else if (m == ZYDIS_MNEMONIC_SHRX) {
                            r = Expr::makeBin(BinOp::Shr, p1, cnt);
                        } else {
                            // Arithmetic shift needs the sign-extended
                            // operand (same shape as liftShift).
                            ExprPtr wide =
                                (w >= 64) ? p1 : sextTo(p1, 64);
                            r = maskTo(
                                Expr::makeBin(BinOp::Sar, std::move(wide),
                                              cnt),
                                w);
                        }
                        res = maskTo(std::move(r), w);
                        break;
                    }
                    case ZYDIS_MNEMONIC_PDEP:
                    case ZYDIS_MNEMONIC_PEXT:
                        // p1 = source bits, p2 = mask.
                        res = Expr::makeIntrinsic(
                            m == ZYDIS_MNEMONIC_PDEP ? kIntrinsicPdep
                                                     : kIntrinsicPext,
                            {p1, p2});
                        res = maskTo(std::move(res), w);
                        break;
                    default:
                        return false;
                }
                return writeDst(d, std::move(res), w);
            }
            case ZYDIS_MNEMONIC_BLSR:
            case ZYDIS_MNEMONIC_BLSMSK:
            case ZYDIS_MNEMONIC_BLSI: {
                if (vis.size() != 2) return false;
                const ZydisDecodedOperand& d = *vis[0];
                if (!canWriteDst(d)) return false;
                const int w = widthOf(d);
                if (w != 32 && w != 64) return false;
                ExprPtr p = readOpPattern(*vis[1], w);
                if (!p) return false;
                ExprPtr res;
                if (m == ZYDIS_MNEMONIC_BLSR) {
                    // src & (src - 1): clear lowest set bit.
                    res = maskTo(
                        Expr::makeBin(BinOp::And, p,
                                      Expr::makeBin(BinOp::Sub, p, imm(1))),
                        w);
                } else if (m == ZYDIS_MNEMONIC_BLSI) {
                    // src & -src: isolate lowest set bit.
                    res = maskTo(
                        Expr::makeBin(BinOp::And, p,
                                      Expr::makeUn(UnOp::Neg, p)),
                        w);
                } else {
                    // src ^ (src - 1): mask through lowest set bit.
                    res = maskTo(
                        Expr::makeBin(BinOp::Xor, p,
                                      Expr::makeBin(BinOp::Sub, p, imm(1))),
                        w);
                }
                return writeDst(d, std::move(res), w);
            }
            case ZYDIS_MNEMONIC_MULX: {
                // mulx dstHi, dstLo, src : unsigned rdx * src -> hi:lo.
                // vis = [hiDst (modrm.reg), loDst (vvvv), src (rm)].
                if (vis.size() != 3) return false;
                const ZydisDecodedOperand& dHi = *vis[0];
                const ZydisDecodedOperand& dLo = *vis[1];
                if (dHi.type != ZYDIS_OPERAND_TYPE_REGISTER ||
                    dLo.type != ZYDIS_OPERAND_TYPE_REGISTER ||
                    isHighByteReg(dHi.reg.value) ||
                    isHighByteReg(dLo.reg.value)) {
                    return false;
                }
                const uint32_t idHi = gprId(dHi.reg.value);
                const uint32_t idLo = gprId(dLo.reg.value);
                if (idHi == 0 || idLo == 0) return false;
                const int w = widthOf(dHi);
                if (w != 32 && w != 64) return false;
                if (widthOf(dLo) != w) return false;
                ExprPtr src = readOpPattern(*vis[2], w);
                if (!src) return false;
                ExprPtr mulHi, mulLo;
                if (w == 64) {
                    ExprPtr rdx = readGprPattern(kRdx, 64);
                    mulLo = Expr::makeBin(BinOp::Mul, rdx, src);
                    mulHi = Expr::makeIntrinsic(kIntrinsicMulHU64U,
                                                {rdx, src});
                } else {
                    // 32-bit: exact 64-bit product, split halves.
                    ExprPtr rdx = readGprPattern(kRdx, 32);
                    ExprPtr prod = Expr::makeBin(
                        BinOp::Mul, zextTo(rdx, 64), zextTo(src, 64));
                    mulLo = maskTo(prod, 32);
                    mulHi = maskTo(
                        Expr::makeBin(BinOp::Shr, prod, imm(32)), 32);
                }
                writeGpr(idLo, std::move(mulLo), w);
                writeGpr(idHi, std::move(mulHi), w);
                return true;
            }
            case ZYDIS_MNEMONIC_RORX: {
                // rorx dst, src, imm8 — rotate right, count = imm8 &
                // (w-1), no flags.
                if (vis.size() != 3) return false;
                const ZydisDecodedOperand& d = *vis[0];
                if (!canWriteDst(d)) return false;
                const int w = widthOf(d);
                if (w != 32 && w != 64) return false;
                const ZydisDecodedOperand& s = *vis[1];
                const ZydisDecodedOperand& c = *vis[2];
                if (c.type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
                ExprPtr p = readOpPattern(s, w);
                if (!p) return false;
                const int wM1 = w - 1;
                const uint64_t eff =
                    c.imm.value.u & static_cast<uint64_t>(wM1);
                const uint64_t b =
                    (static_cast<uint64_t>(w) - eff) & wM1;
                ExprPtr rot;
                if (eff == 0) {
                    rot = p;
                } else {
                    rot = Expr::makeBin(
                        BinOp::Or,
                        Expr::makeBin(BinOp::Shr, p, imm(eff)),
                        Expr::makeBin(BinOp::Shl, p, imm(b)));
                }
                return writeDst(d, maskTo(std::move(rot), w), w);
            }
            default:
                return false;
        }
    }

    // ------------------------------------------------------------------
    // Shared packed-int lane helpers for the round-3 SIMD ops
    // ------------------------------------------------------------------
    // Signed saturate a 64-bit-domain signed value to the w-bit signed
    // range, returning the w-bit pattern.
    static ExprPtr satSigned64(ExprPtr v, int w) {
        ExprPtr c = Expr::makeSelect(
            Expr::makeBin(BinOp::Lt, v, imm(minSignedFor(w))),
            imm(minSignedFor(w)),
            Expr::makeSelect(
                Expr::makeBin(BinOp::Gt, v, imm(maxSignedFor(w))),
                imm(maxSignedFor(w)), std::move(v)));
        return maskTo(std::move(c), w);
    }
    // Unsigned saturate: negative -> 0, above maskFor(w) -> max.
    static ExprPtr satUnsigned64(ExprPtr v, int w) {
        const int64_t mx = static_cast<int64_t>(maskFor(w));
        ExprPtr c = Expr::makeSelect(
            Expr::makeBin(BinOp::Lt, v, imm(0)), imm(0),
            Expr::makeSelect(Expr::makeBin(BinOp::Gt, v, imm(mx)),
                              imm(mx), std::move(v)));
        return maskTo(std::move(c), w);
    }

    // Read the low `nbytes` (1..16) of an operand as an nbytes*8-bit
    // value: xmm register -> low bits; memory -> plain load.
    ExprPtr readSimdLow(const ZydisDecodedOperand& op, int nbytes) const {
        const int bits = nbytes * 8;
        if (isXmmReg(op)) {
            return Expr::makeExtract(regE(xmmId(op.reg.value)), 0, bits);
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
            op.mem.type == ZYDIS_MEMOP_TYPE_MEM &&
            operandWidthBits(op) == bits) {
            ExprPtr a = addrExpr(op);
            if (!a) return nullptr;
            return Expr::makeLoad(std::move(a),
                                  static_cast<uint32_t>(nbytes), false);
        }
        return nullptr;
    }

    // Resolve the two data operands of a packed int op: legacy [dst,
    // src] (dst doubles as src1) or VEX [dst, src1, src2].
    bool simdDataOps(const ZydisDecodedOperand*& d,
                     const ZydisDecodedOperand*& a,
                     const ZydisDecodedOperand*& b) const {
        return simdBinOps(d, a, b);
    }

    // ------------------------------------------------------------------
    // pmin*/pmax* (SSE/SSE4.1) + pavgb/pavgw — lane-wise min/max/avg
    // ------------------------------------------------------------------
    // kind: 0 = unsigned min, 1 = signed min, 2 = unsigned max,
    //       3 = signed max. eb = lane width. pavgb/w are unsigned avg.
    bool liftSimdMinMax(ZydisMnemonic m) {
        int eb = 0;
        int kind = -1;   // -2 = pavg
        switch (m) {
            case ZYDIS_MNEMONIC_PMINUB: case ZYDIS_MNEMONIC_VPMINUB:
                eb = 8; kind = 0; break;
            case ZYDIS_MNEMONIC_PMINUW: case ZYDIS_MNEMONIC_VPMINUW:
                eb = 16; kind = 0; break;
            case ZYDIS_MNEMONIC_PMINUD: case ZYDIS_MNEMONIC_VPMINUD:
                eb = 32; kind = 0; break;
            case ZYDIS_MNEMONIC_PMAXUB: case ZYDIS_MNEMONIC_VPMAXUB:
                eb = 8; kind = 2; break;
            case ZYDIS_MNEMONIC_PMAXUW: case ZYDIS_MNEMONIC_VPMAXUW:
                eb = 16; kind = 2; break;
            case ZYDIS_MNEMONIC_PMAXUD: case ZYDIS_MNEMONIC_VPMAXUD:
                eb = 32; kind = 2; break;
            case ZYDIS_MNEMONIC_PMINSB: case ZYDIS_MNEMONIC_VPMINSB:
                eb = 8; kind = 1; break;
            case ZYDIS_MNEMONIC_PMINSW: case ZYDIS_MNEMONIC_VPMINSW:
                eb = 16; kind = 1; break;
            case ZYDIS_MNEMONIC_PMINSD: case ZYDIS_MNEMONIC_VPMINSD:
                eb = 32; kind = 1; break;
            case ZYDIS_MNEMONIC_PMAXSB: case ZYDIS_MNEMONIC_VPMAXSB:
                eb = 8; kind = 3; break;
            case ZYDIS_MNEMONIC_PMAXSW: case ZYDIS_MNEMONIC_VPMAXSW:
                eb = 16; kind = 3; break;
            case ZYDIS_MNEMONIC_PMAXSD: case ZYDIS_MNEMONIC_VPMAXSD:
                eb = 32; kind = 3; break;
            case ZYDIS_MNEMONIC_PAVGB: case ZYDIS_MNEMONIC_VPAVGB:
                eb = 8; kind = -2; break;
            case ZYDIS_MNEMONIC_PAVGW: case ZYDIS_MNEMONIC_VPAVGW:
                eb = 16; kind = -2; break;
            default:
                return false;
        }
        const ZydisDecodedOperand *d, *a, *b;
        if (!simdDataOps(d, a, b)) return false;
        if (!isVecReg(*d) && !isYmmReg(*d)) return false;
        // MMX has no 32-bit-lane min/max/avg forms.
        if (isMmReg(*d) && eb == 32) return false;
        const int vbits = vecBitsOf(*d);
        ExprPtr va = readVec(*a);
        ExprPtr vb = readVec(*b);
        if (!va || !vb) return false;
        const int lanes = vbits / eb;
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(lanes));
        for (int i = 0; i < lanes; ++i) {
            ExprPtr x = simdLane(va, i, eb);
            ExprPtr y = simdLane(vb, i, eb);
            ExprPtr r;
            if (kind == -2) {
                // unsigned avg: (x + y + 1) >> 1, computed in 64 bits
                // (x,y < 2^eb so the sum+1 fits easily).
                ExprPtr wide = Expr::makeBin(
                    BinOp::Add, zextTo(x, 64), zextTo(y, 64));
                wide = Expr::makeBin(BinOp::Add, std::move(wide), imm(1));
                r = maskTo(Expr::makeBin(BinOp::Shr, std::move(wide),
                                         imm(1)),
                           eb);
            } else {
                ExprPtr cond;
                if (kind == 0 || kind == 2) {
                    // unsigned compare on the raw lane patterns.
                    const BinOp cmp =
                        (kind == 0) ? BinOp::LtU : BinOp::GtU;
                    cond = Expr::makeBin(cmp, x, y);
                } else {
                    // signed compare via 64-bit sign extension.
                    ExprPtr xs = Expr::makeSignExt(x, 64);
                    ExprPtr ys = Expr::makeSignExt(y, 64);
                    cond = Expr::makeBin(
                        (kind == 1) ? BinOp::Lt : BinOp::Gt, xs, ys);
                }
                // min picks x when x<y else y; max picks x when x>y.
                r = Expr::makeSelect(std::move(cond), std::move(x),
                                     std::move(y));
            }
            laneVec.push_back(std::move(r));
        }
        assignVec(*d, simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // pmovsx*/pmovzx* — sign/zero extend packed elements (SSE4.1 + VEX)
    // ------------------------------------------------------------------
    bool liftSimdExtend(ZydisMnemonic m) {
        int srcW = 0, dstW = 0;
        bool sign = false;
        switch (m) {
            case ZYDIS_MNEMONIC_PMOVSXBW: case ZYDIS_MNEMONIC_VPMOVSXBW:
                srcW = 8; dstW = 16; sign = true; break;
            case ZYDIS_MNEMONIC_PMOVSXWD: case ZYDIS_MNEMONIC_VPMOVSXWD:
                srcW = 16; dstW = 32; sign = true; break;
            case ZYDIS_MNEMONIC_PMOVSXDQ: case ZYDIS_MNEMONIC_VPMOVSXDQ:
                srcW = 32; dstW = 64; sign = true; break;
            case ZYDIS_MNEMONIC_PMOVSXBD: case ZYDIS_MNEMONIC_VPMOVSXBD:
                srcW = 8; dstW = 32; sign = true; break;
            case ZYDIS_MNEMONIC_PMOVSXBQ: case ZYDIS_MNEMONIC_VPMOVSXBQ:
                srcW = 8; dstW = 64; sign = true; break;
            case ZYDIS_MNEMONIC_PMOVSXWQ: case ZYDIS_MNEMONIC_VPMOVSXWQ:
                srcW = 16; dstW = 64; sign = true; break;
            case ZYDIS_MNEMONIC_PMOVZXBW: case ZYDIS_MNEMONIC_VPMOVZXBW:
                srcW = 8; dstW = 16; break;
            case ZYDIS_MNEMONIC_PMOVZXWD: case ZYDIS_MNEMONIC_VPMOVZXWD:
                srcW = 16; dstW = 32; break;
            case ZYDIS_MNEMONIC_PMOVZXDQ: case ZYDIS_MNEMONIC_VPMOVZXDQ:
                srcW = 32; dstW = 64; break;
            case ZYDIS_MNEMONIC_PMOVZXBD: case ZYDIS_MNEMONIC_VPMOVZXBD:
                srcW = 8; dstW = 32; break;
            case ZYDIS_MNEMONIC_PMOVZXBQ: case ZYDIS_MNEMONIC_VPMOVZXBQ:
                srcW = 8; dstW = 64; break;
            case ZYDIS_MNEMONIC_PMOVZXWQ: case ZYDIS_MNEMONIC_VPMOVZXWQ:
                srcW = 16; dstW = 64; break;
            default:
                return false;
        }
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (!isXmmReg(d) && !isYmmReg(d)) return false;
        const int vbits = vecBitsOf(d);
        const int lanes = vbits / dstW;
        const int srcBits = lanes * srcW;
        const int srcBytes = srcBits / 8;
        ExprPtr vs = readSimdLow(s, srcBytes);
        if (!vs) return false;
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(lanes));
        for (int i = 0; i < lanes; ++i) {
            ExprPtr x = simdLane(vs, i, srcW);
            laneVec.push_back(sign ? sextTo(x, dstW) : zextTo(x, dstW));
        }
        assignVec(d, simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // packsswb/packssdw/packuswb/packusdw (+ VEX) — saturating pack
    // ------------------------------------------------------------------
    // srcW -> dstW signed/unsigned saturate; each source supplies half
    // the result lanes (low half of each 128-bit operand for the
    // interleaved pack forms — pack* concatenates src1's low lanes then
    // src2's low lanes).
    bool liftSimdPack(ZydisMnemonic m) {
        int srcW = 0, dstW = 0;
        bool sign = false;   // signed saturation target
        switch (m) {
            case ZYDIS_MNEMONIC_PACKSSWB: case ZYDIS_MNEMONIC_VPACKSSWB:
                srcW = 16; dstW = 8; sign = true; break;
            case ZYDIS_MNEMONIC_PACKSSDW: case ZYDIS_MNEMONIC_VPACKSSDW:
                srcW = 32; dstW = 16; sign = true; break;
            case ZYDIS_MNEMONIC_PACKUSWB: case ZYDIS_MNEMONIC_VPACKUSWB:
                srcW = 16; dstW = 8; break;
            case ZYDIS_MNEMONIC_PACKUSDW: case ZYDIS_MNEMONIC_VPACKUSDW:
                srcW = 32; dstW = 16; break;
            default:
                return false;
        }
        const ZydisDecodedOperand *d, *a, *b;
        if (!simdDataOps(d, a, b)) return false;
        if (!isVecReg(*d) && !isYmmReg(*d)) return false;
        // packusdw is SSE4.1-only (no MMX form).
        if (isMmReg(*d) && m == ZYDIS_MNEMONIC_PACKUSDW) return false;
        ExprPtr va = readVec(*a);
        ExprPtr vb = readVec(*b);
        if (!va || !vb) return false;
        const int vbits = vecBitsOf(*d);
        const int laneBits = isMmReg(*d) ? 64 : kSimdBits;
        // Each 128-bit lane of the result packs that lane's srcW
        // elements of src1 then src2 (e.g. packsswb: 8 words + 8 words
        // -> 16 bytes per lane; 4+4 -> 8 for mm).
        const int perSrc = laneBits / srcW;
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(vbits / dstW));
        for (int l = 0; l < vbits / laneBits; ++l) {
            for (int half = 0; half < 2; ++half) {
                const ExprPtr& v = half == 0 ? va : vb;
                for (int i = 0; i < perSrc; ++i) {
                    ExprPtr x = simdLane(v, l * (laneBits / srcW) + i,
                                         srcW);
                    // Source lanes are always SIGNED integers (packusdw
                    // saturates signed dwords into unsigned words).
                    ExprPtr xs = sextTo(x, 64);
                    ExprPtr r = sign ? satSigned64(xs, dstW)
                                     : satUnsigned64(xs, dstW);
                    laneVec.push_back(std::move(r));
                }
            }
        }
        assignVec(*d, simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // pshufb/vpshufb — byte shuffle with high-bit mask zeroing
    // ------------------------------------------------------------------
    bool liftPshufb(ZydisMnemonic m) {
        const bool isVex = (m == ZYDIS_MNEMONIC_VPSHUFB);
        if (m != ZYDIS_MNEMONIC_PSHUFB && !isVex) return false;
        // Legacy [dst, src, (mask=old dst)]; VEX [dst, mask, src].
        if (vis.size() != 2 && vis.size() != 3) return false;
        const ZydisDecodedOperand* dOp = vis[0];
        if (!isXmmReg(*dOp) && !isYmmReg(*dOp)) return false;
        const ZydisDecodedOperand* maskOp;
        const ZydisDecodedOperand* srcOp;
        if (isVex) {
            maskOp = vis[1];
            srcOp = vis[2];
        } else {
            maskOp = vis[0];  // legacy: mask is the old destination
            srcOp = vis[1];
        }
        ExprPtr vm = readVec(*maskOp);
        ExprPtr vs = readVec(*srcOp);
        if (!vm || !vs) return false;
        const int vbits = vecBitsOf(*dOp);
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(vbits / 8));
        // Byte shuffle is per 128-bit lane: dst byte i uses mask byte i
        // and selects within ITS OWN lane's 16 src bytes.
        for (int i = 0; i < vbits / 8; ++i) {
            const int lane = i / 16;
            ExprPtr mb = simdLane(vm, i, 8);
            // idx = mb[3:0]; mask high bit set -> 0. The variable byte
            // select is a 16-way chain of Eq selects (no dynamic
            // Extract in the IR).
            ExprPtr idx = maskTo(Expr::makeBin(BinOp::And, mb, imm(0xF)), 8);
            ExprPtr sel = simdZero(8);
            for (int j = 15; j >= 0; --j) {
                sel = Expr::makeSelect(
                    Expr::makeBin(BinOp::Eq, idx, maskTo(imm(j), 8)),
                    simdLane(vs, lane * 16 + j, 8), std::move(sel));
            }
            ExprPtr r = Expr::makeSelect(
                isZero(Expr::makeExtract(mb, 7, 1)), std::move(sel),
                simdZero(8));
            laneVec.push_back(std::move(r));
        }
        assignVec(*dOp, simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // palignr/vpalignr — byte-granular concat shift
    // ------------------------------------------------------------------
    bool liftPalignr(ZydisMnemonic m) {
        const bool isVex = (m == ZYDIS_MNEMONIC_VPALIGNR);
        if (m != ZYDIS_MNEMONIC_PALIGNR && !isVex) return false;
        // Legacy [dst, src, imm8]; VEX [dst, src1, src2, imm8].
        if (vis.size() != 3 && vis.size() != 4) return false;
        const ZydisDecodedOperand* dOp = vis[0];
        const ZydisDecodedOperand* immOp = vis.back();
        if (immOp->type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        if (!isXmmReg(*dOp) && !isYmmReg(*dOp)) return false;
        const ZydisDecodedOperand* hiOp;
        const ZydisDecodedOperand* loOp;
        if (isVex) {
            hiOp = vis[1];
            loOp = vis[2];
        } else {
            hiOp = vis[0];  // old dst is the HIGH half
            loOp = vis[1];
        }
        ExprPtr vh = readVec(*hiOp);
        ExprPtr vl = readVec(*loOp);
        if (!vh || !vl) return false;
        const int vbits = vecBitsOf(*dOp);
        const uint64_t immB = immOp->imm.value.u & 0xFF;
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(vbits / kSimdBits));
        // Byte-granular concat shift is per 128-bit lane: each lane
        // concatenates its own hi:lo halves.
        for (int l = 0; l < vbits / kSimdBits; ++l) {
            ExprPtr res;
            if (immB >= 32) {
                res = simdZero(kSimdBits);
            } else {
                // concat = hi_lane:lo_lane (256 bits); result = bits
                // [immB*8, immB*8+128) — for immB > 16 the tail reads
                // zeros.
                ExprPtr cat = Expr::makeConcat(
                    Expr::makeExtract(vh, l * kSimdBits, kSimdBits),
                    Expr::makeExtract(vl, l * kSimdBits, kSimdBits));
                const int avail =
                    (32 - static_cast<int>(immB)) * 8;
                const int bitOff = static_cast<int>(immB) * 8;
                if (avail >= kSimdBits) {
                    res = Expr::makeExtract(cat, bitOff, kSimdBits);
                } else {
                    res = Expr::makeZeroExt(
                        Expr::makeExtract(cat, bitOff, avail), kSimdBits);
                }
            }
            laneVec.push_back(std::move(res));
        }
        assignVec(*dOp,
                  laneVec.size() == 1 ? std::move(laneVec[0])
                                      : simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // pcmpistri/vpcmpistri — implicit-length string compare returning an
    // index in ECX. Implemented for BYTE elements with the equal-each
    // aggregation (the glibc strcmp/strncmp/strcasecmp form — imm
    // [3:2]==10b covers 146 of 152 corpus uses); every other mode stays
    // opaque rather than risk a wrong answer.
    //
    // Semantics (Intel SDM 4.1): each byte is valid only below the
    // least-significant null byte (the null itself is invalid).
    // Equal-each compares the diagonal: both-valid positions yield the
    // real compare, both-invalid force true, one-valid force false.
    // Polarity imm[5:4]: 00/10 positive (IntRes2 = IntRes1), 01 negative
    // (complement all), 11 negative-masked (complement only positions
    // where reg/mem — the SECOND operand — is valid). ECX = index of
    // the least-significant (imm[6]==0) or most-significant set bit of
    // IntRes2, or 16 when empty. Flags: CF = IntRes2 nonzero,
    // ZF = any null in src2, SF = any null in src1, OF = IntRes2[0],
    // AF/PF reset.
    // ------------------------------------------------------------------
    // pcmpistri equal-any (agg 00) — multi-statement lowering. The 16x16
    // match matrix encoded as a single expression DAG crashes emission:
    // shared subtrees print with exponential textual duplication
    // (__strcspn_sse42 stack overflow, realbench hard failures). Here
    // every piece is threaded through SSA-versioned scratch pseudos
    // (kLiftTmpBase) so each emitted statement is small and emission
    // prints temp names instead of re-expanding sharing.
    // Scratch layout: +0..15 validB[j], +16..31 validA[i], +32 res2 acc.
    bool liftPcmpistriEqualAny(const ExprPtr& va, const ExprPtr& vb,
                               uint64_t ctrl) {
        const bool negMasked = ((ctrl >> 4) & 0x3) == 0x3;
        const bool negPlain = ((ctrl >> 4) & 0x3) == 0x1;
        // validX[0] = notnull(0); validX[j] = validX[j-1] AND notnull(j)
        // — i.e. no null anywhere in positions 0..j.
        for (int j = 0; j < 16; ++j) {
            ExprPtr bb = Expr::makeExtract(vb, j * 8, 8);
            ExprPtr nn = isZero(Expr::makeBin(BinOp::Eq, std::move(bb),
                                              imm(0)));
            ExprPtr v = j == 0
                ? std::move(nn)
                : logAnd(regE(kLiftTmpBase + static_cast<uint32_t>(j - 1)),
                         std::move(nn));
            assign(kLiftTmpBase + static_cast<uint32_t>(j), std::move(v));
        }
        for (int i = 0; i < 16; ++i) {
            ExprPtr ba = Expr::makeExtract(va, i * 8, 8);
            ExprPtr nn = isZero(Expr::makeBin(BinOp::Eq, std::move(ba),
                                              imm(0)));
            ExprPtr v = i == 0
                ? std::move(nn)
                : logAnd(regE(kLiftTmpBase + 16 +
                              static_cast<uint32_t>(i - 1)),
                         std::move(nn));
            assign(kLiftTmpBase + 16 + static_cast<uint32_t>(i),
                   std::move(v));
        }
        assign(kLiftTmpBase + 32, imm(0));
        for (int i = 0; i < 16; ++i) {
            // bit i = validA[i] AND OR_j(validB[j] AND a[i]==b[j]) —
            // pairs touching an invalid element force false per the
            // Intel equal-any forcing rule.
            ExprPtr anyJ = imm(0);
            for (int j = 0; j < 16; ++j) {
                ExprPtr eq = Expr::makeBin(
                    BinOp::Eq, Expr::makeExtract(va, i * 8, 8),
                    Expr::makeExtract(vb, j * 8, 8));
                anyJ = logOr(std::move(anyJ),
                             logAnd(regE(kLiftTmpBase +
                                         static_cast<uint32_t>(j)),
                                    std::move(eq)));
            }
            ExprPtr bit = logAnd(regE(kLiftTmpBase + 16 +
                                      static_cast<uint32_t>(i)),
                                 std::move(anyJ));
            if (negPlain) {
                bit = isZero(std::move(bit));
            } else if (negMasked) {
                ExprPtr comp = isZero(bit);
                bit = Expr::makeSelect(
                    regE(kLiftTmpBase + static_cast<uint32_t>(i)),
                    std::move(comp), std::move(bit));
            }
            ExprPtr sh = Expr::makeBin(
                BinOp::Shl, Expr::makeZeroExt(std::move(bit), 64), imm(i));
            assign(kLiftTmpBase + 32,
                   Expr::makeBin(BinOp::Or, regE(kLiftTmpBase + 32),
                                 std::move(sh)));
        }
        ExprPtr res2 = regE(kLiftTmpBase + 32);
        // SF/ZF: any null in src1/src2 = NOT valid-all-16.
        assignFlag(kFlagSF, isZero(regE(kLiftTmpBase + 16 + 15)));
        assignFlag(kFlagZF, isZero(regE(kLiftTmpBase + 15)));
        assignFlag(kFlagCF, Expr::makeBin(BinOp::Ne, res2, imm(0)));
        assignFlag(kFlagOF, Expr::makeExtract(res2, 0, 1));
        assignFlag(kFlagPF, imm(0));
        const bool msb = (ctrl >> 6) & 1;
        ExprPtr idx = imm(16);
        if (msb) {
            for (int i = 0; i < 16; ++i) {
                ExprPtr bitI = Expr::makeBin(
                    BinOp::Ne,
                    Expr::makeBin(BinOp::And, res2, imm(1ull << i)),
                    imm(0));
                idx = Expr::makeSelect(std::move(bitI), imm(i),
                                       std::move(idx));
            }
        } else {
            for (int i = 15; i >= 0; --i) {
                ExprPtr bitI = Expr::makeBin(
                    BinOp::Ne,
                    Expr::makeBin(BinOp::And, res2, imm(1ull << i)),
                    imm(0));
                idx = Expr::makeSelect(std::move(bitI), imm(i),
                                       std::move(idx));
            }
        }
        const uint32_t ecxId = gprId(ZYDIS_REGISTER_RCX);
        if (ecxId == 0) return false;
        writeGpr(ecxId, maskTo(std::move(idx), 32), 32);
        return true;
    }

    bool liftPcmpistri(ZydisMnemonic m) {
        if (m != ZYDIS_MNEMONIC_PCMPISTRI &&
            m != ZYDIS_MNEMONIC_VPCMPISTRI) {
            return false;
        }
        if (vis.size() != 3) return false;
        const ZydisDecodedOperand& a = *vis[0];
        const ZydisDecodedOperand& b = *vis[1];
        const ZydisDecodedOperand& immOp = *vis[2];
        if (immOp.type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        const uint64_t ctrl = immOp.imm.value.u & 0xFF;
        if (ctrl & 0x01) return false;          // word elements: opaque
        const int agg = (ctrl >> 2) & 0x3;
        if (agg != 0x2 && agg != 0x0) return false;  // not equal-each/any
        ExprPtr va = readVec(a);
        ExprPtr vb = readVec(b);
        if (!va || !vb) return false;
        if (agg == 0x0) return liftPcmpistriEqualAny(va, vb, ctrl);
        // Per-byte null detection and validity chains: validA[i] means
        // no null anywhere in positions 0..i of src1.
        ExprPtr res2 = imm(0);
        ExprPtr runNullA = imm(0);
        ExprPtr runNullB = imm(0);
        const bool negMasked = ((ctrl >> 4) & 0x3) == 0x3;
        const bool negPlain = ((ctrl >> 4) & 0x3) == 0x1;
        // Validity chains are position-independent — precompute them once
        // (equal-any's inner 16x16 product would otherwise build them 16
        // times over).
        ExprPtr validChA[16], validChB[16];
        for (int i = 0; i < 16; ++i) {
            ExprPtr ba = Expr::makeExtract(va, i * 8, 8);
            ExprPtr bb = Expr::makeExtract(vb, i * 8, 8);
            ExprPtr nulA = Expr::makeBin(BinOp::Eq, std::move(ba), imm(0));
            ExprPtr nulB = Expr::makeBin(BinOp::Eq, std::move(bb), imm(0));
            ExprPtr invalidA = logOr(runNullA, nulA);
            ExprPtr invalidB = logOr(runNullB, nulB);
            validChA[i] = isZero(invalidA);
            validChB[i] = isZero(invalidB);
            runNullA = std::move(invalidA);
            runNullB = std::move(invalidB);
        }
        for (int i = 0; i < 16; ++i) {
            ExprPtr validA = validChA[i];
            ExprPtr validB = validChB[i];
            ExprPtr bit;
            if (agg == 0x0) {
                // Equal-any (strchr/strpbrk idiom): bit i = OR over j of
                // (a[i] == b[j]); pairs touching an invalid element force
                // false, so validA[i] factors out of the row.
                ExprPtr anyJ = imm(0);
                for (int j = 0; j < 16; ++j) {
                    ExprPtr eq = Expr::makeBin(
                        BinOp::Eq, Expr::makeExtract(va, i * 8, 8),
                        Expr::makeExtract(vb, j * 8, 8));
                    anyJ = logOr(std::move(anyJ),
                                 logAnd(validChB[j], std::move(eq)));
                }
                bit = logAnd(validA, std::move(anyJ));
            } else {
                ExprPtr eq = Expr::makeBin(
                    BinOp::Eq, Expr::makeExtract(va, i * 8, 8),
                    Expr::makeExtract(vb, i * 8, 8));
                // Forcing: both valid -> eq; both invalid -> 1; else 0.
                ExprPtr bothV = logAnd(validA, validB);
                ExprPtr noneV = logAnd(isZero(validA), isZero(validB));
                bit = Expr::makeSelect(
                    std::move(bothV), std::move(eq),
                    Expr::makeSelect(std::move(noneV), imm(1), imm(0)));
            }
            // Polarity.
            if (negPlain) {
                bit = isZero(std::move(bit));
            } else if (negMasked) {
                // complement where src2 (reg/mem) valid; else keep.
                ExprPtr comp = isZero(bit);
                bit = Expr::makeSelect(std::move(validB), std::move(comp),
                                       std::move(bit));
            }
            res2 = Expr::makeBin(
                BinOp::Or, std::move(res2),
                Expr::makeBin(BinOp::Shl,
                              Expr::makeZeroExt(std::move(bit), 64),
                              imm(i)));
        }
        // any-null flags: the tail of the running chains covers all 16.
        assignFlag(kFlagSF, std::move(runNullA));
        assignFlag(kFlagZF, std::move(runNullB));
        assignFlag(kFlagCF, Expr::makeBin(BinOp::Ne, res2, imm(0)));
        assignFlag(kFlagOF, Expr::makeExtract(res2, 0, 1));
        // AF is not modeled anywhere in the lifter; PF resets.
        assignFlag(kFlagPF, imm(0));
        // Index scan: least- or most-significant set bit, else 16.
        const bool msb = (ctrl >> 6) & 1;
        ExprPtr idx = imm(16);
        if (msb) {
            for (int i = 0; i < 16; ++i) {
                ExprPtr bitI = Expr::makeBin(
                    BinOp::Ne,
                    Expr::makeBin(BinOp::And, res2, imm(1ull << i)),
                    imm(0));
                idx = Expr::makeSelect(std::move(bitI), imm(i),
                                       std::move(idx));
            }
        } else {
            for (int i = 15; i >= 0; --i) {
                ExprPtr bitI = Expr::makeBin(
                    BinOp::Ne,
                    Expr::makeBin(BinOp::And, res2, imm(1ull << i)),
                    imm(0));
                idx = Expr::makeSelect(std::move(bitI), imm(i),
                                       std::move(idx));
            }
        }
        const uint32_t ecxId = gprId(ZYDIS_REGISTER_RCX);
        if (ecxId == 0) return false;
        writeGpr(ecxId, maskTo(std::move(idx), 32), 32);
        return true;
    }

    // ------------------------------------------------------------------
    // ptest/vptest — ZF = ((a & b) == 0), CF = ((~a & b) == 0)
    // ------------------------------------------------------------------
    bool liftPtest(ZydisMnemonic m) {
        if (m != ZYDIS_MNEMONIC_PTEST && m != ZYDIS_MNEMONIC_VPTEST) {
            return false;
        }
        const ZydisDecodedOperand *d, *a, *b;
        if (!simdDataOps(d, a, b)) return false;
        ExprPtr va = readVec(*a);
        ExprPtr vb = readVec(*b);
        if (!va || !vb) return false;
        ExprPtr both = Expr::makeBin(BinOp::And, va, vb);
        ExprPtr notA = Expr::makeUn(UnOp::BitNot, va);
        ExprPtr cfPart = Expr::makeBin(BinOp::And, std::move(notA), vb);
        assignFlag(kFlagZF, isZero(std::move(both)));
        assignFlag(kFlagCF, isZero(std::move(cfPart)));
        return true;  // no destination write
    }

    // ------------------------------------------------------------------
    // phminposuw/vphminposuw — index of min u16 word in low qword
    // ------------------------------------------------------------------
    bool liftPhminposuw(ZydisMnemonic m) {
        if (m != ZYDIS_MNEMONIC_PHMINPOSUW &&
            m != ZYDIS_MNEMONIC_VPHMINPOSUW) {
            return false;
        }
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (!isXmmReg(d)) return false;
        ExprPtr vs = readSimd128(s);
        if (!vs) return false;
        // PHMINPOSUW looks at the 4 u16 lanes of the LOW qword only;
        // result = index (0..3) of the first minimum, zero-extended
        // into the low word, upper 96+ bits zero. Ties keep the
        // earlier index (strict <).
        ExprPtr idx = imm(0);
        ExprPtr curMin = simdLane(vs, 0, 16);
        for (int i = 1; i < 4; ++i) {
            ExprPtr x = simdLane(vs, i, 16);
            ExprPtr lt = Expr::makeBin(BinOp::LtU, x, curMin);
            idx = Expr::makeSelect(lt, imm(i), std::move(idx));
            curMin = Expr::makeSelect(std::move(lt), x, curMin);
        }
        ExprPtr res = Expr::makeConcat(simdZero(112),
                                       maskTo(std::move(idx), 16));
        assign(xmmId(d.reg.value), std::move(res));
        return true;
    }

    // ------------------------------------------------------------------
    // psadbw/vpsadbw — sum of absolute differences of u8 pairs
    // ------------------------------------------------------------------
    bool liftPsadbw(ZydisMnemonic m) {
        if (m != ZYDIS_MNEMONIC_PSADBW && m != ZYDIS_MNEMONIC_VPSADBW) {
            return false;
        }
        const ZydisDecodedOperand *d, *a, *b;
        if (!simdDataOps(d, a, b)) return false;
        if (!isVecReg(*d) && !isYmmReg(*d)) return false;
        const bool isMm = isMmReg(*d);
        const int vbits = vecBitsOf(*d);
        ExprPtr va = readVec(*a);
        ExprPtr vb = readVec(*b);
        if (!va || !vb) return false;
        // Byte-pair absolute-difference sums, PER 128-bit lane: each
        // lane's bytes 0..7 sum into the lane's low u16, bytes 8..15
        // into bits [79:64] of that lane. For mm the two sums land at
        // bits[15:0] and [63:48].
        const int laneBits = isMm ? 64 : kSimdBits;
        const int halfBytes = laneBits / 16;
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(vbits / laneBits));
        for (int l = 0; l < vbits / laneBits; ++l) {
            const int base = l * (laneBits / 8);
            ExprPtr acc0 = imm(0);
            ExprPtr acc1 = imm(0);
            for (int i = 0; i < halfBytes; ++i) {
                ExprPtr x = zextTo(simdLane(va, base + i, 8), 64);
                ExprPtr y = zextTo(simdLane(vb, base + i, 8), 64);
                ExprPtr gt = Expr::makeBin(BinOp::GtU, x, y);
                ExprPtr diff = Expr::makeSelect(
                    std::move(gt), Expr::makeBin(BinOp::Sub, x, y),
                    Expr::makeBin(BinOp::Sub, y, x));
                acc0 = Expr::makeBin(BinOp::Add, std::move(acc0), diff);
                ExprPtr x2 =
                    zextTo(simdLane(va, base + i + halfBytes, 8), 64);
                ExprPtr y2 =
                    zextTo(simdLane(vb, base + i + halfBytes, 8), 64);
                ExprPtr gt2 = Expr::makeBin(BinOp::GtU, x2, y2);
                ExprPtr diff2 = Expr::makeSelect(
                    std::move(gt2), Expr::makeBin(BinOp::Sub, x2, y2),
                    Expr::makeBin(BinOp::Sub, y2, x2));
                acc1 = Expr::makeBin(BinOp::Add, std::move(acc1), diff2);
            }
            ExprPtr s0 = maskTo(std::move(acc0), 16);
            ExprPtr s1 = maskTo(std::move(acc1), 16);
            if (isMm) {
                // 64-bit lane: s1 at bits[63:48], s0 at bits[15:0].
                ExprPtr hi = Expr::makeConcat(std::move(s1), simdZero(48));
                laneVec.push_back(Expr::makeBin(
                    BinOp::Or, std::move(hi), zextTo(std::move(s0), 64)));
            } else {
                // 128-bit lane: lo64 = [zeros48 | s0],
                // hi64 = [s1 | z48].
                ExprPtr lo64 = Expr::makeConcat(simdZero(48),
                                                 std::move(s0));
                ExprPtr hi64 = Expr::makeConcat(std::move(s1),
                                                 simdZero(48));
                laneVec.push_back(
                    Expr::makeConcat(std::move(hi64), std::move(lo64)));
            }
        }
        assignVec(*d,
                  laneVec.size() == 1 ? std::move(laneVec[0])
                                      : simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // Packed/scalar FP<->FP and int<->FP conversions (SSE/SSE2 + VEX)
    // ------------------------------------------------------------------
    // Scalar merge forms: cvtss2sd/cvtsd2ss (+VEX) — low element is
    // converted, the rest merges like liftSseFpScalar.
    // Packed forms overwrite the whole xmm (upper bits zeroed where
    // the architecture says so).
    bool liftSseCvtPack(ZydisMnemonic m) {
        // ---- scalar ss<->sd ----
        if (m == ZYDIS_MNEMONIC_CVTSS2SD ||
            m == ZYDIS_MNEMONIC_VCVTSS2SD ||
            m == ZYDIS_MNEMONIC_CVTSD2SS ||
            m == ZYDIS_MNEMONIC_VCVTSD2SS) {
            const bool toD =
                (m == ZYDIS_MNEMONIC_CVTSS2SD ||
                 m == ZYDIS_MNEMONIC_VCVTSS2SD);
            if (vis.size() != 2 && vis.size() != 3) return false;
            const bool vex = (vis.size() == 3);
            const ZydisDecodedOperand& d = *vis[0];
            const ZydisDecodedOperand& s2 = *vis.back();
            const ZydisDecodedOperand& s1 = vex ? *vis[1] : d;
            if (!isXmmReg(d)) return false;
            const uint32_t did = xmmId(d.reg.value);
            ExprPtr x = readFpElem(s2, toD ? 32 : 64);
            if (!x) return false;
            ExprPtr lo = Expr::makeUn(toD ? UnOp::FCvtDS : UnOp::FCvtSD,
                                      std::move(x));
            // lo is 64-bit (toD) or 32-bit (!toD).
            ExprPtr merge;
            if (vex) {
                if (!isXmmReg(s1)) return false;
                merge = regE(xmmId(s1.reg.value));
            } else {
                merge = regE(did);
            }
            if (toD) {
                ExprPtr hi = Expr::makeExtract(merge, 64, 64);
                assign(did, Expr::makeConcat(std::move(hi), std::move(lo)));
            } else {
                ExprPtr hi = Expr::makeExtract(merge, 32, 96);
                assign(did, Expr::makeConcat(std::move(hi), std::move(lo)));
            }
            return true;
        }

        // ---- packed ----
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const bool dYmm = isYmmReg(d);
        if (!isXmmReg(d) && !dYmm) return false;
        const uint32_t did = xmmId(d.reg.value);
        const int vbits = dYmm ? 256 : kSimdBits;

        // Helper: read `bits` low bits of src as one expr.
        auto readLow = [&](const ZydisDecodedOperand& op,
                           int bits) -> ExprPtr {
            if (isXmmReg(op)) {
                return Expr::makeExtract(regE(xmmId(op.reg.value)), 0,
                                         bits);
            }
            if (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                op.mem.type == ZYDIS_MEMOP_TYPE_MEM &&
                operandWidthBits(op) == bits) {
                ExprPtr a = addrExpr(op);
                if (!a) return nullptr;
                return Expr::makeLoad(std::move(a),
                                      static_cast<uint32_t>(bits / 8),
                                      false);
            }
            return nullptr;
        };
        // YMM source read for the uniform ps<->dq forms.
        auto readSrc = [&](int bits) -> ExprPtr {
            if (dYmm) return readVec(s);
            return readLow(s, bits);
        };

        switch (m) {
            // i32xN -> f32xN (N = 4 xmm / 8 ymm)
            case ZYDIS_MNEMONIC_CVTDQ2PS:
            case ZYDIS_MNEMONIC_VCVTDQ2PS: {
                ExprPtr vs = readSrc(vbits);
                if (!vs) return false;
                std::vector<ExprPtr> lv;
                for (int i = 0; i < vbits / 32; ++i) {
                    lv.push_back(Expr::makeUn(
                        UnOp::FCvtSW, simdLane(vs, i, 32)));
                }
                if (dYmm) {
                    assignVec(d, simdJoin(std::move(lv)));
                } else {
                    assign(did, simdJoin(std::move(lv)));
                }
                return true;
            }
            // f32xN -> i32xN (rounded / truncating)
            case ZYDIS_MNEMONIC_CVTPS2DQ:
            case ZYDIS_MNEMONIC_VCVTPS2DQ:
            case ZYDIS_MNEMONIC_CVTTPS2DQ:
            case ZYDIS_MNEMONIC_VCVTTPS2DQ: {
                const bool trunc =
                    (m == ZYDIS_MNEMONIC_CVTTPS2DQ ||
                     m == ZYDIS_MNEMONIC_VCVTTPS2DQ);
                ExprPtr vs = readSrc(vbits);
                if (!vs) return false;
                std::vector<ExprPtr> lv;
                for (int i = 0; i < vbits / 32; ++i) {
                    lv.push_back(fpToIntExpr(simdLane(vs, i, 32), 32, 32,
                                             trunc));
                }
                if (dYmm) {
                    assignVec(d, simdJoin(std::move(lv)));
                } else {
                    assign(did, simdJoin(std::move(lv)));
                }
                return true;
            }
            // The pd<->ps/dq forms keep their per-128-lane shapes; the
            // ymm forms apply the same in-lane conversion to each
            // 128-bit lane (only the low quadword of each lane is
            // significant for the widening/narrowing direction).
            case ZYDIS_MNEMONIC_CVTPS2PD:
            case ZYDIS_MNEMONIC_VCVTPS2PD: {
                if (dYmm) {
                    // ymm: low qword of each lane (ps dwords 4l,4l+1)
                    // -> two doubles per lane. Zydis reports the src
                    // as xmm/m128; readVec256 recovers the full ymm.
                    ExprPtr vs = readVec256(s);
                    if (!vs) return false;
                    std::vector<ExprPtr> lv;
                    lv.reserve(4);
                    for (int l = 0; l < 2; ++l) {
                        lv.push_back(Expr::makeUn(
                            UnOp::FCvtDS, simdLane(vs, l * 4, 32)));
                        lv.push_back(Expr::makeUn(
                            UnOp::FCvtDS, simdLane(vs, l * 4 + 1, 32)));
                    }
                    assignVec(d, simdJoin(std::move(lv)));
                    return true;
                }
                ExprPtr vs = readLow(s, 64);
                if (!vs) return false;
                ExprPtr r0 = Expr::makeUn(UnOp::FCvtDS,
                                          simdLane(vs, 0, 32));
                ExprPtr r1 = Expr::makeUn(UnOp::FCvtDS,
                                          simdLane(vs, 1, 32));
                assign(did, Expr::makeConcat(std::move(r1),
                                             std::move(r0)));
                return true;
            }
            // f64x2 (low qword) -> f32x2 in low 64, upper 64 zero
            case ZYDIS_MNEMONIC_CVTPD2PS:
            case ZYDIS_MNEMONIC_VCVTPD2PS: {
                if (dYmm) {
                    // ymm: two doubles per lane -> two singles in the
                    // lane's low qword, the lane's high qword zeroed.
                    ExprPtr vs = readVec256(s);
                    if (!vs) return false;
                    std::vector<ExprPtr> lv;
                    lv.reserve(8);
                    for (int l = 0; l < 2; ++l) {
                        lv.push_back(Expr::makeUn(
                            UnOp::FCvtSD, simdLane(vs, l * 2, 64)));
                        lv.push_back(Expr::makeUn(
                            UnOp::FCvtSD, simdLane(vs, l * 2 + 1, 64)));
                        lv.push_back(simdZero(32));
                        lv.push_back(simdZero(32));
                    }
                    assignVec(d, simdJoin(std::move(lv)));
                    return true;
                }
                // xmm dst: m128 src converts its 2 doubles into the
                // low qword (upper 64 zeroed); a ymm/m256 src (the
                // vcvtpd2ps xmm,ymm form) converts all 4 doubles into
                // the full xmm.
                ExprPtr vs = readVec(s);
                if (!vs) return false;
                const int nq = (vecBitsOf(s) == 256) ? 4 : 2;
                std::vector<ExprPtr> lv;
                lv.reserve(4);
                for (int q = 0; q < nq; ++q) {
                    lv.push_back(Expr::makeUn(
                        UnOp::FCvtSD, simdLane(vs, q, 64)));
                }
                while (lv.size() < 4) lv.push_back(simdZero(32));
                assign(did, simdJoin(std::move(lv)));
                return true;
            }
            // i32x2 (low qword) -> f64x2 (full 128)
            case ZYDIS_MNEMONIC_CVTDQ2PD:
            case ZYDIS_MNEMONIC_VCVTDQ2PD: {
                if (dYmm) {
                    // ymm: low qword of each lane (dq dwords 4l,4l+1)
                    // -> two doubles per lane.
                    ExprPtr vs = readVec256(s);
                    if (!vs) return false;
                    std::vector<ExprPtr> lv;
                    lv.reserve(4);
                    for (int l = 0; l < 2; ++l) {
                        lv.push_back(Expr::makeUn(
                            UnOp::FCvtDW, simdLane(vs, l * 4, 32)));
                        lv.push_back(Expr::makeUn(
                            UnOp::FCvtDW, simdLane(vs, l * 4 + 1, 32)));
                    }
                    assignVec(d, simdJoin(std::move(lv)));
                    return true;
                }
                ExprPtr vs = readLow(s, 64);
                if (!vs) return false;
                ExprPtr r0 = Expr::makeUn(UnOp::FCvtDW,
                                          simdLane(vs, 0, 32));
                ExprPtr r1 = Expr::makeUn(UnOp::FCvtDW,
                                          simdLane(vs, 1, 32));
                assign(did, Expr::makeConcat(std::move(r1),
                                             std::move(r0)));
                return true;
            }
            // f64x2 (low qword) -> i32x2 in low 64, upper 64 zero
            case ZYDIS_MNEMONIC_CVTPD2DQ:
            case ZYDIS_MNEMONIC_VCVTPD2DQ:
            case ZYDIS_MNEMONIC_CVTTPD2DQ:
            case ZYDIS_MNEMONIC_VCVTTPD2DQ: {
                const bool trunc =
                    (m == ZYDIS_MNEMONIC_CVTTPD2DQ ||
                     m == ZYDIS_MNEMONIC_VCVTTPD2DQ);
                if (dYmm) {
                    // ymm: two doubles per lane -> two dwords in the
                    // lane's low qword, high qword zeroed.
                    ExprPtr vs = readVec256(s);
                    if (!vs) return false;
                    std::vector<ExprPtr> lv;
                    lv.reserve(8);
                    for (int l = 0; l < 2; ++l) {
                        lv.push_back(fpToIntExpr(
                            simdLane(vs, l * 2, 64), 64, 32, trunc));
                        lv.push_back(fpToIntExpr(
                            simdLane(vs, l * 2 + 1, 64), 64, 32,
                            trunc));
                        lv.push_back(simdZero(32));
                        lv.push_back(simdZero(32));
                    }
                    assignVec(d, simdJoin(std::move(lv)));
                    return true;
                }
                // xmm dst: m128 src -> 2 dwords + zero upper qword;
                // ymm/m256 src (vcvtpd2dq/vcvttpd2dq xmm,ymm) -> all
                // 4 doubles converted into the full xmm.
                ExprPtr vs = readVec(s);
                if (!vs) return false;
                const int nq = (vecBitsOf(s) == 256) ? 4 : 2;
                std::vector<ExprPtr> lv;
                lv.reserve(4);
                for (int q = 0; q < nq; ++q) {
                    lv.push_back(fpToIntExpr(simdLane(vs, q, 64), 64,
                                             32, trunc));
                }
                while (lv.size() < 4) lv.push_back(simdZero(32));
                assign(did, simdJoin(std::move(lv)));
                return true;
            }
            default:
                return false;
        }
    }

    // ------------------------------------------------------------------
    // pabsb/w/d, psignb/w/d, pmaddwd, pmaddubsw (+ VEX) — SSSE3/SSE4.1
    // ------------------------------------------------------------------
    bool liftSimdMisc(ZydisMnemonic m) {
        int eb = 0;
        int kind = 0;  // 0=pabs, 1=psign, 2=pmaddwd, 3=pmaddubsw
        switch (m) {
            case ZYDIS_MNEMONIC_PABSB: case ZYDIS_MNEMONIC_VPABSB:
                eb = 8; kind = 0; break;
            case ZYDIS_MNEMONIC_PABSW: case ZYDIS_MNEMONIC_VPABSW:
                eb = 16; kind = 0; break;
            case ZYDIS_MNEMONIC_PABSD: case ZYDIS_MNEMONIC_VPABSD:
                eb = 32; kind = 0; break;
            case ZYDIS_MNEMONIC_PSIGNB: case ZYDIS_MNEMONIC_VPSIGNB:
                eb = 8; kind = 1; break;
            case ZYDIS_MNEMONIC_PSIGNW: case ZYDIS_MNEMONIC_VPSIGNW:
                eb = 16; kind = 1; break;
            case ZYDIS_MNEMONIC_PSIGND: case ZYDIS_MNEMONIC_VPSIGND:
                eb = 32; kind = 1; break;
            case ZYDIS_MNEMONIC_PMADDWD: case ZYDIS_MNEMONIC_VPMADDWD:
                eb = 16; kind = 2; break;
            case ZYDIS_MNEMONIC_PMADDUBSW:
            case ZYDIS_MNEMONIC_VPMADDUBSW:
                eb = 16; kind = 3; break;
            default:
                return false;
        }
        // pabs* is UNARY (dst = abs(src)); the others are destructive
        // binary ops where legacy dst doubles as src1.
        const ZydisDecodedOperand* dOp;
        const ZydisDecodedOperand* aOp;
        const ZydisDecodedOperand* bOp = nullptr;
        if (kind == 0) {
            if (vis.size() != 2) return false;
            dOp = vis[0];
            aOp = vis[1];
        } else {
            const ZydisDecodedOperand *d, *a, *b;
            if (!simdDataOps(d, a, b)) return false;
            dOp = d; aOp = a; bOp = b;
        }
        // Only pmaddwd has an MMX (mm) form; pabs*/psign*/pmaddubsw are
        // xmm-only (plus ymm via VEX).
        if ((!isVecReg(*dOp) && !isYmmReg(*dOp)) ||
            (isMmReg(*dOp) && kind != 2)) {
            return false;
        }
        const int vbits = vecBitsOf(*dOp);
        ExprPtr va = readVec(*aOp);
        ExprPtr vb = bOp ? readVec(*bOp) : nullptr;
        if (!va) return false;
        std::vector<ExprPtr> laneVec;
        const int lanes = vbits / eb;
        laneVec.reserve(static_cast<size_t>(lanes));
        if (kind == 0) {
            // |x| per lane: (x ^ (x>>63)) - (x>>63) in signed domain.
            for (int i = 0; i < lanes; ++i) {
                ExprPtr x = simdLane(va, i, eb);
                ExprPtr xs = sextTo(x, 64);
                ExprPtr sign = Expr::makeBin(BinOp::Sar, xs, imm(63));
                ExprPtr r = Expr::makeBin(
                    BinOp::Sub,
                    Expr::makeBin(BinOp::Xor, xs, sign), sign);
                laneVec.push_back(maskTo(std::move(r), eb));
            }
        } else if (kind == 1) {
            // dst = (a < 0) ? -b : (a > 0) ? b : 0  per lane (signed).
            if (!vb) return false;
            for (int i = 0; i < lanes; ++i) {
                ExprPtr sa = sextTo(simdLane(va, i, eb), 64);
                ExprPtr sb = sextTo(simdLane(vb, i, eb), 64);
                ExprPtr neg = Expr::makeUn(UnOp::Neg, sb);
                ExprPtr r = Expr::makeSelect(
                    Expr::makeBin(BinOp::Lt, sa, imm(0)), std::move(neg),
                    Expr::makeSelect(
                        Expr::makeBin(BinOp::Gt, sa, imm(0)), sb,
                        imm(0)));
                laneVec.push_back(maskTo(std::move(r), eb));
            }
        } else if (kind == 2) {
            // pmaddwd: output DWORD lanes; each = a[2i]*b[2i] +
            // a[2i+1]*b[2i+1] over signed 16-bit lanes, wrapping mod
            // 2^32 (no saturation). 4 dwords for xmm, 2 for mm.
            if (!vb) return false;
            laneVec.clear();
            for (int i = 0; i < vbits / 32; ++i) {
                ExprPtr a0 = sextTo(simdLane(va, 2 * i, 16), 64);
                ExprPtr a1 = sextTo(simdLane(va, 2 * i + 1, 16), 64);
                ExprPtr b0 = sextTo(simdLane(vb, 2 * i, 16), 64);
                ExprPtr b1 = sextTo(simdLane(vb, 2 * i + 1, 16), 64);
                ExprPtr sum = Expr::makeBin(
                    BinOp::Add,
                    Expr::makeBin(BinOp::Mul, a0, b0),
                    Expr::makeBin(BinOp::Mul, a1, b1));
                laneVec.push_back(maskTo(std::move(sum), 32));
            }
        } else {
            // pmaddubsw: u8 x s8 pairs -> s16 saturate.
            if (!vb) return false;
            for (int i = 0; i < vbits / 16; ++i) {
                ExprPtr a0 = zextTo(simdLane(va, 2 * i, 8), 64);
                ExprPtr a1 = zextTo(simdLane(va, 2 * i + 1, 8), 64);
                ExprPtr b0 = sextTo(simdLane(vb, 2 * i, 8), 64);
                ExprPtr b1 = sextTo(simdLane(vb, 2 * i + 1, 8), 64);
                ExprPtr sum = Expr::makeBin(
                    BinOp::Add,
                    Expr::makeBin(BinOp::Mul, a0, b0),
                    Expr::makeBin(BinOp::Mul, a1, b1));
                laneVec.push_back(satSigned64(std::move(sum), 16));
            }
        }
        assignVec(*dOp, simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // pand/por/pxor/pandn (+ VEX) — whole-register bitwise logic.
    // Shared by MMX (mm, 64-bit) and SSE/VEX (xmm, 128-bit) forms.
    // pandn computes ~a & b.
    // ------------------------------------------------------------------
    bool liftSimdLogic(ZydisMnemonic m) {
        int bitOp;
        switch (m) {
            case ZYDIS_MNEMONIC_PAND: case ZYDIS_MNEMONIC_VPAND:
                bitOp = 0; break;
            case ZYDIS_MNEMONIC_PANDN: case ZYDIS_MNEMONIC_VPANDN:
                bitOp = 3; break;
            case ZYDIS_MNEMONIC_POR: case ZYDIS_MNEMONIC_VPOR:
                bitOp = 1; break;
            case ZYDIS_MNEMONIC_PXOR: case ZYDIS_MNEMONIC_VPXOR:
                bitOp = 2; break;
            default:
                return false;
        }
        const ZydisDecodedOperand *d, *a, *b;
        if (!simdBinOps(d, a, b)) return false;
        if (!isVecReg(*d) && !isYmmReg(*d)) return false;
        ExprPtr va = readVec(*a);
        ExprPtr vb = readVec(*b);
        if (!va || !vb) return false;
        ExprPtr res;
        switch (bitOp) {
            case 0:
                res = Expr::makeBin(BinOp::And, va, vb);
                break;
            case 1:
                res = Expr::makeBin(BinOp::Or, va, vb);
                break;
            case 2:
                res = Expr::makeBin(BinOp::Xor, va, vb);
                break;
            default:
                res = Expr::makeBin(
                    BinOp::And, Expr::makeUn(UnOp::BitNot, va), vb);
                break;
        }
        assignVec(*d, std::move(res));
        return true;
    }

    // ------------------------------------------------------------------
    // pmullw/pmulhw/pmulhuw/pmuludq (+ VEX) — MMX + SSE2 multiplies.
    // kind: 0 = pmullw (low 16 of s16*s16), 1 = pmulhw (high 16 signed),
    //       2 = pmulhuw (high 16 unsigned), 3 = pmuludq (odd dwords of
    //       each qword lane -> 64-bit unsigned products).
    // ------------------------------------------------------------------
    bool liftMmxMul(ZydisMnemonic m) {
        int kind;
        switch (m) {
            case ZYDIS_MNEMONIC_PMULLW: case ZYDIS_MNEMONIC_VPMULLW:
                kind = 0; break;
            case ZYDIS_MNEMONIC_PMULHW: case ZYDIS_MNEMONIC_VPMULHW:
                kind = 1; break;
            case ZYDIS_MNEMONIC_PMULHUW: case ZYDIS_MNEMONIC_VPMULHUW:
                kind = 2; break;
            case ZYDIS_MNEMONIC_PMULUDQ: case ZYDIS_MNEMONIC_VPMULUDQ:
                kind = 3; break;
            case ZYDIS_MNEMONIC_PMULHRSW:
            case ZYDIS_MNEMONIC_VPMULHRSW:
                kind = 4; break;
            default:
                return false;
        }
        const ZydisDecodedOperand *d, *a, *b;
        if (!simdBinOps(d, a, b)) return false;
        if (!isVecReg(*d) && !isYmmReg(*d)) return false;
        const int vbits = vecBitsOf(*d);
        ExprPtr va = readVec(*a);
        ExprPtr vb = readVec(*b);
        if (!va || !vb) return false;
        std::vector<ExprPtr> laneVec;
        if (kind == 3) {
            // pmuludq: per qword lane j, multiply the ODD dwords
            // (indices 2j+1) of a and b -> full 64-bit product.
            const int qlanes = vbits / 64;
            laneVec.reserve(static_cast<size_t>(qlanes));
            for (int j = 0; j < qlanes; ++j) {
                ExprPtr x = Expr::makeZeroExt(simdLane(va, 2 * j + 1, 32),
                                              64);
                ExprPtr y = Expr::makeZeroExt(simdLane(vb, 2 * j + 1, 32),
                                              64);
                laneVec.push_back(Expr::makeBin(BinOp::Mul, x, y));
            }
        } else {
            const int lanes = vbits / 16;
            laneVec.reserve(static_cast<size_t>(lanes));
            for (int i = 0; i < lanes; ++i) {
                ExprPtr x = simdLane(va, i, 16);
                ExprPtr y = simdLane(vb, i, 16);
                ExprPtr r;
                if (kind == 0) {
                    // low 16 of the signed product (sign of operands
                    // is irrelevant for the low word).
                    ExprPtr p = Expr::makeBin(
                        BinOp::Mul, Expr::makeSignExt(x, 64),
                        Expr::makeSignExt(y, 64));
                    r = maskTo(std::move(p), 16);
                } else if (kind == 4) {
                    // pmulhrsw: ((a*b) >> 14 + 1) >> 1 saturated to
                    // s16, computed in the 64-bit signed domain (the
                    // 32-bit product fits exactly).
                    ExprPtr p = Expr::makeBin(
                        BinOp::Mul, Expr::makeSignExt(x, 64),
                        Expr::makeSignExt(y, 64));
                    ExprPtr t = Expr::makeBin(
                        BinOp::Sar, std::move(p), imm(14));
                    t = Expr::makeBin(BinOp::Add, std::move(t), imm(1));
                    t = Expr::makeBin(BinOp::Sar, std::move(t), imm(1));
                    r = satSigned64(std::move(t), 16);
                } else {
                    // bits [31:16] of the (un)signed 32-bit product.
                    ExprPtr p = Expr::makeBin(
                        BinOp::Mul,
                        kind == 1 ? Expr::makeSignExt(x, 64)
                                  : Expr::makeZeroExt(x, 64),
                        kind == 1 ? Expr::makeSignExt(y, 64)
                                  : Expr::makeZeroExt(y, 64));
                    r = Expr::makeExtract(std::move(p), 16, 16);
                }
                laneVec.push_back(std::move(r));
            }
        }
        assignVec(*d, simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // pshufw mm, mm/m64, imm8 — 32-bit lane shuffle within each qword.
    // Each 2-bit field selects one of the four dwords of its qword.
    // ------------------------------------------------------------------
    bool liftPshufw() {
        // pshufw mm, mm/m64, imm8 — vis = {dst, src, imm8}.
        if (vis.size() != 3) return false;
        const ZydisDecodedOperand* d = vis[0];
        const ZydisDecodedOperand* a = vis[1];
        const ZydisDecodedOperand* immOp = vis[2];
        if (!isMmReg(*d)) return false;
        // src is mm reg or m64 memory — never xmm.
        if (isXmmReg(*a)) return false;
        if (!isMmReg(*a) &&
            !(a->type == ZYDIS_OPERAND_TYPE_MEMORY &&
              operandWidthBits(*a) == 64)) {
            return false;
        }
        if (immOp->type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        ExprPtr va = readVec(*a);
        if (!va) return false;
        const uint64_t imm = immOp->imm.value.u & 0xFF;
        // mm is a single qword: imm8's four 2-bit fields each select one
        // of the four source dwords for the destination dword at the same
        // position.
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(4);
        for (int i = 0; i < 4; ++i) {
            int sel = static_cast<int>((imm >> (2 * i)) & 3);
            laneVec.push_back(simdLane(va, sel, 32));
        }
        assignVec(*d, simdJoin(std::move(laneVec)));
        return true;
    }

    // ------------------------------------------------------------------
    // AVX2 residual set — lane-wise on the Concat/hi-pseudo model
    // ------------------------------------------------------------------

    // 128-bit zero lane for Concat assembly (uniform lane width —
    // imm(0) alone would carry a 32-bit `bits` tag).
    static ExprPtr simdZero128() {
        return simdJoin({simdZero(32), simdZero(32),
                         simdZero(32), simdZero(32)}, 32);
    }

    // Mux `elems` (element 0 first, count = 1<<nbits) by the low `nbits`
    // bits of `idx` via a pairwise Select tree. Only the low `nbits`
    // bits of each index element are significant (matches the
    // modulo-lane-count index semantics of the permute ops).
    static ExprPtr muxByIndex(const ExprPtr& idx, int nbits,
                              std::vector<ExprPtr> elems) {
        for (int bit = 0; bit < nbits && elems.size() > 1; ++bit) {
            std::vector<ExprPtr> next;
            next.reserve(elems.size() / 2);
            for (size_t i = 0; i + 1 < elems.size(); i += 2) {
                next.push_back(Expr::makeSelect(
                    Expr::makeExtract(idx, bit, 1),
                    std::move(elems[i + 1]), std::move(elems[i])));
            }
            elems = std::move(next);
        }
        return elems.empty() ? imm(0) : std::move(elems[0]);
    }

    // VPERM2I128/VPERM2F128 (ymm 128-bit lane permute), VINSERTI128,
    // VEXTRACTI128 — all VEX.256-only.
    bool liftSimdLane128(ZydisMnemonic m) {
        switch (m) {
            case ZYDIS_MNEMONIC_VPERM2I128:
            case ZYDIS_MNEMONIC_VPERM2F128: {
                // vis = [dst, src1, src2, imm8]. imm8[1:0] selects the
                // low 128 result bits, imm8[5:4] the high; each 2-bit
                // field picks one of {a.lo, a.hi, b.lo, b.hi} and
                // imm8[3]/imm8[7] force the half to zero.
                if (vis.size() != 4) return false;
                const ZydisDecodedOperand& d = *vis[0];
                const ZydisDecodedOperand& a = *vis[1];
                const ZydisDecodedOperand& b = *vis[2];
                const ZydisDecodedOperand& immOp = *vis[3];
                if (!isYmmReg(d) ||
                    immOp.type != ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    return false;
                }
                ExprPtr va = readVec(a);
                ExprPtr vb = readVec(b);
                if (!va || !vb) return false;
                const uint64_t imm8 = immOp.imm.value.u & 0xFF;
                auto half = [&](int which) -> ExprPtr {
                    const int sel =
                        static_cast<int>((imm8 >> (which * 4)) & 3);
                    if ((imm8 >> (which * 4 + 3)) & 1) {
                        return simdZero128();
                    }
                    const ExprPtr& src = (sel < 2) ? va : vb;
                    return Expr::makeExtract(src, (sel & 1) * kSimdBits,
                                             kSimdBits);
                };
                ExprPtr lo = half(0);
                ExprPtr hi = half(1);
                assignVec(d, Expr::makeConcat(std::move(hi),
                                              std::move(lo)));
                return true;
            }
            case ZYDIS_MNEMONIC_VINSERTI128:
            case ZYDIS_MNEMONIC_VINSERTF128: {
                // vis = [dst, src1(base ymm), src2(xmm/m128), imm8].
                // imm8[0] selects which 128-bit lane of the base is
                // replaced by src2.
                if (vis.size() != 4) return false;
                const ZydisDecodedOperand& d = *vis[0];
                const ZydisDecodedOperand& base = *vis[1];
                const ZydisDecodedOperand& s2 = *vis[2];
                const ZydisDecodedOperand& immOp = *vis[3];
                if (!isYmmReg(d) ||
                    immOp.type != ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    return false;
                }
                ExprPtr vb = readVec(base);
                ExprPtr vs = readSimd128(s2);
                if (!vb || !vs) return false;
                const int lane =
                    static_cast<int>(immOp.imm.value.u & 1);
                ExprPtr lo = (lane == 0)
                                 ? vs
                                 : Expr::makeExtract(vb, 0, kSimdBits);
                ExprPtr hi = (lane == 1)
                                 ? vs
                                 : Expr::makeExtract(vb, kSimdBits,
                                                     kSimdBits);
                assignVec(d, Expr::makeConcat(std::move(hi),
                                              std::move(lo)));
                return true;
            }
            case ZYDIS_MNEMONIC_VEXTRACTI128:
            case ZYDIS_MNEMONIC_VEXTRACTF128: {
                // vis = [dst(xmm/m128), src(ymm), imm8]. imm8[0]
                // selects the 128-bit lane.
                if (vis.size() != 3) return false;
                const ZydisDecodedOperand& d = *vis[0];
                const ZydisDecodedOperand& s = *vis[1];
                const ZydisDecodedOperand& immOp = *vis[2];
                if (!isYmmReg(s) ||
                    immOp.type != ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    return false;
                }
                ExprPtr vs = readVec(s);
                if (!vs) return false;
                const int lane =
                    static_cast<int>(immOp.imm.value.u & 1);
                ExprPtr val = Expr::makeExtract(std::move(vs),
                                                lane * kSimdBits,
                                                kSimdBits);
                return writeXmm128(d, std::move(val));
            }
            default:
                return false;
        }
    }

    // AVX2 gathers: VPGATHERDD/DQ/QD/QQ and VGATHERDPS/DPD/QPS/QPD
    // (VEX.128 and VEX.256 forms). vis = [dst xmm/ymm, VSIB mem,
    // mask xmm/ymm]. The VSIB index register (mem.mem.index) is a
    // vector register holding one index element per lane; mem.size is
    // the gathered element size in bits (32 or 64). The first letter
    // of the mnemonic suffix is the INDEX width: D* gathers use
    // dword (32-bit, sign-extended) indices, Q* gathers use qword
    // (64-bit) indices. The mask operand's per-element MSB is the
    // writemask: masked-off lanes keep the old destination value.
    //
    // The IR has no predicated/masked load, so each lane is modeled
    // as   Select(maskMSB_i, Load(base + sext(idx_i)*scale + disp),
    //             oldLane_i)
    // and the lanes are re-concatenated into the destination. Two
    // documented approximations: (a) the Load node is present for
    // every lane including masked-off ones — the IR cannot express
    // "load only when masked", so a masked-off lane still carries a
    // (dead under the Select) memory reference; (b) gather fault
    // suppression is not modeled. Scatter has no VEX encoding at all
    // (VPSCATTER*/VSCATTER* are AVX-512 EVEX-only and rejected up
    // front), and the VGATHERPF*/VSCATTERPF* prefetch hints stay
    // opaque, so gathers are the only gather/scatter class to lift.
    bool liftGather(ZydisMnemonic m) {
        if (vis.size() != 3) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& mem = *vis[1];
        const ZydisDecodedOperand& maskOp = *vis[2];
        if (mem.type != ZYDIS_OPERAND_TYPE_MEMORY ||
            mem.mem.type != ZYDIS_MEMOP_TYPE_VSIB) {
            return false;
        }
        if (!isXmmReg(d) && !isYmmReg(d)) return false;
        if (!isXmmReg(maskOp) && !isYmmReg(maskOp)) return false;

        // Gathered element size = mem operand size (bits): 32
        // (dword/single) or 64 (qword/double).
        const int elemBits = operandWidthBits(mem);
        if (elemBits != 32 && elemBits != 64) return false;
        const uint32_t elemBytes = static_cast<uint32_t>(elemBits / 8);

        // Index element width: Q* mnemonics carry qword indices,
        // everything else dword indices.
        const bool idx64 =
            (m == ZYDIS_MNEMONIC_VPGATHERQD ||
             m == ZYDIS_MNEMONIC_VPGATHERQQ ||
             m == ZYDIS_MNEMONIC_VGATHERQPS ||
             m == ZYDIS_MNEMONIC_VGATHERQPD);
        const int idxBits = idx64 ? 64 : 32;

        // Lane count from the architectural destination width
        // (operandWidthBits yields 64 for the xmm-container QPS
        // forms, 128/256 otherwise).
        const int dstBits = operandWidthBits(d);
        if (dstBits <= 0 || dstBits % elemBits != 0) return false;
        const int lanes = dstBits / elemBits;
        if (lanes < 2 || lanes > 8 || lanes * idxBits > 256) return false;

        // VSIB index vector: xmm or ymm register (never memory).
        const ZydisRegister idxReg = mem.mem.index;
        ExprPtr idxV;
        if (ymmIndex(idxReg) >= 0) {
            const int n = ymmIndex(idxReg);
            idxV = Expr::makeConcat(
                regE(kYmmHiBase + n),
                regE(xmmId(static_cast<ZydisRegister>(
                    ZYDIS_REGISTER_XMM0 + n))));
        } else if (xmmId(idxReg) != 0) {
            idxV = regE(xmmId(idxReg));
        } else {
            return false;
        }

        ExprPtr dstOld = readVec(d);
        ExprPtr maskV = readVec(maskOp);
        if (!dstOld || !maskV) return false;

        // Shared address base: GPR (or RIP-relative pc+length).
        ExprPtr baseAddr;
        bool haveBase = false;
        const ZydisRegister base = mem.mem.base;
        if (base == ZYDIS_REGISTER_RIP || base == ZYDIS_REGISTER_EIP) {
            baseAddr = imm(static_cast<int64_t>(pc + insn.length));
            haveBase = true;
        } else if (base != ZYDIS_REGISTER_NONE) {
            const uint32_t id = gprId(base);
            if (id == 0) return false;
            baseAddr = regE(id);
            haveBase = true;
        }
        const int64_t disp = mem.mem.disp.has_displacement
                                 ? mem.mem.disp.value
                                 : 0;
        const uint32_t scale = mem.mem.scale == 0 ? 1 : mem.mem.scale;

        // Rebuild the destination lane-by-lane, high lane first so
        // Concat(hi, lo) nesting yields the natural bit order.
        ExprPtr acc;
        for (int i = lanes - 1; i >= 0; --i) {
            // Index element i, sign-extended to 64 bits for dword
            // indices (VSIB indices are signed offsets).
            ExprPtr idxLane =
                Expr::makeExtract(idxV, i * idxBits, idxBits);
            if (idxBits == 32)
                idxLane = Expr::makeSignExt(std::move(idxLane), 64);
            if (scale != 1)
                idxLane = Expr::makeBin(BinOp::Mul, imm(scale),
                                        std::move(idxLane));
            ExprPtr a = haveBase
                            ? Expr::makeBin(BinOp::Add, baseAddr,
                                            std::move(idxLane))
                            : std::move(idxLane);
            if (disp != 0 || !haveBase) {
                a = Expr::makeBin(BinOp::Add, std::move(a), imm(disp));
            }
            ExprPtr load =
                Expr::makeLoad(std::move(a), elemBytes, false);
            // Writemask = MSB of mask element i.
            ExprPtr mbit = Expr::makeExtract(
                maskV, i * elemBits + elemBits - 1, 1);
            ExprPtr oldLane =
                Expr::makeExtract(dstOld, i * elemBits, elemBits);
            ExprPtr lane = Expr::makeSelect(std::move(mbit),
                                            std::move(load),
                                            std::move(oldLane));
            acc = (i == lanes - 1)
                      ? std::move(lane)
                      : Expr::makeConcat(std::move(acc), std::move(lane));
        }

        // The gathered field is dstBits wide; when the architectural
        // container is wider (the xmm forms of the QD/QPS gathers,
        // where qword indices feed narrower data) the upper bits are
        // architecturally ZEROED, not preserved.
        const int containerBits = isYmmReg(d) ? 256 : kSimdBits;
        ExprPtr result = std::move(acc);
        if (containerBits > dstBits)
            result = Expr::makeZeroExt(std::move(result), containerBits);
        assignVec(d, std::move(result));

        // Mask writeback: the writemask operand is read-write — every
        // gathered element's mask bit (the element MSB) is cleared.
        // Mask bits that were already 0 stay 0, so the gathered field
        // ends with all element MSBs zero; the rest of each mask
        // element is preserved. Bits above the gathered field follow
        // the same zeroing rule as the destination.
        ExprPtr mMask;  // constant: 1 at each gathered element's MSB
        for (int chunk = dstBits / 64 - 1; chunk >= 0; --chunk) {
            uint64_t v = 0;
            for (int i = 0; i < lanes; ++i) {
                const int b = i * elemBits + elemBits - 1;
                if (b >= chunk * 64 && b < chunk * 64 + 64)
                    v |= uint64_t{1} << (b - chunk * 64);
            }
            ExprPtr part = imm(static_cast<int64_t>(v));
            mMask = mMask ? Expr::makeConcat(std::move(mMask),
                                             std::move(part))
                          : std::move(part);
        }
        ExprPtr maskField =
            (dstBits == containerBits)
                ? maskV
                : Expr::makeExtract(maskV, 0, dstBits);
        ExprPtr cleared = Expr::makeBin(
            BinOp::And, std::move(maskField),
            Expr::makeUn(UnOp::BitNot, std::move(mMask)));
        ExprPtr maskNew = cleared;
        if (containerBits > dstBits)
            maskNew = Expr::makeZeroExt(std::move(maskNew),
                                        containerBits);
        assignVec(maskOp, std::move(maskNew));
        return true;
    }

    // VPERMD/VPERMPS (AVX2 index-vector permutes, ymm-only, global
    // across the whole 256-bit register) and VPERMPD/VPERMQ (ymm-only
    // imm8 forms; their vector-index forms are EVEX-only and rejected
    // up front).
    bool liftSimdPermute(ZydisMnemonic m) {
        int eb = 0;
        bool immForm = false;
        switch (m) {
            case ZYDIS_MNEMONIC_VPERMD:
            case ZYDIS_MNEMONIC_VPERMPS:
                eb = 32;
                break;
            case ZYDIS_MNEMONIC_VPERMPD:
            case ZYDIS_MNEMONIC_VPERMQ:
                eb = 64;
                immForm = true;
                break;
            default:
                return false;
        }
        if (vis.size() != 3) return false;
        const ZydisDecodedOperand& d = *vis[0];
        if (!isYmmReg(d)) return false;   // all forms are VEX.256-only
        const int lanes = 256 / eb;
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(lanes));
        if (immForm) {
            // vis = [dst, src, imm8]: dst elem j = src elem
            // imm8[2j+1:2j] over the whole register (crosses lanes).
            const ZydisDecodedOperand& s = *vis[1];
            const ZydisDecodedOperand& immOp = *vis[2];
            if (immOp.type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
                vecBitsOf(s) != 256) {
                return false;
            }
            ExprPtr vs = readVec(s);
            if (!vs) return false;
            const uint64_t imm8 = immOp.imm.value.u & 0xFF;
            for (int j = 0; j < lanes; ++j) {
                laneVec.push_back(simdLane(
                    vs, static_cast<int>((imm8 >> (2 * j)) & 3), eb));
            }
        } else {
            // vis = [dst, idx, src]: dst elem i = src elem
            // (idx elem i & (lanes-1)) over the whole register.
            const ZydisDecodedOperand& idxOp = *vis[1];
            const ZydisDecodedOperand& s = *vis[2];
            if (vecBitsOf(idxOp) != 256 || vecBitsOf(s) != 256) {
                return false;
            }
            ExprPtr vi = readVec(idxOp);
            ExprPtr vs = readVec(s);
            if (!vi || !vs) return false;
            const int nbits = (lanes == 8) ? 3 : 2;
            for (int i = 0; i < lanes; ++i) {
                ExprPtr idxE = simdLane(vi, i, eb);
                std::vector<ExprPtr> cands;
                cands.reserve(static_cast<size_t>(lanes));
                for (int j = 0; j < lanes; ++j) {
                    cands.push_back(simdLane(vs, j, eb));
                }
                laneVec.push_back(muxByIndex(idxE, nbits,
                                             std::move(cands)));
            }
        }
        assignVec(d, simdJoin(std::move(laneVec)));
        return true;
    }

    // VPERMILPS/VPERMILPD — in-lane element permutes, xmm and ymm.
    // Two forms sharing vis.size()==3:
    //   imm form: [dst, src, imm8]   (vis[2] is an immediate)
    //   reg form: [dst, src1, src2]  (src2 supplies per-element indices)
    bool liftSimdPermil(ZydisMnemonic m) {
        const bool isPd = (m == ZYDIS_MNEMONIC_VPERMILPD);
        if (!isPd && m != ZYDIS_MNEMONIC_VPERMILPS) return false;
        const int eb = isPd ? 64 : 32;
        const int perLane = kSimdBits / eb;   // elements per 128-bit lane
        const int nbits = (perLane == 2) ? 1 : 2;
        if (vis.size() != 3) return false;
        const ZydisDecodedOperand& d = *vis[0];
        if (!isXmmReg(d) && !isYmmReg(d)) return false;
        const int vbits = vecBitsOf(d);
        const int total = vbits / eb;
        const bool immForm =
            (vis[2]->type == ZYDIS_OPERAND_TYPE_IMMEDIATE);
        ExprPtr vs;
        ExprPtr vi;
        uint64_t imm8 = 0;
        if (immForm) {
            imm8 = vis[2]->imm.value.u & 0xFF;
            if (vecBitsOf(*vis[1]) != vbits) return false;
            vs = readVec(*vis[1]);
            if (!vs) return false;
        } else {
            vs = readVec(*vis[1]);
            vi = readVec(*vis[2]);
            if (!vs || !vi || vecBitsOf(*vis[2]) != vbits) return false;
        }
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(total));
        for (int i = 0; i < total; ++i) {
            const int lane = i / perLane;
            const int k = i % perLane;
            if (immForm) {
                // ps: every lane reuses imm8[2k+1:2k] (same imm8 for all
                // lanes). pd: imm8[i] picks within the element's lane
                // (global element index).
                const int sel = isPd ? static_cast<int>((imm8 >> i) & 1)
                                     : static_cast<int>((imm8 >> (2 * k)) & 3);
                laneVec.push_back(
                    simdLane(vs, lane * perLane + sel, eb));
            } else {
                // Index element i (same lane structure as the data)
                // supplies the in-lane select for dst element i.
                ExprPtr idxE = simdLane(vi, i, eb);
                std::vector<ExprPtr> cands;
                cands.reserve(static_cast<size_t>(perLane));
                for (int s = 0; s < perLane; ++s) {
                    cands.push_back(
                        simdLane(vs, lane * perLane + s, eb));
                }
                laneVec.push_back(muxByIndex(idxE, nbits,
                                             std::move(cands)));
            }
        }
        assignVec(d, simdJoin(std::move(laneVec)));
        return true;
    }

    // PHADDW/PHADDD/PHADDSW, PHSUBW/PHSUBD/PHSUBSW (+ VEX forms) —
    // SSSE3 horizontal add/sub. Per 128-bit lane (mm = one 64-bit
    // chunk): dst = pairwise sums/differences of src1's elements
    // followed by src2's. phaddsw/phsubsw saturate to s16.
    bool liftSimdHoriz(ZydisMnemonic m) {
        int eb = 0;
        bool isSub = false;
        bool sat = false;
        switch (m) {
            case ZYDIS_MNEMONIC_PHADDW:
            case ZYDIS_MNEMONIC_VPHADDW:
                eb = 16; break;
            case ZYDIS_MNEMONIC_PHADDD:
            case ZYDIS_MNEMONIC_VPHADDD:
                eb = 32; break;
            case ZYDIS_MNEMONIC_PHADDSW:
            case ZYDIS_MNEMONIC_VPHADDSW:
                eb = 16; sat = true; break;
            case ZYDIS_MNEMONIC_PHSUBW:
            case ZYDIS_MNEMONIC_VPHSUBW:
                eb = 16; isSub = true; break;
            case ZYDIS_MNEMONIC_PHSUBD:
            case ZYDIS_MNEMONIC_VPHSUBD:
                eb = 32; isSub = true; break;
            case ZYDIS_MNEMONIC_PHSUBSW:
            case ZYDIS_MNEMONIC_VPHSUBSW:
                eb = 16; isSub = true; sat = true; break;
            default:
                return false;
        }
        const ZydisDecodedOperand *d, *a, *b;
        if (!simdDataOps(d, a, b)) return false;
        // mm forms exist for the legacy encodings; VEX has no mm form.
        if (!isVecReg(*d) && !isYmmReg(*d)) return false;
        const int vbits = vecBitsOf(*d);
        if (vbits != 64 && vbits != kSimdBits && vbits != 256) {
            return false;
        }
        ExprPtr va = readVec(*a);
        ExprPtr vb = readVec(*b);
        if (!va || !vb) return false;
        const int chunkBits = isMmReg(*d) ? 64 : kSimdBits;
        const int chunkElems = chunkBits / eb;
        const int chunks = vbits / chunkBits;
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(chunks * chunkElems));
        for (int c = 0; c < chunks; ++c) {
            const int base = c * chunkElems;
            for (int half = 0; half < 2; ++half) {
                const ExprPtr& src = half ? vb : va;
                for (int j = 0; j < chunkElems / 2; ++j) {
                    ExprPtr x = simdLane(src, base + 2 * j, eb);
                    ExprPtr y = simdLane(src, base + 2 * j + 1, eb);
                    ExprPtr r;
                    if (sat) {
                        ExprPtr xs = sextTo(x, 64);
                        ExprPtr ys = sextTo(y, 64);
                        ExprPtr t = isSub
                                        ? Expr::makeBin(BinOp::Sub,
                                                        std::move(xs),
                                                        std::move(ys))
                                        : Expr::makeBin(BinOp::Add,
                                                        std::move(xs),
                                                        std::move(ys));
                        r = satSigned64(std::move(t), 16);
                    } else {
                        r = maskTo(
                            isSub ? Expr::makeBin(BinOp::Sub, x, y)
                                  : Expr::makeBin(BinOp::Add, x, y),
                            eb);
                    }
                    laneVec.push_back(std::move(r));
                }
            }
        }
        assignVec(*d, simdJoin(std::move(laneVec)));
        return true;
    }

    // movmskps/movmskpd (+ VEX forms) — bit i of the GPR result is the
    // sign bit (element msb) of packed element i. xmm: 4 ps / 2 pd
    // bits; ymm: 8 ps / 4 pd bits. Memory sources allowed for the
    // legacy forms.
    bool liftMovmsk(ZydisMnemonic m) {
        const bool isPd = (m == ZYDIS_MNEMONIC_MOVMSKPD ||
                           m == ZYDIS_MNEMONIC_VMOVMSKPD);
        const bool isPs = (m == ZYDIS_MNEMONIC_MOVMSKPS ||
                           m == ZYDIS_MNEMONIC_VMOVMSKPS);
        if (!isPd && !isPs) return false;
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        int vbits = 0;
        if (isYmmReg(s)) {
            vbits = 256;
        } else if (isXmmReg(s)) {
            vbits = kSimdBits;
        } else if (s.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                   s.mem.type == ZYDIS_MEMOP_TYPE_MEM) {
            const int w = operandWidthBits(s);
            if (w == kSimdBits || w == 256) vbits = w;
        }
        if (vbits == 0 || d.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            isHighByteReg(d.reg.value)) {
            return false;
        }
        const uint32_t id = gprId(d.reg.value);
        if (id == 0) return false;
        const int dw = widthOf(d);
        if (dw != 32 && dw != 64) return false;
        const int eb = isPd ? 64 : 32;
        const int n = vbits / eb;
        ExprPtr v = readVec(s);
        if (!v) return false;
        ExprPtr acc = imm(0);
        for (int i = 0; i < n; ++i) {
            ExprPtr bit = Expr::makeExtract(v, i * eb + eb - 1, 1);
            acc = Expr::makeBin(
                BinOp::Or, std::move(acc),
                Expr::makeBin(BinOp::Shl,
                              Expr::makeZeroExt(bit, 64), imm(i)));
        }
        writeGpr(id, maskTo(std::move(acc), 32), dw);
        return true;
    }

    // ------------------------------------------------------------------
    // AVX-512 / EVEX
    // ------------------------------------------------------------------
    // zmmN state = four 128-bit chunks: the low chunk id
    // (xmmChunkId — architectural 0x4000+N for N<16, kXmmExtBase for
    // N>=16), kYmmHiBase+N (bits [255:128]), kZmmHi2Base+N (bits
    // [383:256]) and kZmmHi3Base+N (bits [511:384]) — see
    // x64_common.hpp. k0..k7 writemask registers are 64-bit pseudos
    // kMaskBase+0..7. All 32 lanes (xmm/ymm/zmm 0..31) are modeled.
    // Masked STORES are lifted through Stmt::mask (per-lane predicate,
    // see liftEvexMove) and scatters as one masked Store per lane (see
    // liftEvexScatter). Still opaque: {rd-sae}/{ru-sae}/{rz-sae}
    // embedded rounding (the IR has no rounding-mode operand — see
    // liftEvex), every mnemonic outside the whitelist, and all
    // MVEX/KNC encodings.
    //
    // Masking: {k} merge keeps the old destination element, {k}{z}
    // zeroes it — applied per element inside evexApplyMask as
    //   Select(kbit_i, newLane_i, oldLane_i | 0).
    // {sae} and {rn-sae} need no modeling: the IR's FP ops already
    // compute with the architectural default rounding (round-to-
    // nearest-even) and no FP exception state exists to suppress.
    // The embedded mask operand Zydis reports as a K register (always
    // vis index 1 for the whitelisted forms) is removed from `vis` by
    // stripEvexMaskOperand() before dispatch. Embedded broadcast
    // ({1toN}) memory operands are expanded by readEvex. Register
    // writes go through writeEvex, which zeros every 128-bit chunk
    // above the instruction vector length (EVEX zeroes to MAXVL=512,
    // unlike VEX's 256-bit ceiling).

    static bool isKOp(const ZydisDecodedOperand& op) {
        return op.type == ZYDIS_OPERAND_TYPE_REGISTER &&
               kMaskId(op.reg.value) != 0;
    }
    static bool isZmmOp(const ZydisDecodedOperand& op) {
        return op.type == ZYDIS_OPERAND_TYPE_REGISTER &&
               zmmIndex(op.reg.value) >= 0;
    }

    // Pseudo id of the low 128-bit chunk of vector lane `lane` (0..31):
    // lanes 0..15 use the architectural xmm ids 0x4000+N; lanes 16..31
    // (EVEX-only) use the internal kXmmExtBase range since the register
    // file declares only xmm0..15.
    static uint32_t xmmChunkId(int lane) {
        return lane < 16 ? 0x4000u + static_cast<uint32_t>(lane)
                         : kXmmExtBase +
                               static_cast<uint32_t>(lane - 16);
    }

    // Lane index (0..31) and container width (128/256/512) for an EVEX
    // vector register operand; -1/0 when `op` is not a modeled xmm,
    // ymm or zmm register.
    static int evexRegLane(const ZydisDecodedOperand& op, int& contBits) {
        contBits = 0;
        if (op.type != ZYDIS_OPERAND_TYPE_REGISTER) return -1;
        // xmm0..xmm31 are contiguous in the Zydis enum. xmmId() only
        // covers 0..15 (architectural ids), so test the raw range here.
        if (op.reg.value >= ZYDIS_REGISTER_XMM0 &&
            op.reg.value <= ZYDIS_REGISTER_XMM31) {
            contBits = kSimdBits;
            return static_cast<int>(op.reg.value - ZYDIS_REGISTER_XMM0);
        }
        if (isYmmReg(op)) {
            contBits = 256;
            return ymmIndex(op.reg.value);
        }
        if (isZmmOp(op)) {
            contBits = 512;
            return zmmIndex(op.reg.value);
        }
        return -1;
    }

    // Read a full xmm/ymm/zmm register as one concatenated value:
    // low chunk + hi pseudos, Concat(hi3, Concat(hi2, Concat(hi1, xmm))).
    ExprPtr readVecReg(int lane, int contBits) const {
        ExprPtr v = regE(xmmChunkId(lane));
        if (contBits >= 256)
            v = Expr::makeConcat(regE(kYmmHiBase + lane), std::move(v),
                                 128, 128);
        if (contBits >= 512) {
            v = Expr::makeConcat(regE(kZmmHi2Base + lane), std::move(v),
                                 128, 256);
            v = Expr::makeConcat(regE(kZmmHi3Base + lane), std::move(v),
                                 128, 384);
        }
        return v;
    }

    // Replicate an eb-bit element across `total` bits.
    static ExprPtr evexSplat(const ExprPtr& e, int eb, int total) {
        if (total <= eb) return e;
        const int half = total / 2;
        ExprPtr hi = evexSplat(e, eb, half);
        ExprPtr lo = evexSplat(e, eb, half);
        return Expr::makeConcat(std::move(hi), std::move(lo), half, half);
    }

    // EVEX operand read at container width `vl` (128/256/512).
    // `hasBcast` is insn.avx.broadcast.mode != INVALID: a memory
    // operand then supplies ONE element (operandWidthBits = element
    // size in bits) replicated across the vector.
    ExprPtr readEvex(const ZydisDecodedOperand& op, int vl,
                     bool hasBcast) const {
        int cont = 0;
        const int lane = evexRegLane(op, cont);
        if (lane >= 0) {
            return cont == vl ? readVecReg(lane, cont) : nullptr;
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
            op.mem.type == ZYDIS_MEMOP_TYPE_MEM) {
            ExprPtr a = addrExpr(op);
            if (!a) return nullptr;
            if (hasBcast) {
                const int eb = operandWidthBits(op);
                if (eb <= 0 || eb > vl || vl % eb != 0 || eb % 8 != 0)
                    return nullptr;
                ExprPtr e = Expr::makeLoad(
                    std::move(a), static_cast<uint32_t>(eb / 8), false);
                return evexSplat(e, eb, vl);
            }
            if (operandWidthBits(op) != vl) return nullptr;
            return Expr::makeLoad(std::move(a),
                                  static_cast<uint32_t>(vl / 8), false);
        }
        return nullptr;
    }

    // Write a vl-bit value into an EVEX vector destination. Register
    // writes split across the four 128-bit chunks and zero every chunk
    // above VL; memory writes store vl bits (masked stores are rejected
    // by the callers).
    void writeEvex(const ZydisDecodedOperand& op, const ExprPtr& val,
                   int vl) {
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            writeMem(op, val, vl);
            return;
        }
        int cont = 0;
        const int lane = evexRegLane(op, cont);
        if (lane < 0 || cont != vl) return;
        assign(xmmChunkId(lane),
               Expr::makeExtract(val, 0, kSimdBits));
        if (vl >= 256) {
            assign(kYmmHiBase + lane,
                   Expr::makeExtract(val, kSimdBits, kSimdBits));
        } else {
            assign(kYmmHiBase + lane, imm(0));
        }
        if (vl >= 384) {  // vl == 512
            assign(kZmmHi2Base + lane,
                   Expr::makeExtract(val, 2 * kSimdBits, kSimdBits));
            assign(kZmmHi3Base + lane,
                   Expr::makeExtract(val, 3 * kSimdBits, kSimdBits));
        } else {
            assign(kZmmHi2Base + lane, imm(0));
            assign(kZmmHi3Base + lane, imm(0));
        }
    }

    // Per-element writemask application: element i of the vl-bit result
    // `val` is kept when k-mask bit i is set, else the old destination
    // element (merge) or zero ({z}). `maskId` is the kMaskBase pseudo.
    ExprPtr evexApplyMask(const ZydisDecodedOperand& dst,
                          const ExprPtr& val, int vl, int eb,
                          uint32_t maskId, bool zeroing) const {
        int cont = 0;
        const int lane = evexRegLane(dst, cont);
        if (lane < 0 || cont != vl || vl % eb != 0) return nullptr;
        const ExprPtr old = readVecReg(lane, cont);
        const ExprPtr kv = regE(maskId);
        const int n = vl / eb;
        std::vector<ExprPtr> lanes;
        lanes.reserve(static_cast<size_t>(n));
        for (int i = 0; i < n; ++i) {
            ExprPtr m = Expr::makeExtract(kv, i, 1);
            ExprPtr nw = simdLane(val, i, eb);
            ExprPtr keep = zeroing ? simdZero(eb)
                                   : simdLane(old, i, eb);
            lanes.push_back(Expr::makeSelect(std::move(m),
                                             std::move(nw),
                                             std::move(keep)));
        }
        return simdJoin(std::move(lanes));
    }

    // Strip the embedded writemask operand Zydis materializes as a K
    // register for every EVEX instruction. It is always a READ operand
    // at vis index > 0 (index 1 for the whitelisted forms); a leading
    // K-register destination (k-destination compares, kmov) is kept.
    void stripEvexMaskOperand() {
        std::vector<const ZydisDecodedOperand*> kept;
        kept.reserve(vis.size());
        for (size_t i = 0; i < vis.size(); ++i) {
            if (i != 0 && isKOp(*vis[i])) continue;
            kept.push_back(vis[i]);
        }
        vis = std::move(kept);
    }

    // Lane-wise ALU kinds for the EVEX integer/FP subset.
    enum EvexAluKind : int {
        kEvAnd, kEvAndNot, kEvOr, kEvXor,  // bitwise (int D/Q, FP ps/pd)
        kEvAdd, kEvSub,                     // integer wrap
        kEvSatAddS, kEvSatAddU, kEvSatSubS, kEvSatSubU,
        kEvMulLo, kEvMulHiS, kEvMulHiU,
        kEvMinU, kEvMaxU, kEvMinS, kEvMaxS,
        kEvFAdd, kEvFSub, kEvFMul, kEvFDiv,
        kEvFMin, kEvFMax,
    };

    // eb is the data/mask element width in bits. For the bitwise kinds
    // eb doubles as the writemask granularity (32 for *d/ps, 64 for
    // *q/pd) — the lane op itself is element-size agnostic.
    static bool evexAluInfo(ZydisMnemonic m, int& eb,
                            EvexAluKind& kind) {
        switch (m) {
            // ---- bitwise logic ----
            case ZYDIS_MNEMONIC_VPANDD: case ZYDIS_MNEMONIC_VANDPS:
                eb = 32; kind = kEvAnd; return true;
            case ZYDIS_MNEMONIC_VPANDQ: case ZYDIS_MNEMONIC_VANDPD:
                eb = 64; kind = kEvAnd; return true;
            case ZYDIS_MNEMONIC_VPANDND: case ZYDIS_MNEMONIC_VANDNPS:
                eb = 32; kind = kEvAndNot; return true;
            case ZYDIS_MNEMONIC_VPANDNQ: case ZYDIS_MNEMONIC_VANDNPD:
                eb = 64; kind = kEvAndNot; return true;
            case ZYDIS_MNEMONIC_VPORD: case ZYDIS_MNEMONIC_VORPS:
                eb = 32; kind = kEvOr; return true;
            case ZYDIS_MNEMONIC_VPORQ: case ZYDIS_MNEMONIC_VORPD:
                eb = 64; kind = kEvOr; return true;
            case ZYDIS_MNEMONIC_VPXORD: case ZYDIS_MNEMONIC_VXORPS:
                eb = 32; kind = kEvXor; return true;
            case ZYDIS_MNEMONIC_VPXORQ: case ZYDIS_MNEMONIC_VXORPD:
                eb = 64; kind = kEvXor; return true;
            // ---- integer add/sub ----
            case ZYDIS_MNEMONIC_VPADDB: eb = 8; kind = kEvAdd; return true;
            case ZYDIS_MNEMONIC_VPADDW: eb = 16; kind = kEvAdd; return true;
            case ZYDIS_MNEMONIC_VPADDD: eb = 32; kind = kEvAdd; return true;
            case ZYDIS_MNEMONIC_VPADDQ: eb = 64; kind = kEvAdd; return true;
            case ZYDIS_MNEMONIC_VPSUBB: eb = 8; kind = kEvSub; return true;
            case ZYDIS_MNEMONIC_VPSUBW: eb = 16; kind = kEvSub; return true;
            case ZYDIS_MNEMONIC_VPSUBD: eb = 32; kind = kEvSub; return true;
            case ZYDIS_MNEMONIC_VPSUBQ: eb = 64; kind = kEvSub; return true;
            // ---- saturating add/sub ----
            case ZYDIS_MNEMONIC_VPADDSB: eb = 8; kind = kEvSatAddS; return true;
            case ZYDIS_MNEMONIC_VPADDSW: eb = 16; kind = kEvSatAddS; return true;
            case ZYDIS_MNEMONIC_VPADDUSB: eb = 8; kind = kEvSatAddU; return true;
            case ZYDIS_MNEMONIC_VPADDUSW: eb = 16; kind = kEvSatAddU; return true;
            case ZYDIS_MNEMONIC_VPSUBSB: eb = 8; kind = kEvSatSubS; return true;
            case ZYDIS_MNEMONIC_VPSUBSW: eb = 16; kind = kEvSatSubS; return true;
            case ZYDIS_MNEMONIC_VPSUBUSB: eb = 8; kind = kEvSatSubU; return true;
            case ZYDIS_MNEMONIC_VPSUBUSW: eb = 16; kind = kEvSatSubU; return true;
            // ---- multiplies ----
            case ZYDIS_MNEMONIC_VPMULLW: eb = 16; kind = kEvMulLo; return true;
            case ZYDIS_MNEMONIC_VPMULLD: eb = 32; kind = kEvMulLo; return true;
            // ---- integer min/max (EVEX adds q forms) ----
            case ZYDIS_MNEMONIC_VPMINUB: eb = 8;  kind = kEvMinU; return true;
            case ZYDIS_MNEMONIC_VPMINUW: eb = 16; kind = kEvMinU; return true;
            case ZYDIS_MNEMONIC_VPMINUD: eb = 32; kind = kEvMinU; return true;
            case ZYDIS_MNEMONIC_VPMINUQ: eb = 64; kind = kEvMinU; return true;
            case ZYDIS_MNEMONIC_VPMAXUB: eb = 8;  kind = kEvMaxU; return true;
            case ZYDIS_MNEMONIC_VPMAXUW: eb = 16; kind = kEvMaxU; return true;
            case ZYDIS_MNEMONIC_VPMAXUD: eb = 32; kind = kEvMaxU; return true;
            case ZYDIS_MNEMONIC_VPMAXUQ: eb = 64; kind = kEvMaxU; return true;
            case ZYDIS_MNEMONIC_VPMINSB: eb = 8;  kind = kEvMinS; return true;
            case ZYDIS_MNEMONIC_VPMINSW: eb = 16; kind = kEvMinS; return true;
            case ZYDIS_MNEMONIC_VPMINSD: eb = 32; kind = kEvMinS; return true;
            case ZYDIS_MNEMONIC_VPMINSQ: eb = 64; kind = kEvMinS; return true;
            case ZYDIS_MNEMONIC_VPMAXSB: eb = 8;  kind = kEvMaxS; return true;
            case ZYDIS_MNEMONIC_VPMAXSW: eb = 16; kind = kEvMaxS; return true;
            case ZYDIS_MNEMONIC_VPMAXSD: eb = 32; kind = kEvMaxS; return true;
            case ZYDIS_MNEMONIC_VPMAXSQ: eb = 64; kind = kEvMaxS; return true;
            case ZYDIS_MNEMONIC_VPMULLQ: eb = 64; kind = kEvMulLo; return true;
            case ZYDIS_MNEMONIC_VPMULHW: eb = 16; kind = kEvMulHiS; return true;
            case ZYDIS_MNEMONIC_VPMULHUW: eb = 16; kind = kEvMulHiU; return true;
            // ---- packed FP arith/min/max ----
            case ZYDIS_MNEMONIC_VADDPS: eb = 32; kind = kEvFAdd; return true;
            case ZYDIS_MNEMONIC_VADDPD: eb = 64; kind = kEvFAdd; return true;
            case ZYDIS_MNEMONIC_VSUBPS: eb = 32; kind = kEvFSub; return true;
            case ZYDIS_MNEMONIC_VSUBPD: eb = 64; kind = kEvFSub; return true;
            case ZYDIS_MNEMONIC_VMULPS: eb = 32; kind = kEvFMul; return true;
            case ZYDIS_MNEMONIC_VMULPD: eb = 64; kind = kEvFMul; return true;
            case ZYDIS_MNEMONIC_VDIVPS: eb = 32; kind = kEvFDiv; return true;
            case ZYDIS_MNEMONIC_VDIVPD: eb = 64; kind = kEvFDiv; return true;
            case ZYDIS_MNEMONIC_VMINPS: eb = 32; kind = kEvFMin; return true;
            case ZYDIS_MNEMONIC_VMINPD: eb = 64; kind = kEvFMin; return true;
            case ZYDIS_MNEMONIC_VMAXPS: eb = 32; kind = kEvFMax; return true;
            case ZYDIS_MNEMONIC_VMAXPD: eb = 64; kind = kEvFMax; return true;
            default:
                return false;
        }
    }

    // One eb-bit lane of an ALU op. x/y are the eb-bit element patterns.
    static ExprPtr evexLane(EvexAluKind kind, int eb, ExprPtr x,
                            ExprPtr y) {
        switch (kind) {
            case kEvAnd:
                return maskTo(Expr::makeBin(BinOp::And, x, y), eb);
            case kEvAndNot:
                return maskTo(Expr::makeBin(
                                   BinOp::And,
                                   Expr::makeUn(UnOp::BitNot, x), y),
                               eb);
            case kEvOr:
                return maskTo(Expr::makeBin(BinOp::Or, x, y), eb);
            case kEvXor:
                return maskTo(Expr::makeBin(BinOp::Xor, x, y), eb);
            case kEvAdd:
                return maskTo(Expr::makeBin(BinOp::Add, x, y), eb);
            case kEvSub:
                return maskTo(Expr::makeBin(BinOp::Sub, x, y), eb);
            case kEvSatAddS: case kEvSatAddU:
            case kEvSatSubS: case kEvSatSubU: {
                const bool isAdd =
                    (kind == kEvSatAddS || kind == kEvSatAddU);
                const bool isSigned =
                    (kind == kEvSatAddS || kind == kEvSatSubS);
                // Widen lanes to the 64-bit domain for the saturating
                // compare (sat ops only exist at eb 8/16).
                ExprPtr xs = isSigned ? Expr::makeSignExt(x, 64)
                                      : Expr::makeZeroExt(x, 64);
                ExprPtr ys = isSigned ? Expr::makeSignExt(y, 64)
                                      : Expr::makeZeroExt(y, 64);
                ExprPtr t = isAdd ? Expr::makeBin(BinOp::Add, xs, ys)
                                  : Expr::makeBin(BinOp::Sub, xs, ys);
                return isSigned ? satSigned64(std::move(t), eb)
                                : satUnsigned64(std::move(t), eb);
            }
            case kEvMulLo:
                if (eb == 64)
                    return Expr::makeBin(BinOp::Mul, x, y);
                // Low eb bits of the product: extension choice is
                // irrelevant for the wrapped low word.
                return maskTo(Expr::makeBin(
                                  BinOp::Mul, Expr::makeZeroExt(x, 64),
                                  Expr::makeZeroExt(y, 64)), eb);
            case kEvMulHiS:
                // eb == 16: bits [31:16] of the signed 32-bit product.
                return Expr::makeExtract(
                    Expr::makeBin(BinOp::Mul, Expr::makeSignExt(x, 64),
                                  Expr::makeSignExt(y, 64)), 16, 16);
            case kEvMulHiU:
                return Expr::makeExtract(
                    Expr::makeBin(BinOp::Mul, Expr::makeZeroExt(x, 64),
                                  Expr::makeZeroExt(y, 64)), 16, 16);
            case kEvMinU: case kEvMaxU: case kEvMinS: case kEvMaxS: {
                const bool isMin = (kind == kEvMinU || kind == kEvMinS);
                const bool isSigned = (kind == kEvMinS || kind == kEvMaxS);
                ExprPtr xe = isSigned ? Expr::makeSignExt(x, 64)
                                      : Expr::makeZeroExt(x, 64);
                ExprPtr ye = isSigned ? Expr::makeSignExt(y, 64)
                                      : Expr::makeZeroExt(y, 64);
                if (eb >= 64) { xe = x; ye = y; }
                // Unsigned lanes need the unsigned compare ops outright:
                // at eb == 64 there is no wider domain where the signed
                // compare would agree, and narrow lanes already extend
                // correctly either way — uniform per-signedness ops are
                // simply the honest form.
                const BinOp cmp =
                    isMin ? (isSigned ? BinOp::Lt : BinOp::LtU)
                          : (isSigned ? BinOp::Gt : BinOp::GtU);
                return maskTo(Expr::makeSelect(
                                  Expr::makeBin(cmp, xe, ye),
                                  x, y),
                              eb);
            }
            case kEvFAdd:
                return Expr::makeBin(eb == 32 ? BinOp::FAddS
                                              : BinOp::FAddD, x, y);
            case kEvFSub:
                return Expr::makeBin(eb == 32 ? BinOp::FSubS
                                              : BinOp::FSubD, x, y);
            case kEvFMul:
                return Expr::makeBin(eb == 32 ? BinOp::FMulS
                                              : BinOp::FMulD, x, y);
            case kEvFDiv:
                return Expr::makeBin(eb == 32 ? BinOp::FDivS
                                              : BinOp::FDivD, x, y);
            case kEvFMin: case kEvFMax: {
                // x86 min/max return the SECOND operand when unordered
                // or equal — same Select shape as liftSseFpScalar.
                const BinOp lt = eb == 32 ? BinOp::FLtS : BinOp::FLtD;
                ExprPtr cond = kind == kEvFMax
                                   ? Expr::makeBin(lt, y, x)
                                   : Expr::makeBin(lt, x, y);
                return Expr::makeSelect(std::move(cond), std::move(x),
                                        std::move(y));
            }
        }
        return nullptr;
    }

    // Three-operand packed ALU (integer + FP): [dst, src1, src2] after
    // the mask operand was stripped. dst is always a register; src2
    // may be a (possibly broadcast) memory operand.
    bool liftEvexAlu(uint32_t maskId, bool maskZero, bool hasBcast) {
        int eb = 0;
        EvexAluKind kind;
        if (!evexAluInfo(insn.mnemonic, eb, kind)) return false;
        if (vis.size() != 3) return false;
        const ZydisDecodedOperand& d = *vis[0];
        int cont = 0;
        if (evexRegLane(d, cont) < 0) return false;
        const int vl = operandWidthBits(d);
        if (vl != cont || vl % eb != 0) return false;
        ExprPtr va = readEvex(*vis[1], vl, hasBcast);
        ExprPtr vb = readEvex(*vis[2], vl, hasBcast);
        if (!va || !vb) return false;
        const int lanes = vl / eb;
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(lanes));
        for (int i = 0; i < lanes; ++i) {
            laneVec.push_back(evexLane(kind, eb, simdLane(va, i, eb),
                                       simdLane(vb, i, eb)));
        }
        ExprPtr val = simdJoin(std::move(laneVec));
        if (maskId != 0) {
            val = evexApplyMask(d, val, vl, eb, maskId, maskZero);
            if (!val) return false;
        }
        writeEvex(d, val, vl);
        return true;
    }

    // EVEX packed moves: VMOVDQU8/16/32/64 and VMOVDQA32/64 — plain
    // copies/loads/stores at 128/256/512 bits. Masked loads merge or
    // zero per element; masked STORES emit one Stmt::Store carrying the
    // k-register as a per-lane predicate (see Stmt::mask). A {1toN}
    // broadcast memory source replicates one element across the vector.
    // vpternlogd/q: bitwise three-input boolean function selected by the
    // imm8 truth table — bit index (src1<<2)|(src2<<1)|dst. Lane-independent
    // by construction, so the whole container evaluates as one bitwise
    // expression; the d/q distinction only sets the writemask element size.
    // Emit disjunctive normal form over the input bits, complemented when
    // the table has more ones than zeros (at most four terms either way).
    bool liftEvexTernlog(uint32_t maskId, bool maskZero, bool hasBcast) {
        int eb = 32;
        if (insn.mnemonic == ZYDIS_MNEMONIC_VPTERNLOGQ) eb = 64;
        else if (insn.mnemonic != ZYDIS_MNEMONIC_VPTERNLOGD) return false;
        if (vis.size() != 4 ||
            vis[3]->type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
            return false;
        const ZydisDecodedOperand& d = *vis[0];
        int cont = 0;
        const int lane = evexRegLane(d, cont);
        if (lane < 0 || cont == 0) return false;
        const int vl = cont;
        ExprPtr a = readEvex(*vis[1], vl, hasBcast);
        ExprPtr b = readEvex(*vis[2], vl, hasBcast);
        ExprPtr c = readVecReg(lane, cont);
        if (!a || !b || !c) return false;
        const unsigned table =
            static_cast<unsigned>(vis[3]->imm.value.u & 0xff);
        // Complement trick: implement whichever polarity needs fewer terms.
        unsigned bits = table;
        bool invert = false;
        unsigned ones = 0;
        for (unsigned t = table; t; t >>= 1) ones += t & 1;
        if (ones > 4) {
            bits = (~table) & 0xff;
            invert = true;
        }
        const auto bitOf = [](const ExprPtr& v, bool neg) {
            ExprPtr r = v;
            if (neg) r = Expr::makeUn(UnOp::BitNot, std::move(r));
            return r;
        };
        ExprPtr acc;
        for (unsigned idx = 0; idx < 8; ++idx) {
            if (!((bits >> idx) & 1)) continue;
            ExprPtr term = bitOf(a, (idx & 4) == 0);
            term = Expr::makeBin(BinOp::And, std::move(term),
                                 bitOf(b, (idx & 2) == 0));
            term = Expr::makeBin(BinOp::And, std::move(term),
                                 bitOf(c, (idx & 1) == 0));
            acc = acc ? Expr::makeBin(BinOp::Or, std::move(acc), std::move(term))
                      : std::move(term);
        }
        if (!acc) acc = imm(0);
        if (invert) acc = Expr::makeUn(UnOp::BitNot, std::move(acc));
        if (maskId != 0) {
            acc = evexApplyMask(d, acc, vl, eb, maskId, maskZero);
            if (!acc) return false;
        }
        writeEvex(d, acc, vl);
        return true;
    }

    // vpbroadcastb/w/d/q + vbroadcastss/sd: replicate one element
    // across the destination container. EVEX adds GPR sources (the
    // memset idiom broadcasts the fill byte straight from a GPR) and
    // 512-bit destinations; neither is expressible in the VEX lifter.
    bool liftEvexBroadcast(uint32_t maskId, bool maskZero) {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand* dOp = vis[0];
        const ZydisDecodedOperand* sOp = vis[1];
        int contBits = 0;
        const int lane = evexRegLane(*dOp, contBits);
        if (lane < 0 || contBits == 0) return false;
        int eb = 0;
        switch (insn.mnemonic) {
            case ZYDIS_MNEMONIC_VBROADCASTSS:
            case ZYDIS_MNEMONIC_VPBROADCASTD: eb = 32; break;
            case ZYDIS_MNEMONIC_VBROADCASTSD:
            case ZYDIS_MNEMONIC_VPBROADCASTQ: eb = 64; break;
            case ZYDIS_MNEMONIC_VPBROADCASTW: eb = 16; break;
            case ZYDIS_MNEMONIC_VPBROADCASTB: eb = 8; break;
            default: return false;
        }
        ExprPtr elem;
        if (sOp->type == ZYDIS_OPERAND_TYPE_REGISTER &&
            gprId(sOp->reg.value) != 0) {
            // GPR source (EVEX-only): the low eb bits of the register.
            // A 32-bit operand zero-extends architecturally, so the low
            // bits of the 64-bit container are the architectural bits.
            elem = readGprPattern(gprId(sOp->reg.value), eb);
        } else if (sOp->type == ZYDIS_OPERAND_TYPE_REGISTER &&
                   sOp->reg.value >= ZYDIS_REGISTER_XMM0 &&
                   sOp->reg.value <= ZYDIS_REGISTER_XMM31) {
            // xmm source: low eb bits of the lane's low chunk.
            const int sl = static_cast<int>(sOp->reg.value -
                                            ZYDIS_REGISTER_XMM0);
            elem = Expr::makeExtract(regE(xmmChunkId(sl)), 0, eb);
        } else if (sOp->type == ZYDIS_OPERAND_TYPE_MEMORY &&
                   sOp->mem.type == ZYDIS_MEMOP_TYPE_MEM &&
                   operandWidthBits(*sOp) == eb) {
            ExprPtr a = addrExpr(*sOp);
            if (!a) return false;
            elem = Expr::makeLoad(std::move(a),
                                  static_cast<uint32_t>(eb / 8), false);
        } else {
            return false;
        }
        ExprPtr val = evexSplat(elem, eb, contBits);
        if (maskId != 0) {
            val = evexApplyMask(*dOp, val, contBits, eb, maskId, maskZero);
            if (!val) return false;
        }
        writeEvex(*dOp, val, contBits);
        return true;
    }

    bool liftEvexMove(uint32_t maskId, bool maskZero, bool hasBcast) {
        int eb = 0;
        switch (insn.mnemonic) {
            case ZYDIS_MNEMONIC_VMOVDQU8: eb = 8; break;
            case ZYDIS_MNEMONIC_VMOVDQU16: eb = 16; break;
            case ZYDIS_MNEMONIC_VMOVDQU32:
            case ZYDIS_MNEMONIC_VMOVDQA32: eb = 32; break;
            case ZYDIS_MNEMONIC_VMOVDQU64:
            case ZYDIS_MNEMONIC_VMOVDQA64:
            case ZYDIS_MNEMONIC_VMOVUPD:
            case ZYDIS_MNEMONIC_VMOVAPD: eb = 64; break;
            case ZYDIS_MNEMONIC_VMOVUPS:
            case ZYDIS_MNEMONIC_VMOVAPS:
            case ZYDIS_MNEMONIC_VMOVNTDQ: eb = 32; break;
            default: return false;
        }
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        int vl = 0;
        int contD = 0, contS = 0;
        const bool dReg = evexRegLane(d, contD) >= 0;
        const bool sReg = evexRegLane(s, contS) >= 0;
        if (dReg) {
            vl = operandWidthBits(d);
            if (vl != contD) return false;
        } else if (d.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                   d.mem.type == ZYDIS_MEMOP_TYPE_MEM) {
            vl = operandWidthBits(d);
            if (vl != 128 && vl != 256 && vl != 512) return false;
        } else {
            return false;
        }
        if (sReg) {
            if (contS != vl) return false;
        } else if (s.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                   s.mem.type == ZYDIS_MEMOP_TYPE_MEM) {
            if (operandWidthBits(s) != vl) return false;
        } else {
            return false;
        }
        ExprPtr val = readEvex(s, vl, hasBcast);
        if (!val) return false;
        if (maskId != 0 &&
            d.type == ZYDIS_OPERAND_TYPE_MEMORY &&
            d.mem.type == ZYDIS_MEMOP_TYPE_MEM) {
            // Masked store: one Store whose `mask` predicate gates each
            // eb-bit element lane. The {z} flag is meaningless for stores
            // (masked-off lanes keep memory either way), so maskZero is
            // ignored here.
            ExprPtr a = addrExpr(d);
            if (!a) return false;
            out.stmts.push_back(Stmt::makeMaskedStore(
                std::move(a), std::move(val),
                static_cast<uint32_t>(vl / 8), regE(maskId),
                static_cast<uint32_t>(eb / 8)));
            return true;
        }
        if (maskId != 0) {
            // Masked load (dst is a register — stores handled above).
            val = evexApplyMask(d, val, vl, eb, maskId, maskZero);
            if (!val) return false;
        }
        writeEvex(d, val, vl);
        return true;
    }

    // vptestmb/w/d/q: mask bit i = ((src1_i & src2_i) != 0) — the
    // nonzero test glibc uses to turn compare masks into branchable
    // k-values. Same operand shape as the compares.
    bool liftEvexTestM(uint32_t maskId, bool maskZero, bool hasBcast) {
        int eb = 0;
        bool neg = false;
        switch (insn.mnemonic) {
            case ZYDIS_MNEMONIC_VPTESTMB: eb = 8; break;
            case ZYDIS_MNEMONIC_VPTESTMW: eb = 16; break;
            case ZYDIS_MNEMONIC_VPTESTMD: eb = 32; break;
            case ZYDIS_MNEMONIC_VPTESTMQ: eb = 64; break;
            case ZYDIS_MNEMONIC_VPTESTNMB: eb = 8; neg = true; break;
            case ZYDIS_MNEMONIC_VPTESTNMW: eb = 16; neg = true; break;
            case ZYDIS_MNEMONIC_VPTESTNMD: eb = 32; neg = true; break;
            case ZYDIS_MNEMONIC_VPTESTNMQ: eb = 64; neg = true; break;
            default: return false;
        }
        if (vis.size() != 3) return false;
        const ZydisRegister kdst = vis[0]->reg.value;
        const uint32_t kid = kMaskId(kdst);
        if (kid == 0 || vis[0]->type != ZYDIS_OPERAND_TYPE_REGISTER)
            return false;
        const int vl = operandWidthBits(*vis[1]);
        if (vl != 128 && vl != 256 && vl != 512) return false;
        ExprPtr va = readEvex(*vis[1], vl, hasBcast);
        ExprPtr vb = readEvex(*vis[2], vl, hasBcast);
        if (!va || !vb) return false;
        const int n = vl / eb;
        if (n > 64) return false;
        const ExprPtr oldK = regE(kid);
        const ExprPtr maskV = maskId != 0 ? regE(maskId) : ExprPtr{};
        ExprPtr acc = imm(0);
        for (int i = 0; i < n; ++i) {
            ExprPtr x = simdLane(va, i, eb);
            ExprPtr y = simdLane(vb, i, eb);
            ExprPtr hit = Expr::makeSelect(
                Expr::makeBin(neg ? BinOp::Eq : BinOp::Ne,
                              Expr::makeBin(BinOp::And, std::move(x),
                                            std::move(y)),
                              imm(0)),
                imm(1), imm(0));
            if (maskId != 0) {
                ExprPtr m = Expr::makeExtract(maskV, i, 1);
                ExprPtr keep = maskZero
                                   ? imm(0)
                                   : Expr::makeZeroExt(
                                         Expr::makeExtract(oldK, i, 1), 64);
                hit = Expr::makeSelect(std::move(m), std::move(hit),
                                       std::move(keep));
            }
            acc = Expr::makeBin(
                BinOp::Or, std::move(acc),
                Expr::makeBin(BinOp::Shl, std::move(hit), imm(i)));
        }
        assign(kid, std::move(acc));
        return true;
    }

    // k-destination compares: VPCMPEQB/W/D/Q and VPCMPGTB/W/D/Q write a
    // writemask (one bit per element) instead of a vector. vis =
    // [k-dst, src1, src2]; src2 may be a (possibly broadcast) memory
    // operand. The EVEX writemask, when present, selects which
    // destination BITS are updated (merge keeps the old bit, {z}
    // zeroes it).
    bool liftEvexKCompare(uint32_t maskId, bool maskZero,
                          bool hasBcast) {
        int eb = 0;
        bool isEq = false;
        bool predForm = false;  // vpcmp*/vpcmpu*: imm8 predicate operand
        bool unsign = false;
        switch (insn.mnemonic) {
            case ZYDIS_MNEMONIC_VPCMPEQB: eb = 8; isEq = true; break;
            case ZYDIS_MNEMONIC_VPCMPEQW: eb = 16; isEq = true; break;
            case ZYDIS_MNEMONIC_VPCMPEQD: eb = 32; isEq = true; break;
            case ZYDIS_MNEMONIC_VPCMPEQQ: eb = 64; isEq = true; break;
            case ZYDIS_MNEMONIC_VPCMPGTB: eb = 8; break;
            case ZYDIS_MNEMONIC_VPCMPGTW: eb = 16; break;
            case ZYDIS_MNEMONIC_VPCMPGTD: eb = 32; break;
            case ZYDIS_MNEMONIC_VPCMPGTQ: eb = 64; break;
            case ZYDIS_MNEMONIC_VPCMPB:  eb = 8;  predForm = true; break;
            case ZYDIS_MNEMONIC_VPCMPW:  eb = 16; predForm = true; break;
            case ZYDIS_MNEMONIC_VPCMPD:  eb = 32; predForm = true; break;
            case ZYDIS_MNEMONIC_VPCMPQ:  eb = 64; predForm = true; break;
            case ZYDIS_MNEMONIC_VPCMPUB: eb = 8;  predForm = true; unsign = true; break;
            case ZYDIS_MNEMONIC_VPCMPUW: eb = 16; predForm = true; unsign = true; break;
            case ZYDIS_MNEMONIC_VPCMPUD: eb = 32; predForm = true; unsign = true; break;
            case ZYDIS_MNEMONIC_VPCMPUQ: eb = 64; predForm = true; unsign = true; break;
            default: return false;
        }
        // Predicate forms carry the imm8 as a fourth visible operand; the
        // pseudo-mnemonic spelling (vpcmpnequb) is the same encoding.
        int pred = -1;
        if (predForm) {
            if (vis.size() != 4 ||
                vis[3]->type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
                return false;
            pred = static_cast<int>(vis[3]->imm.value.u & 7);
        } else if (vis.size() != 3) return false;
        const ZydisRegister kdst = vis[0]->reg.value;
        const uint32_t kid = kMaskId(kdst);
        if (kid == 0 || vis[0]->type != ZYDIS_OPERAND_TYPE_REGISTER)
            return false;
        const int vl = operandWidthBits(*vis[1]);
        if (vl != 128 && vl != 256 && vl != 512) return false;
        ExprPtr va = readEvex(*vis[1], vl, hasBcast);
        ExprPtr vb = readEvex(*vis[2], vl, hasBcast);
        if (!va || !vb) return false;
        const int n = vl / eb;
        if (n > 64) return false;
        const ExprPtr oldK = regE(kid);
        const ExprPtr maskV = maskId != 0 ? regE(maskId) : ExprPtr{};
        ExprPtr acc = imm(0);
        for (int i = 0; i < n; ++i) {
            ExprPtr x = simdLane(va, i, eb);
            ExprPtr y = simdLane(vb, i, eb);
            ExprPtr cmp;
            if (predForm) {
                // imm8 predicate: 0=EQ 1=LT 2=LE 3=FALSE 4=NEQ 5=NLT(GE)
                // 6=NLE(GT) 7=TRUE. Ordered comparisons are signed for
                // vpcmp* and unsigned for vpcmpu*; the lanes extend to 64
                // bits accordingly so narrow elements compare correctly.
                ExprPtr xe;
                ExprPtr ye;
                if (unsign) {
                    xe = eb >= 64 ? x : Expr::makeZeroExt(x, 64);
                    ye = eb >= 64 ? y : Expr::makeZeroExt(y, 64);
                } else {
                    xe = eb >= 64 ? x : Expr::makeSignExt(x, 64);
                    ye = eb >= 64 ? y : Expr::makeSignExt(y, 64);
                }
                BinOp op;
                switch (pred) {
                    case 0: op = BinOp::Eq; break;
                    case 1: op = unsign ? BinOp::LtU : BinOp::Lt; break;
                    case 2: op = unsign ? BinOp::LeU : BinOp::Le; break;
                    case 4: op = BinOp::Ne; break;
                    case 5: op = unsign ? BinOp::GeU : BinOp::Ge; break;
                    case 6: op = unsign ? BinOp::GtU : BinOp::Gt; break;
                    default: op = BinOp::Eq; break;  // 3/7 handled below
                }
                if (pred == 3) {
                    cmp = imm(0);
                } else if (pred == 7) {
                    cmp = imm(1);
                } else {
                    cmp = Expr::makeSelect(Expr::makeBin(op, xe, ye),
                                           imm(1), imm(0));
                }
            } else if (isEq) {
                cmp = Expr::makeSelect(Expr::makeBin(BinOp::Eq, x, y),
                                       imm(1), imm(0));
            } else {
                ExprPtr xs = eb >= 64 ? x : Expr::makeSignExt(x, 64);
                ExprPtr ys = eb >= 64 ? y : Expr::makeSignExt(y, 64);
                cmp = Expr::makeSelect(Expr::makeBin(BinOp::Gt, xs, ys),
                                       imm(1), imm(0));
            }
            if (maskId != 0) {
                ExprPtr m = Expr::makeExtract(maskV, i, 1);
                ExprPtr keep = maskZero
                                   ? imm(0)
                                   : Expr::makeZeroExt(
                                         Expr::makeExtract(oldK, i, 1), 64);
                cmp = Expr::makeSelect(std::move(m), std::move(cmp),
                                       std::move(keep));
            }
            acc = Expr::makeBin(
                BinOp::Or, std::move(acc),
                Expr::makeBin(BinOp::Shl, std::move(cmp), imm(i)));
        }
        if (maskId == 0 && maskZero) {
            // unreachable: maskZero implies maskId != 0
        } else if (maskId == 0) {
            // Unmasked: bits [63:n] of the k destination are zeroed.
        } else if (!maskZero && n < 64) {
            // Merge keeps the old bits above the element field.
            const uint64_t hi = ~((uint64_t{1} << n) - 1);
            acc = Expr::makeBin(
                BinOp::Or, std::move(acc),
                Expr::makeBin(
                    BinOp::And, oldK,
                    imm(static_cast<int64_t>(hi))));
        }
        assign(kid, std::move(acc));
        return true;
    }

    // Packed shifts under EVEX: VPSLLW/D/Q, VPSRLW/D/Q, VPSRAW/D,
    // VPSRAQ — [dst, src, count] where count is an imm8 or an xmm/m128
    // operand whose low qword is the (uniform) count, same model as
    // the VEX liftSimdShift. src may be a (possibly broadcast) memory
    // operand.
    bool liftEvexShiftImm(uint32_t maskId, bool maskZero,
                          bool hasBcast) {
        int eb = 0;
        int dir = 0;
        bool sra = false;
        switch (insn.mnemonic) {
            case ZYDIS_MNEMONIC_VPSLLW: eb = 16; dir = 0; break;
            case ZYDIS_MNEMONIC_VPSLLD: eb = 32; dir = 0; break;
            case ZYDIS_MNEMONIC_VPSLLQ: eb = 64; dir = 0; break;
            case ZYDIS_MNEMONIC_VPSRLW: eb = 16; dir = 1; break;
            case ZYDIS_MNEMONIC_VPSRLD: eb = 32; dir = 1; break;
            case ZYDIS_MNEMONIC_VPSRLQ: eb = 64; dir = 1; break;
            case ZYDIS_MNEMONIC_VPSRAW: eb = 16; dir = 1; sra = true; break;
            case ZYDIS_MNEMONIC_VPSRAD: eb = 32; dir = 1; sra = true; break;
            case ZYDIS_MNEMONIC_VPSRAQ: eb = 64; dir = 1; sra = true; break;
            default: return false;
        }
        if (vis.size() != 3) return false;
        const ZydisDecodedOperand& d = *vis[0];
        int cont = 0;
        if (evexRegLane(d, cont) < 0) return false;
        const int vl = operandWidthBits(d);
        if (vl != cont || vl % eb != 0) return false;
        ExprPtr vd = readEvex(*vis[1], vl, hasBcast);
        if (!vd) return false;
        const int lanes = vl / eb;
        const int ebM1 = eb - 1;
        // Count: imm8 (uniform) or the low qword of an xmm/m128 operand.
        ExprPtr cntE;
        uint64_t immC = 0;
        const bool isImm =
            vis[2]->type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
        if (isImm) {
            immC = vis[2]->imm.value.u & 0xFF;
        } else {
            ExprPtr vc = readEvex(*vis[2], kSimdBits, false);
            if (!vc) return false;
            cntE = Expr::makeExtract(std::move(vc), 0, 64);
        }
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(lanes));
        for (int i = 0; i < lanes; ++i) {
            ExprPtr x = simdLane(vd, i, eb);
            ExprPtr r;
            if (isImm) {
                if (immC == 0) {
                    r = x;
                } else if (immC >= static_cast<uint64_t>(eb)) {
                    r = sra ? maskTo(Expr::makeBin(
                                          BinOp::Sub, imm(0),
                                          Expr::makeZeroExt(
                                              Expr::makeExtract(x, eb - 1,
                                                                1),
                                              64)),
                                  eb)
                            : simdZero(eb);
                } else if (dir == 0) {
                    r = maskTo(
                        Expr::makeBin(BinOp::Shl, x, imm(immC)), eb);
                } else if (!sra) {
                    r = maskTo(
                        Expr::makeBin(BinOp::Shr, x, imm(immC)), eb);
                } else {
                    ExprPtr xs =
                        eb >= 64 ? x : Expr::makeSignExt(x, 64);
                    r = maskTo(
                        Expr::makeBin(BinOp::Sar, xs, imm(immC)), eb);
                }
            } else {
                // Register count: > eb-1 yields zero (logical) or the
                // sign bit replicated (sra); otherwise shift by cnt&eb-1.
                ExprPtr over = Expr::makeBin(
                    BinOp::GtU, cntE, imm(static_cast<int64_t>(eb - 1)));
                ExprPtr cm = Expr::makeBin(BinOp::And, cntE, imm(ebM1));
                ExprPtr sh;
                if (dir == 0) {
                    sh = maskTo(Expr::makeBin(BinOp::Shl, x, cm), eb);
                } else if (!sra) {
                    sh = maskTo(Expr::makeBin(BinOp::Shr, x, cm), eb);
                } else {
                    ExprPtr xs =
                        eb >= 64 ? x : Expr::makeSignExt(x, 64);
                    sh = maskTo(Expr::makeBin(BinOp::Sar, xs, cm), eb);
                }
                ExprPtr ov;
                if (!sra) {
                    ov = simdZero(eb);
                } else {
                    ov = maskTo(
                        Expr::makeBin(
                            BinOp::Sub, imm(0),
                            Expr::makeZeroExt(
                                Expr::makeExtract(x, eb - 1, 1), 64)),
                        eb);
                }
                r = maskTo(Expr::makeSelect(std::move(over),
                                            std::move(ov),
                                            std::move(sh)), eb);
            }
            laneVec.push_back(std::move(r));
        }
        ExprPtr val = simdJoin(std::move(laneVec));
        if (maskId != 0) {
            val = evexApplyMask(d, val, vl, eb, maskId, maskZero);
            if (!val) return false;
        }
        writeEvex(d, val, vl);
        return true;
    }

    // Per-lane variable-count shifts under EVEX: VPSLLV*/VPSRLV*/
    // VPSRAV* — [dst, src, count]. The count vector has the same
    // element width as the data (word/dword/qword forms).
    bool liftEvexShiftVar(uint32_t maskId, bool maskZero,
                          bool hasBcast) {
        int eb = 0;
        int dir = 0;
        bool sra = false;
        switch (insn.mnemonic) {
            case ZYDIS_MNEMONIC_VPSLLVW: eb = 16; dir = 0; break;
            case ZYDIS_MNEMONIC_VPSLLVD: eb = 32; dir = 0; break;
            case ZYDIS_MNEMONIC_VPSLLVQ: eb = 64; dir = 0; break;
            case ZYDIS_MNEMONIC_VPSRLVW: eb = 16; dir = 1; break;
            case ZYDIS_MNEMONIC_VPSRLVD: eb = 32; dir = 1; break;
            case ZYDIS_MNEMONIC_VPSRLVQ: eb = 64; dir = 1; break;
            case ZYDIS_MNEMONIC_VPSRAVW: eb = 16; dir = 1; sra = true; break;
            case ZYDIS_MNEMONIC_VPSRAVD: eb = 32; dir = 1; sra = true; break;
            case ZYDIS_MNEMONIC_VPSRAVQ: eb = 64; dir = 1; sra = true; break;
            default: return false;
        }
        if (vis.size() != 3) return false;
        const ZydisDecodedOperand& d = *vis[0];
        int cont = 0;
        if (evexRegLane(d, cont) < 0) return false;
        const int vl = operandWidthBits(d);
        if (vl != cont || vl % eb != 0) return false;
        ExprPtr vd = readEvex(*vis[1], vl, hasBcast);
        ExprPtr vc = readEvex(*vis[2], vl, hasBcast);
        if (!vd || !vc) return false;
        const int lanes = vl / eb;
        const int ebM1 = eb - 1;
        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(lanes));
        for (int i = 0; i < lanes; ++i) {
            ExprPtr x = simdLane(vd, i, eb);
            ExprPtr c = simdLane(vc, i, eb);
            ExprPtr over = Expr::makeBin(
                BinOp::GtU, c, imm(static_cast<int64_t>(eb - 1)));
            ExprPtr cm = Expr::makeBin(BinOp::And, c, imm(ebM1));
            ExprPtr sh;
            if (dir == 0) {
                sh = maskTo(Expr::makeBin(BinOp::Shl, x, cm), eb);
            } else if (!sra) {
                sh = maskTo(Expr::makeBin(BinOp::Shr, x, cm), eb);
            } else {
                ExprPtr xs = eb >= 64 ? x : Expr::makeSignExt(x, 64);
                sh = maskTo(Expr::makeBin(BinOp::Sar, xs, cm), eb);
            }
            ExprPtr ov;
            if (!sra) {
                ov = simdZero(eb);
            } else {
                ExprPtr sign = Expr::makeExtract(x, eb - 1, 1);
                ov = maskTo(Expr::makeBin(
                                BinOp::Sub, imm(0),
                                Expr::makeZeroExt(sign, 64)), eb);
            }
            laneVec.push_back(maskTo(Expr::makeSelect(
                                         std::move(over), std::move(ov),
                                         std::move(sh)), eb));
        }
        ExprPtr val = simdJoin(std::move(laneVec));
        if (maskId != 0) {
            val = evexApplyMask(d, val, vl, eb, maskId, maskZero);
            if (!val) return false;
        }
        writeEvex(d, val, vl);
        return true;
    }

    // kmov: move between a k register and a GPR/memory operand.
    // Width comes from the mnemonic suffix (b=8, w=16, d=32, q=64).
    // Works for both the VEX encodings (kmovb/w) and EVEX (kmovd/q).
    // EVEX vmovd/vmovq xmm<->GPR/memory forms. Extraction reads the low
    // 32/64 bits of the xmm lane (xmmId now resolves xmm16+ into the
    // kXmmExtBase pseudos); insertion zeroes bits [ebits,128) of the xmm
    // chunk AND every upper container chunk (EVEX zeroes to MAXVL).
    // These forms never carry writemasks.
    bool liftEvexMovdq(ZydisMnemonic m) {
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        const int eb = (m == ZYDIS_MNEMONIC_VMOVD) ? 4 : 8;
        const int ebits = eb * 8;
        if (isXmmReg(d)) {
            if (operandWidthBits(s) != ebits) return false;
            ExprPtr v = readOpPattern(s, ebits);
            if (!v) return false;
            assign(xmmId(d.reg.value), zextTo(std::move(v), 128));
            const int lane =
                static_cast<int>(d.reg.value - ZYDIS_REGISTER_XMM0);
            assign(kYmmHiBase + static_cast<uint32_t>(lane), imm(0));
            assign(kZmmHi2Base + static_cast<uint32_t>(lane), imm(0));
            assign(kZmmHi3Base + static_cast<uint32_t>(lane), imm(0));
            return true;
        }
        if (isXmmReg(s)) {
            ExprPtr v = Expr::makeExtract(regE(xmmId(s.reg.value)), 0,
                                          ebits);
            return writeDst(d, std::move(v), ebits);
        }
        return false;
    }

    bool liftKmov(ZydisMnemonic m) {
        int w = 0;
        switch (m) {
            case ZYDIS_MNEMONIC_KMOVB: w = 8; break;
            case ZYDIS_MNEMONIC_KMOVW: w = 16; break;
            case ZYDIS_MNEMONIC_KMOVD: w = 32; break;
            case ZYDIS_MNEMONIC_KMOVQ: w = 64; break;
            case ZYDIS_MNEMONIC_KMOV:
                w = vis.size() == 2 ? operandWidthBits(*vis[1]) : 0;
                break;
            default: return false;
        }
        if (w != 8 && w != 16 && w != 32 && w != 64) return false;
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (isKOp(d)) {
            // k <- gpr/mem/k
            const uint32_t kid = kMaskId(d.reg.value);
            ExprPtr v;
            if (isKOp(s)) {
                v = regE(kMaskId(s.reg.value));
            } else {
                v = readOpPattern(s, w);
            }
            if (!v) return false;
            // Narrow kmov forms zero the upper bits of the k register.
            assign(kid, zextTo(maskTo(std::move(v), w), 64));
            return true;
        }
        if (isKOp(s)) {
            // gpr/mem <- k
            const uint32_t kid = kMaskId(s.reg.value);
            ExprPtr kv = Expr::makeExtract(regE(kid), 0, w);
            if (d.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                const uint32_t id = gprId(d.reg.value);
                if (id == 0 || isHighByteReg(d.reg.value)) return false;
                const int dw = widthOf(d);
                if (dw != 32 && dw != 64) return false;
                // GPR destination is zero-extended to its width.
                writeGpr(id, zextTo(std::move(kv), dw), dw);
                return true;
            }
            if (d.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                d.mem.type == ZYDIS_MEMOP_TYPE_MEM) {
                return writeMem(d, std::move(kv), w);
            }
            return false;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // kortestb/w/d/q — tmp = src1 OR src2 at width w; ZF = (tmp == 0),
    // CF = (tmp == all-ones at w), OF/SF/PF reset. This is how branches
    // read mask registers — no mask is written.
    // ------------------------------------------------------------------
    bool liftKortest(ZydisMnemonic m) {
        int w = 0;
        switch (m) {
            case ZYDIS_MNEMONIC_KORTESTB: w = 8; break;
            case ZYDIS_MNEMONIC_KORTESTW: w = 16; break;
            case ZYDIS_MNEMONIC_KORTESTD: w = 32; break;
            case ZYDIS_MNEMONIC_KORTESTQ: w = 64; break;
            default: return false;
        }
        if (vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& s = *vis[1];
        if (!isKOp(d) || !isKOp(s)) return false;
        ExprPtr v1 = Expr::makeExtract(regE(kMaskId(d.reg.value)), 0, w);
        ExprPtr v2 = Expr::makeExtract(regE(kMaskId(s.reg.value)), 0, w);
        ExprPtr tmp = Expr::makeBin(BinOp::Or, std::move(v1), std::move(v2));
        const uint64_t ones = w == 64 ? ~0ull : ((1ull << w) - 1);
        assignFlag(kFlagZF, isZero(tmp));
        assignFlag(kFlagCF,
                   Expr::makeBin(BinOp::Eq, std::move(tmp),
                                 imm(static_cast<int64_t>(ones))));
        assignFlag(kFlagOF, imm(0));
        assignFlag(kFlagSF, imm(0));
        assignFlag(kFlagPF, imm(0));
        return true;
    }

    // k-logic mnemonic -> (width, kind): 0=and 1=or 2=xor 3=xnor
    // 4=andn 5=not. Shared by liftKLogic and the EVEX dispatcher.
    static bool kLogicInfo(ZydisMnemonic m, int& w, int& kind) {
        kind = -1;
        switch (m) {
            case ZYDIS_MNEMONIC_KANDB: w = 8; kind = 0; break;
            case ZYDIS_MNEMONIC_KANDW: w = 16; kind = 0; break;
            case ZYDIS_MNEMONIC_KANDD: w = 32; kind = 0; break;
            case ZYDIS_MNEMONIC_KANDQ:
            case ZYDIS_MNEMONIC_KAND: w = 64; kind = 0; break;
            case ZYDIS_MNEMONIC_KORB: w = 8; kind = 1; break;
            case ZYDIS_MNEMONIC_KORW: w = 16; kind = 1; break;
            case ZYDIS_MNEMONIC_KORD: w = 32; kind = 1; break;
            case ZYDIS_MNEMONIC_KORQ:
            case ZYDIS_MNEMONIC_KOR: w = 64; kind = 1; break;
            case ZYDIS_MNEMONIC_KXORB: w = 8; kind = 2; break;
            case ZYDIS_MNEMONIC_KXORW: w = 16; kind = 2; break;
            case ZYDIS_MNEMONIC_KXORD: w = 32; kind = 2; break;
            case ZYDIS_MNEMONIC_KXORQ:
            case ZYDIS_MNEMONIC_KXOR: w = 64; kind = 2; break;
            case ZYDIS_MNEMONIC_KXNORB: w = 8; kind = 3; break;
            case ZYDIS_MNEMONIC_KXNORW: w = 16; kind = 3; break;
            case ZYDIS_MNEMONIC_KXNORD: w = 32; kind = 3; break;
            case ZYDIS_MNEMONIC_KXNORQ: w = 64; kind = 3; break;
            case ZYDIS_MNEMONIC_KANDNB: w = 8; kind = 4; break;
            case ZYDIS_MNEMONIC_KANDNW: w = 16; kind = 4; break;
            case ZYDIS_MNEMONIC_KANDND: w = 32; kind = 4; break;
            case ZYDIS_MNEMONIC_KANDNQ:
            case ZYDIS_MNEMONIC_KANDNR:
            case ZYDIS_MNEMONIC_KANDN: w = 64; kind = 4; break;
            case ZYDIS_MNEMONIC_KNOTB: w = 8; kind = 5; break;
            case ZYDIS_MNEMONIC_KNOTW: w = 16; kind = 5; break;
            case ZYDIS_MNEMONIC_KNOTD: w = 32; kind = 5; break;
            case ZYDIS_MNEMONIC_KNOTQ:
            case ZYDIS_MNEMONIC_KNOT: w = 64; kind = 5; break;
            default: return false;
        }
        return true;
    }

    static bool isKLogicMnemonic(ZydisMnemonic m) {
        int w = 0, kind = -1;
        return kLogicInfo(m, w, kind);
    }

    // k-register logic ops: KAND*/KOR*/KXOR*/KXNOR*/KANDN*/KNOT* in
    // b/w/d/q forms. All operands are k registers (VEX-encoded — these
    // never carry an EVEX mask operand). The w-bit result is zero-
    // extended into the 64-bit k pseudo, matching kmov's treatment.
    bool liftKLogic(ZydisMnemonic m) {
        int w = 0;
        int kind = -1;
        if (!kLogicInfo(m, w, kind)) return false;
        const size_t want = kind == 5 ? 2 : 3;
        if (vis.size() != want) return false;
        if (!isKOp(*vis[0])) return false;
        const uint32_t d = kMaskId(vis[0]->reg.value);
        for (size_t i = 1; i < vis.size(); ++i)
            if (!isKOp(*vis[i])) return false;
        ExprPtr a = regE(kMaskId(vis[1]->reg.value));
        ExprPtr r;
        switch (kind) {
            case 0:
                r = Expr::makeBin(BinOp::And, a,
                                  regE(kMaskId(vis[2]->reg.value)));
                break;
            case 1:
                r = Expr::makeBin(BinOp::Or, a,
                                  regE(kMaskId(vis[2]->reg.value)));
                break;
            case 2:
                r = Expr::makeBin(BinOp::Xor, a,
                                  regE(kMaskId(vis[2]->reg.value)));
                break;
            case 3:
                r = Expr::makeUn(
                    UnOp::BitNot,
                    Expr::makeBin(BinOp::Xor, a,
                                  regE(kMaskId(vis[2]->reg.value))));
                break;
            case 4:
                r = Expr::makeBin(
                    BinOp::And,
                    Expr::makeUn(UnOp::BitNot, a),
                    regE(kMaskId(vis[2]->reg.value)));
                break;
            default:  // 5: knot
                r = Expr::makeUn(UnOp::BitNot, a);
                break;
        }
        assign(d, zextTo(maskTo(std::move(r), w), 64));
        return true;
    }

    // Read any xmm/ymm/zmm register (lanes 0..31) as one concatenated
    // value — used for VSIB index vectors, which are not part of `vis`.
    ExprPtr readEvexVectorReg(ZydisRegister r) const {
        int lane = -1;
        int cont = 0;
        if (r >= ZYDIS_REGISTER_XMM0 && r <= ZYDIS_REGISTER_XMM31) {
            lane = static_cast<int>(r - ZYDIS_REGISTER_XMM0);
            cont = kSimdBits;
        } else if (r >= ZYDIS_REGISTER_YMM0 &&
                   r <= ZYDIS_REGISTER_YMM31) {
            lane = static_cast<int>(r - ZYDIS_REGISTER_YMM0);
            cont = 256;
        } else if (r >= ZYDIS_REGISTER_ZMM0 &&
                   r <= ZYDIS_REGISTER_ZMM31) {
            lane = static_cast<int>(r - ZYDIS_REGISTER_ZMM0);
            cont = 512;
        }
        if (lane < 0) return nullptr;
        return readVecReg(lane, cont);
    }

    // VPCOMPRESSD/Q and VPEXPANDD/Q — lane compress/expand under the
    // EVEX writemask used as a CONTROL mask: bit i of k selects source
    // element i. vis = [dst, src] after the mask operand was stripped
    // (src may be a memory operand; broadcast is not valid here).
    //
    //   expand: dst[i] = k[i] ? src[rank_i] : keep_i, where
    //           rank_i = popcount(k & ((1<<i)-1)) — the number of set
    //           mask bits below i.
    //   compress: dst[i] = src[j] for the unique j with k[j] &&
    //           rank_j == i (i.e. j is the i-th set bit), for i <
    //           popcount(k); keep_i otherwise.
    //   keep_i = old dst element (MERGING) or 0 ({z}).
    //
    // rank_j is computed once per source element (n CPop nodes) and
    // reused for every destination element; the variable source index
    // is resolved by a Select chain over constant Extract lanes (the
    // IR has no variable-bit Extract and >64-bit shifts are avoided).
    bool liftEvexCompressExpand(ZydisMnemonic m, uint32_t maskId,
                                bool maskZero, bool hasBcast) {
        int eb = 0;
        bool expand = false;
        switch (m) {
            case ZYDIS_MNEMONIC_VPCOMPRESSD: eb = 32; break;
            case ZYDIS_MNEMONIC_VPCOMPRESSQ: eb = 64; break;
            case ZYDIS_MNEMONIC_VPEXPANDD: eb = 32; expand = true; break;
            case ZYDIS_MNEMONIC_VPEXPANDQ: eb = 64; expand = true; break;
            default: return false;
        }
        // The control mask is architecturally mandatory.
        if (hasBcast || maskId == 0 || vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        int cont = 0;
        const int lane = evexRegLane(d, cont);
        if (lane < 0) return false;
        const int vl = operandWidthBits(d);
        if (vl != cont || vl % eb != 0) return false;
        ExprPtr vs = readEvex(*vis[1], vl, false);
        if (!vs) return false;
        const int n = vl / eb;
        const ExprPtr kv = regE(maskId);
        const ExprPtr old = readVecReg(lane, cont);

        // rank[j] = popcount of mask bits strictly below element j.
        std::vector<ExprPtr> rank;
        rank.reserve(static_cast<size_t>(n));
        for (int j = 0; j < n; ++j) {
            if (j == 0) {
                rank.push_back(imm(0));
            } else {
                rank.push_back(Expr::makeUn(
                    UnOp::CPop,
                    Expr::makeBin(BinOp::And, kv,
                                  imm((int64_t{1} << j) - 1))));
            }
        }

        // src element whose rank equals `r` (r is an Expr in [0,n)).
        auto srcAtRank = [&](const ExprPtr& r) {
            ExprPtr acc;
            for (int j = n - 1; j >= 0; --j) {
                ExprPtr lane_j = simdLane(vs, j, eb);
                if (!acc) {
                    acc = std::move(lane_j);
                } else {
                    acc = Expr::makeSelect(
                        Expr::makeBin(BinOp::Eq, r,
                                      imm(static_cast<int64_t>(j))),
                        std::move(lane_j), std::move(acc));
                }
            }
            return acc;
        };

        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(n));
        for (int i = 0; i < n; ++i) {
            ExprPtr keep = maskZero ? simdZero(eb)
                                    : simdLane(old, i, eb);
            ExprPtr val;
            if (expand) {
                // dst[i] written iff k[i]; reads src[rank_i].
                ExprPtr srcAt = srcAtRank(rank[i]);
                val = Expr::makeSelect(
                    Expr::makeExtract(kv, i, 1), std::move(srcAt),
                    std::move(keep));
            } else {
                // dst[i] = src[j] where j is the i-th set bit:
                // k[j] && rank_j == i. Exactly one j matches when
                // i < popcount(k); otherwise `keep` survives.
                ExprPtr acc = std::move(keep);
                for (int j = n - 1; j >= 0; --j) {
                    ExprPtr sel = Expr::makeBin(
                        BinOp::And, Expr::makeExtract(kv, j, 1),
                        Expr::makeBin(BinOp::Eq, rank[j],
                                      imm(static_cast<int64_t>(i))));
                    acc = Expr::makeSelect(
                        std::move(sel), simdLane(vs, j, eb),
                        std::move(acc));
                }
                val = std::move(acc);
            }
            laneVec.push_back(maskTo(std::move(val), eb));
        }
        writeEvex(d, simdJoin(std::move(laneVec)), vl);
        return true;
    }

    // EVEX gathers: VPGATHERDD/DQ/QD/QQ and VGATHERDPS/DPD/QPS/QPD.
    // vis = [dst, VSIB mem] after the writemask operand was stripped.
    // Same lane model as the VEX liftGather — per lane
    //   Select(kbit_i, Load(base + sext(idx_i)*scale + disp), keep_i)
    // — but the mask is a k register (element-granular bit i, not the
    // VEX vector-mask MSB) and there is NO mask writeback. keep_i is
    // the old destination element (merge) or zero ({z}); EVEX gathers
    // architecturally only encode the merging form. As with the VEX
    // gathers, masked-off lanes still carry a (dead under the Select)
    // Load node — the IR cannot express predicated loads.
    //
    // Scatter (VPSCATTER*/VSCATTER*) lives in liftEvexScatter below:
    // each lane is a conditional store expressed via Stmt::mask.
    bool liftEvexGather(uint32_t maskId, bool maskZero,
                        bool hasBcast) {
        const ZydisMnemonic m = insn.mnemonic;
        // Index element width: Q* gathers carry qword indices,
        // everything else dword indices (same rule as liftGather).
        const bool idx64 =
            (m == ZYDIS_MNEMONIC_VPGATHERQD ||
             m == ZYDIS_MNEMONIC_VPGATHERQQ ||
             m == ZYDIS_MNEMONIC_VGATHERQPS ||
             m == ZYDIS_MNEMONIC_VGATHERQPD);
        const int idxBits = idx64 ? 64 : 32;
        if (hasBcast || maskId == 0 || vis.size() != 2) return false;
        const ZydisDecodedOperand& d = *vis[0];
        const ZydisDecodedOperand& mem = *vis[1];
        if (mem.type != ZYDIS_OPERAND_TYPE_MEMORY ||
            mem.mem.type != ZYDIS_MEMOP_TYPE_VSIB) {
            return false;
        }
        const int dataBits = operandWidthBits(mem);
        if (dataBits != 32 && dataBits != 64) return false;
        const uint32_t elemBytes = static_cast<uint32_t>(dataBits / 8);
        int cont = 0;
        const int lane = evexRegLane(d, cont);
        if (lane < 0) return false;
        const int vl = operandWidthBits(d);
        if (vl != cont || vl % dataBits != 0) return false;
        const int lanes = vl / dataBits;

        // VSIB index vector (register only — never memory).
        ExprPtr idxV = readEvexVectorReg(mem.mem.index);
        if (!idxV) return false;
        int idxCont = 0;
        {
            // Container width of the index register.
            const ZydisRegister r = mem.mem.index;
            if (r >= ZYDIS_REGISTER_ZMM0 && r <= ZYDIS_REGISTER_ZMM31)
                idxCont = 512;
            else if (r >= ZYDIS_REGISTER_YMM0 &&
                     r <= ZYDIS_REGISTER_YMM31)
                idxCont = 256;
            else
                idxCont = kSimdBits;
        }
        // Every lane needs one index element; forms whose index vector
        // is too narrow for the lane count (e.g. the xmm forms of the
        // Q-index gathers, where qword indices would not fit) stay
        // opaque.
        if (lanes * idxBits > idxCont) return false;

        ExprPtr dstOld = readVecReg(lane, cont);
        const ExprPtr kv = regE(maskId);

        ExprPtr baseAddr;
        bool haveBase = false;
        const ZydisRegister base = mem.mem.base;
        if (base == ZYDIS_REGISTER_RIP || base == ZYDIS_REGISTER_EIP) {
            baseAddr = imm(static_cast<int64_t>(pc + insn.length));
            haveBase = true;
        } else if (base != ZYDIS_REGISTER_NONE) {
            const uint32_t id = gprId(base);
            if (id == 0) return false;
            baseAddr = regE(id);
            haveBase = true;
        }
        const int64_t disp = mem.mem.disp.has_displacement
                                 ? mem.mem.disp.value
                                 : 0;
        const uint32_t scale = mem.mem.scale == 0 ? 1 : mem.mem.scale;

        std::vector<ExprPtr> laneVec;
        laneVec.reserve(static_cast<size_t>(lanes));
        for (int i = 0; i < lanes; ++i) {
            ExprPtr idxLane =
                Expr::makeExtract(idxV, i * idxBits, idxBits);
            if (idxBits == 32)
                idxLane = Expr::makeSignExt(std::move(idxLane), 64);
            if (scale != 1)
                idxLane = Expr::makeBin(BinOp::Mul, imm(scale),
                                        std::move(idxLane));
            ExprPtr a = haveBase
                            ? Expr::makeBin(BinOp::Add, baseAddr,
                                            std::move(idxLane))
                            : std::move(idxLane);
            if (disp != 0 || !haveBase) {
                a = Expr::makeBin(BinOp::Add, std::move(a), imm(disp));
            }
            ExprPtr load =
                Expr::makeLoad(std::move(a), elemBytes, false);
            ExprPtr mbit = Expr::makeExtract(kv, i, 1);
            ExprPtr keep = maskZero
                               ? simdZero(dataBits)
                               : simdLane(dstOld, i, dataBits);
            laneVec.push_back(Expr::makeSelect(
                std::move(mbit), std::move(load), std::move(keep)));
        }
        writeEvex(d, simdJoin(std::move(laneVec)), vl);
        return true;
    }

    // EVEX scatters: VPSCATTERDD/DQ/QD/QQ and VSCATTERDPS/DPD/QPS/QPD.
    // vis = [VSIB mem, src vec] after the writemask operand was stripped
    // (the memory destination comes first in Intel order). Each lane i
    // stores dataBits of the source vector to
    // base + sext(idx_i)*scale + disp, predicated on k-mask bit i. The
    // IR Store carries a single address, so a scatter lifts to one
    // masked Stmt::Store per lane (Stmt::mask = the lane's 0/1
    // predicate). {z} is meaningless for stores and ignored; an
    // unmasked scatter (maskId == 0) emits unconditional lane stores.
    // The index-vector width rule matches liftEvexGather: forms whose
    // index vector is too narrow for the lane count stay opaque.
    bool liftEvexScatter(uint32_t maskId, bool maskZero,
                         bool hasBcast) {
        // {z} is meaningless for stores: masked-off lanes keep memory.
        (void)maskZero;
        const ZydisMnemonic m = insn.mnemonic;
        // Index element width: *QD/*QQ/*QPS/*QPD carry qword indices,
        // everything else dword indices (same rule as liftGather).
        const bool idx64 =
            (m == ZYDIS_MNEMONIC_VPSCATTERQD ||
             m == ZYDIS_MNEMONIC_VPSCATTERQQ ||
             m == ZYDIS_MNEMONIC_VSCATTERQPS ||
             m == ZYDIS_MNEMONIC_VSCATTERQPD);
        const int idxBits = idx64 ? 64 : 32;
        // Data element width: the *DQ/*QQ/*DPD/*QPD forms store qwords.
        const bool data64 =
            (m == ZYDIS_MNEMONIC_VPSCATTERDQ ||
             m == ZYDIS_MNEMONIC_VPSCATTERQQ ||
             m == ZYDIS_MNEMONIC_VSCATTERDPD ||
             m == ZYDIS_MNEMONIC_VSCATTERQPD);
        const int dataBits = data64 ? 64 : 32;
        if (hasBcast || vis.size() != 2) return false;
        // Locate the VSIB memory operand and the source vector operand
        // without assuming their order.
        const ZydisDecodedOperand* memOp = nullptr;
        const ZydisDecodedOperand* srcOp = nullptr;
        for (const ZydisDecodedOperand* o : vis) {
            if (o->type == ZYDIS_OPERAND_TYPE_MEMORY &&
                o->mem.type == ZYDIS_MEMOP_TYPE_VSIB) {
                memOp = o;
            } else {
                srcOp = o;
            }
        }
        if (!memOp || !srcOp) return false;
        const ZydisDecodedOperand& mem = *memOp;
        const ZydisDecodedOperand& s = *srcOp;
        int cont = 0;
        const int lane = evexRegLane(s, cont);
        if (lane < 0) return false;
        const int vl = operandWidthBits(s);
        if (vl != cont || vl % dataBits != 0) return false;
        const int lanes = vl / dataBits;

        // VSIB index vector (register only — never memory).
        ExprPtr idxV = readEvexVectorReg(mem.mem.index);
        if (!idxV) return false;
        int idxCont = 0;
        {
            const ZydisRegister r = mem.mem.index;
            if (r >= ZYDIS_REGISTER_ZMM0 && r <= ZYDIS_REGISTER_ZMM31)
                idxCont = 512;
            else if (r >= ZYDIS_REGISTER_YMM0 &&
                     r <= ZYDIS_REGISTER_YMM31)
                idxCont = 256;
            else
                idxCont = kSimdBits;
        }
        if (lanes * idxBits > idxCont) return false;

        ExprPtr srcV = readVecReg(lane, cont);
        const ExprPtr kv = maskId != 0 ? regE(maskId) : ExprPtr{};

        ExprPtr baseAddr;
        bool haveBase = false;
        const ZydisRegister base = mem.mem.base;
        if (base == ZYDIS_REGISTER_RIP || base == ZYDIS_REGISTER_EIP) {
            baseAddr = imm(static_cast<int64_t>(pc + insn.length));
            haveBase = true;
        } else if (base != ZYDIS_REGISTER_NONE) {
            const uint32_t id = gprId(base);
            if (id == 0) return false;
            baseAddr = regE(id);
            haveBase = true;
        }
        const int64_t disp = mem.mem.disp.has_displacement
                                 ? mem.mem.disp.value
                                 : 0;
        const uint32_t scale = mem.mem.scale == 0 ? 1 : mem.mem.scale;
        const uint32_t elemBytes = static_cast<uint32_t>(dataBits / 8);

        for (int i = 0; i < lanes; ++i) {
            ExprPtr idxLane =
                Expr::makeExtract(idxV, i * idxBits, idxBits);
            if (idxBits == 32)
                idxLane = Expr::makeSignExt(std::move(idxLane), 64);
            if (scale != 1)
                idxLane = Expr::makeBin(BinOp::Mul, imm(scale),
                                        std::move(idxLane));
            ExprPtr a = haveBase
                            ? Expr::makeBin(BinOp::Add, baseAddr,
                                            std::move(idxLane))
                            : std::move(idxLane);
            if (disp != 0 || !haveBase) {
                a = Expr::makeBin(BinOp::Add, std::move(a), imm(disp));
            }
            ExprPtr laneVal = simdLane(srcV, i, dataBits);
            ExprPtr laneMask;
            if (maskId != 0) {
                // 0/1 predicate for k-mask bit i, built from Bin ops so
                // SSA substitution/CSE see through it:
                //   i == 0: kv & 1        else: (kv >> i) & 1
                ExprPtr b = i == 0 ? kv
                                   : Expr::makeBin(BinOp::Shr, kv, imm(i));
                laneMask = Expr::makeBin(BinOp::And, std::move(b), imm(1));
            }
            out.stmts.push_back(Stmt::makeMaskedStore(
                std::move(a), std::move(laneVal), elemBytes,
                std::move(laneMask), elemBytes));
        }
        return true;
    }

    // EVEX entry point: validates the encoding features the subset
    // cannot express, strips nothing (already done by the caller) and
    // dispatches on the mnemonic whitelist.
    bool liftEvex() {
        const ZydisMnemonic m = insn.mnemonic;
        // Embedded rounding: {sae} alone and {rn-sae} need no modeling —
        // the IR's FP ops already use the architectural default
        // (round-to-nearest-even) and there is no FP exception state to
        // suppress. Explicit non-default rounding ({rd-sae}, {ru-sae},
        // {rz-sae}) stays opaque: BinOp/UnOp carry no rounding-mode
        // operand.
        if (insn.avx.rounding.mode != ZYDIS_ROUNDING_MODE_INVALID &&
            insn.avx.rounding.mode != ZYDIS_ROUNDING_MODE_RN)
            return false;
        uint32_t maskId = 0;
        bool maskZero = false;
        switch (insn.avx.mask.mode) {
            case ZYDIS_MASK_MODE_DISABLED:
                break;
            case ZYDIS_MASK_MODE_MERGING:
                break;
            case ZYDIS_MASK_MODE_ZEROING:
                maskZero = true;
                break;
            default:
                // CONTROL / CONTROL_ZEROING (compress/expand) stay
                // opaque — they are element selectors, not writemasks.
                return false;
        }
        if (insn.avx.mask.mode != ZYDIS_MASK_MODE_DISABLED) {
            maskId = kMaskId(insn.avx.mask.reg);
            if (maskId == 0) return false;
        }
        const bool hasBcast =
            insn.avx.broadcast.mode != ZYDIS_BROADCAST_MODE_INVALID;

        switch (m) {
            case ZYDIS_MNEMONIC_KMOV:
            case ZYDIS_MNEMONIC_KMOVB:
            case ZYDIS_MNEMONIC_KMOVW:
            case ZYDIS_MNEMONIC_KMOVD:
            case ZYDIS_MNEMONIC_KMOVQ:
                return liftKmov(m);
            case ZYDIS_MNEMONIC_VMOVD:
            case ZYDIS_MNEMONIC_VMOVQ:
                return liftEvexMovdq(m);
            case ZYDIS_MNEMONIC_VMOVDQU8:
            case ZYDIS_MNEMONIC_VMOVDQU16:
            case ZYDIS_MNEMONIC_VMOVDQU32:
            case ZYDIS_MNEMONIC_VMOVDQU64:
            case ZYDIS_MNEMONIC_VMOVDQA32:
            case ZYDIS_MNEMONIC_VMOVDQA64:
            // vmovups/vmovupd zmm forms are the memcpy_avx512 hot-loop
            // moves: bitwise copies like the dqu family (the element
            // width only matters for {k} mask granularity — 32-bit
            // lanes for ps, 64-bit for pd).
            case ZYDIS_MNEMONIC_VMOVUPS:
            case ZYDIS_MNEMONIC_VMOVUPD:
            // Aligned variants: identical value model — alignment is a
            // performance contract, not a semantic one (when it is
            // violated the instruction faults, which this model never
            // represents anyway).
            case ZYDIS_MNEMONIC_VMOVAPS:
            case ZYDIS_MNEMONIC_VMOVAPD:
            // Non-temporal is a cache hint — bitwise-identical store
            // for decompilation purposes.
            case ZYDIS_MNEMONIC_VMOVNTDQ:
                return liftEvexMove(maskId, maskZero, hasBcast);
            case ZYDIS_MNEMONIC_VBROADCASTSS:
            case ZYDIS_MNEMONIC_VBROADCASTSD:
            case ZYDIS_MNEMONIC_VPBROADCASTB:
            case ZYDIS_MNEMONIC_VPBROADCASTW:
            case ZYDIS_MNEMONIC_VPBROADCASTD:
            case ZYDIS_MNEMONIC_VPBROADCASTQ:
                return liftEvexBroadcast(maskId, maskZero);
            case ZYDIS_MNEMONIC_VPTERNLOGD:
            case ZYDIS_MNEMONIC_VPTERNLOGQ:
                return liftEvexTernlog(maskId, maskZero, hasBcast);
            case ZYDIS_MNEMONIC_VPCMPEQB:
            case ZYDIS_MNEMONIC_VPCMPEQW:
            case ZYDIS_MNEMONIC_VPCMPEQD:
            case ZYDIS_MNEMONIC_VPCMPEQQ:
            case ZYDIS_MNEMONIC_VPCMPGTB:
            case ZYDIS_MNEMONIC_VPCMPGTW:
            case ZYDIS_MNEMONIC_VPCMPGTD:
            case ZYDIS_MNEMONIC_VPCMPGTQ:
            case ZYDIS_MNEMONIC_VPCMPB:
            case ZYDIS_MNEMONIC_VPCMPW:
            case ZYDIS_MNEMONIC_VPCMPD:
            case ZYDIS_MNEMONIC_VPCMPQ:
            case ZYDIS_MNEMONIC_VPCMPUB:
            case ZYDIS_MNEMONIC_VPCMPUW:
            case ZYDIS_MNEMONIC_VPCMPUD:
            case ZYDIS_MNEMONIC_VPCMPUQ:
                return liftEvexKCompare(maskId, maskZero, hasBcast);
            case ZYDIS_MNEMONIC_VPTESTMB:
            case ZYDIS_MNEMONIC_VPTESTMW:
            case ZYDIS_MNEMONIC_VPTESTMD:
            case ZYDIS_MNEMONIC_VPTESTMQ:
                return liftEvexTestM(maskId, maskZero, hasBcast);
            case ZYDIS_MNEMONIC_VPTESTNMB:
            case ZYDIS_MNEMONIC_VPTESTNMW:
            case ZYDIS_MNEMONIC_VPTESTNMD:
            case ZYDIS_MNEMONIC_VPTESTNMQ:
                return liftEvexTestM(maskId, maskZero, hasBcast);
            case ZYDIS_MNEMONIC_VPSLLW:
            case ZYDIS_MNEMONIC_VPSLLD:
            case ZYDIS_MNEMONIC_VPSLLQ:
            case ZYDIS_MNEMONIC_VPSRLW:
            case ZYDIS_MNEMONIC_VPSRLD:
            case ZYDIS_MNEMONIC_VPSRLQ:
            case ZYDIS_MNEMONIC_VPSRAW:
            case ZYDIS_MNEMONIC_VPSRAD:
            case ZYDIS_MNEMONIC_VPSRAQ:
                return liftEvexShiftImm(maskId, maskZero, hasBcast);
            case ZYDIS_MNEMONIC_VPSLLVW:
            case ZYDIS_MNEMONIC_VPSLLVD:
            case ZYDIS_MNEMONIC_VPSLLVQ:
            case ZYDIS_MNEMONIC_VPSRLVW:
            case ZYDIS_MNEMONIC_VPSRLVD:
            case ZYDIS_MNEMONIC_VPSRLVQ:
            case ZYDIS_MNEMONIC_VPSRAVW:
            case ZYDIS_MNEMONIC_VPSRAVD:
            case ZYDIS_MNEMONIC_VPSRAVQ:
                return liftEvexShiftVar(maskId, maskZero, hasBcast);
            case ZYDIS_MNEMONIC_VPCOMPRESSD:
            case ZYDIS_MNEMONIC_VPCOMPRESSQ:
            case ZYDIS_MNEMONIC_VPEXPANDD:
            case ZYDIS_MNEMONIC_VPEXPANDQ:
                return liftEvexCompressExpand(m, maskId, maskZero,
                                              hasBcast);
            case ZYDIS_MNEMONIC_VPGATHERDD:
            case ZYDIS_MNEMONIC_VPGATHERDQ:
            case ZYDIS_MNEMONIC_VPGATHERQD:
            case ZYDIS_MNEMONIC_VPGATHERQQ:
            case ZYDIS_MNEMONIC_VGATHERDPS:
            case ZYDIS_MNEMONIC_VGATHERDPD:
            case ZYDIS_MNEMONIC_VGATHERQPS:
            case ZYDIS_MNEMONIC_VGATHERQPD:
                return liftEvexGather(maskId, maskZero, hasBcast);
            case ZYDIS_MNEMONIC_VPSCATTERDD:
            case ZYDIS_MNEMONIC_VPSCATTERDQ:
            case ZYDIS_MNEMONIC_VPSCATTERQD:
            case ZYDIS_MNEMONIC_VPSCATTERQQ:
            case ZYDIS_MNEMONIC_VSCATTERDPS:
            case ZYDIS_MNEMONIC_VSCATTERDPD:
            case ZYDIS_MNEMONIC_VSCATTERQPS:
            case ZYDIS_MNEMONIC_VSCATTERQPD:
                return liftEvexScatter(maskId, maskZero, hasBcast);
            default:
                if (isKLogicMnemonic(m)) return liftKLogic(m);
                return liftEvexAlu(maskId, maskZero, hasBcast);
        }
    }

    // ------------------------------------------------------------------
    // ------------------------------------------------------------------
    LiftedInsn run() {
        // KNC (MVEX) encodings stay opaque — only AVX-512 EVEX is
        // modeled (see the AVX-512 section above).
        if ((insn.attributes & ZYDIS_ATTRIB_HAS_MVEX) != 0) {
            out.stmts.push_back(Stmt::makeSyscall(kUnsupportedSyscall));
            return std::move(out);
        }
        if ((insn.attributes & ZYDIS_ATTRIB_HAS_EVEX) != 0) {
            // Zydis materializes the embedded writemask as an explicit
            // K-register operand; remove it so the whitelisted forms
            // see the architectural [dst, src1, src2] layout.
            stripEvexMaskOperand();
            if (liftEvex()) return std::move(out);
            out.stmts.push_back(Stmt::makeSyscall(kUnsupportedSyscall));
            return std::move(out);
        }
        bool ok = false;
        const ZydisMnemonic m = insn.mnemonic;
        switch (m) {
            case ZYDIS_MNEMONIC_MOV:
                ok = liftMov();
                break;
            case ZYDIS_MNEMONIC_MOVZX:
            case ZYDIS_MNEMONIC_MOVSX:
            case ZYDIS_MNEMONIC_MOVSXD:
                ok = liftMovExt(m);
                break;
            case ZYDIS_MNEMONIC_LEA:
                ok = liftLea();
                break;
            case ZYDIS_MNEMONIC_ADD:
            case ZYDIS_MNEMONIC_ADC:
            case ZYDIS_MNEMONIC_SUB:
            case ZYDIS_MNEMONIC_SBB:
            case ZYDIS_MNEMONIC_OR:
            case ZYDIS_MNEMONIC_AND:
            case ZYDIS_MNEMONIC_XOR:
            case ZYDIS_MNEMONIC_CMP:
            case ZYDIS_MNEMONIC_TEST:
                ok = liftAlu2(m);
                break;
            case ZYDIS_MNEMONIC_INC:
            case ZYDIS_MNEMONIC_DEC:
                ok = liftIncDec(m);
                break;
            case ZYDIS_MNEMONIC_NEG:
            case ZYDIS_MNEMONIC_NOT:
                ok = liftNegNot(m);
                break;
            case ZYDIS_MNEMONIC_SHL:
            case ZYDIS_MNEMONIC_SHR:
            case ZYDIS_MNEMONIC_SAR:
                ok = liftShift(m);
                break;
            case ZYDIS_MNEMONIC_IMUL:
                ok = liftImul();
                break;
            case ZYDIS_MNEMONIC_PUSH:
                ok = liftPushPop(true);
                break;
            case ZYDIS_MNEMONIC_POP:
                ok = liftPushPop(false);
                break;
            case ZYDIS_MNEMONIC_CALL:
                ok = liftCall();
                break;
            case ZYDIS_MNEMONIC_RET:
                ok = liftRet();
                break;
            case ZYDIS_MNEMONIC_JMP:
                ok = liftJmp();
                break;
            case ZYDIS_MNEMONIC_JCXZ:
            case ZYDIS_MNEMONIC_JECXZ:
            case ZYDIS_MNEMONIC_JRCXZ:
                ok = liftJcxz(m);
                break;
            case ZYDIS_MNEMONIC_LOOP:
            case ZYDIS_MNEMONIC_LOOPE:
            case ZYDIS_MNEMONIC_LOOPNE:
                ok = liftLoop(m);
                break;
            case ZYDIS_MNEMONIC_XCHG:
                ok = liftXchg();
                break;
            case ZYDIS_MNEMONIC_CBW:
            case ZYDIS_MNEMONIC_CWDE:
            case ZYDIS_MNEMONIC_CDQE:
            case ZYDIS_MNEMONIC_CWD:
            case ZYDIS_MNEMONIC_CDQ:
            case ZYDIS_MNEMONIC_CQO:
                ok = liftCbwFamily(m);
                break;
            case ZYDIS_MNEMONIC_LEAVE:
                ok = liftLeave();
                break;
            case ZYDIS_MNEMONIC_NOP:
            case ZYDIS_MNEMONIC_ENDBR32:
            case ZYDIS_MNEMONIC_ENDBR64:
            case ZYDIS_MNEMONIC_PAUSE:
                // No register-visible effect: empty stmts + Fall.
                ok = true;
                break;
            case ZYDIS_MNEMONIC_XTEST:
                // RTM transaction-state test: ZF = 1 when NOT executing
                // transactionally. The decompiler models no HTM state —
                // ZF is genuinely dynamic here (glibc uses it to skip
                // vzeroupper inside transactions), so opaque.
                assignFlag(kFlagZF, Expr::makeOpaque());
                ok = true;
                break;
            case ZYDIS_MNEMONIC_INCSSPD:
            case ZYDIS_MNEMONIC_INCSSPQ:
            case ZYDIS_MNEMONIC_RSTORSSP:
                // CET shadow-stack pointer adjustment / token restore:
                // the shadow stack is not application-visible state in
                // this model — no register-visible effect.
                ok = true;
                break;
            case ZYDIS_MNEMONIC_STMXCSR: {
                // Store MXCSR: the control word is unmodeled (same
                // convention as fxsave) — the architectural reset image
                // 0x1F80 is the honest constant.
                const ZydisDecodedOperand* mem = explicitMem();
                if (mem && writeMem(*mem, imm(0x1F80), 32)) ok = true;
                break;
            }
            case ZYDIS_MNEMONIC_LDMXCSR:
                // Load MXCSR: control state is unmodeled — no effect.
                ok = true;
                break;
            case ZYDIS_MNEMONIC_RDSSPD:
            case ZYDIS_MNEMONIC_RDSSPQ: {
                // Read the shadow-stack pointer into a register: the
                // value is kernel-managed and unknowable here — opaque.
                if (vis.size() != 1) break;
                const ZydisDecodedOperand& d = *vis[0];
                if (d.type != ZYDIS_OPERAND_TYPE_REGISTER) break;
                const uint32_t id = gprId(d.reg.value);
                if (id == 0) break;
                const int w = widthOf(d);
                if (w != 32 && w != 64) break;
                writeGpr(id, Expr::makeOpaque(), w);
                ok = true;
                break;
            }
            case ZYDIS_MNEMONIC_CLC:
                assignFlag(kFlagCF, imm(0));
                ok = true;
                break;
            case ZYDIS_MNEMONIC_STC:
                assignFlag(kFlagCF, imm(1));
                ok = true;
                break;
            case ZYDIS_MNEMONIC_CMC:
                assignFlag(kFlagCF, logXor(flagVal(kFlagCF), imm(1)));
                ok = true;
                break;
            case ZYDIS_MNEMONIC_CLD:
                assignFlag(kFlagDF, imm(0));
                ok = true;
                break;
            case ZYDIS_MNEMONIC_STD:
                assignFlag(kFlagDF, imm(1));
                ok = true;
                break;
            case ZYDIS_MNEMONIC_PUSHF:
            case ZYDIS_MNEMONIC_PUSHFD:
            case ZYDIS_MNEMONIC_PUSHFQ:
                ok = liftPushPopFlags(true);
                break;
            case ZYDIS_MNEMONIC_POPF:
            case ZYDIS_MNEMONIC_POPFD:
            case ZYDIS_MNEMONIC_POPFQ:
                ok = liftPushPopFlags(false);
                break;
            case ZYDIS_MNEMONIC_BSF:
            case ZYDIS_MNEMONIC_BSR:
            case ZYDIS_MNEMONIC_TZCNT:
            case ZYDIS_MNEMONIC_LZCNT:
            case ZYDIS_MNEMONIC_POPCNT:
                ok = liftBitScan(m);
                break;
            case ZYDIS_MNEMONIC_BSWAP:
                ok = liftBswap();
                break;
            case ZYDIS_MNEMONIC_XADD:
                ok = liftXadd();
                break;
            case ZYDIS_MNEMONIC_CMPXCHG:
                ok = liftCmpxchg();
                break;
            case ZYDIS_MNEMONIC_ROL:
            case ZYDIS_MNEMONIC_ROR:
                ok = liftRotate(m);
                break;
            case ZYDIS_MNEMONIC_RCL:
            case ZYDIS_MNEMONIC_RCR:
                ok = liftRotateCarry(m);
                break;
            case ZYDIS_MNEMONIC_SHLD:
            case ZYDIS_MNEMONIC_SHRD:
                ok = liftShiftDouble(m);
                break;
            case ZYDIS_MNEMONIC_MUL:
            case ZYDIS_MNEMONIC_DIV:
            case ZYDIS_MNEMONIC_IDIV:
                ok = liftMulDiv(m);
                break;
            case ZYDIS_MNEMONIC_BT:
            case ZYDIS_MNEMONIC_BTS:
            case ZYDIS_MNEMONIC_BTR:
            case ZYDIS_MNEMONIC_BTC:
                ok = liftBitOp(m);
                break;
            // String ops: all operands hidden/implicit -> liftString.
            // MOVSD is shared with the SSE scalar move; the string form
            // has no explicit operands, the SSE form has two.
            case ZYDIS_MNEMONIC_MOVSB:
            case ZYDIS_MNEMONIC_MOVSW:
            case ZYDIS_MNEMONIC_MOVSQ:
            case ZYDIS_MNEMONIC_STOSB:
            case ZYDIS_MNEMONIC_STOSW:
            case ZYDIS_MNEMONIC_STOSD:
            case ZYDIS_MNEMONIC_STOSQ:
            case ZYDIS_MNEMONIC_LODSB:
            case ZYDIS_MNEMONIC_LODSW:
            case ZYDIS_MNEMONIC_LODSD:
            case ZYDIS_MNEMONIC_LODSQ:
            case ZYDIS_MNEMONIC_SCASB:
            case ZYDIS_MNEMONIC_SCASW:
            case ZYDIS_MNEMONIC_SCASD:
            case ZYDIS_MNEMONIC_SCASQ:
            case ZYDIS_MNEMONIC_CMPSB:
            case ZYDIS_MNEMONIC_CMPSW:
            case ZYDIS_MNEMONIC_CMPSD:
            case ZYDIS_MNEMONIC_CMPSQ:
                ok = liftString(m);
                break;
            case ZYDIS_MNEMONIC_MOVSD:
                ok = vis.empty() ? liftString(m) : liftXmmMove(m);
                break;
            case ZYDIS_MNEMONIC_MOVSS:
            case ZYDIS_MNEMONIC_MOVUPS:
            case ZYDIS_MNEMONIC_MOVUPD:
            case ZYDIS_MNEMONIC_MOVAPS:
            case ZYDIS_MNEMONIC_MOVAPD:
            case ZYDIS_MNEMONIC_MOVDQA:
            case ZYDIS_MNEMONIC_MOVDQU:
            case ZYDIS_MNEMONIC_MOVD:
            case ZYDIS_MNEMONIC_MOVQ:
            case ZYDIS_MNEMONIC_MOVNTSS:
            case ZYDIS_MNEMONIC_MOVNTSD:
            case ZYDIS_MNEMONIC_MOVNTDQ:
            case ZYDIS_MNEMONIC_MOVNTPS:
            case ZYDIS_MNEMONIC_MOVNTPD:
            case ZYDIS_MNEMONIC_MOVNTDQA:
            case ZYDIS_MNEMONIC_MOVNTQ:
            case ZYDIS_MNEMONIC_LDDQU:
            case ZYDIS_MNEMONIC_VMOVSS:
            case ZYDIS_MNEMONIC_VMOVSD:
            case ZYDIS_MNEMONIC_VMOVUPS:
            case ZYDIS_MNEMONIC_VMOVUPD:
            case ZYDIS_MNEMONIC_VMOVAPS:
            case ZYDIS_MNEMONIC_VMOVAPD:
            case ZYDIS_MNEMONIC_VMOVDQA:
            case ZYDIS_MNEMONIC_VMOVDQU:
            case ZYDIS_MNEMONIC_VMOVD:
            case ZYDIS_MNEMONIC_VMOVQ:
            case ZYDIS_MNEMONIC_VMOVNTDQ:
            case ZYDIS_MNEMONIC_VMOVNTDQA:
            case ZYDIS_MNEMONIC_VMOVNTPD:
            case ZYDIS_MNEMONIC_VMOVNTPS:
                ok = liftXmmMove(m);
                break;
            // ---- SSE/AVX scalar FP ----
            case ZYDIS_MNEMONIC_ADDSS:
            case ZYDIS_MNEMONIC_ADDSD:
            case ZYDIS_MNEMONIC_SUBSS:
            case ZYDIS_MNEMONIC_SUBSD:
            case ZYDIS_MNEMONIC_MULSS:
            case ZYDIS_MNEMONIC_MULSD:
            case ZYDIS_MNEMONIC_DIVSS:
            case ZYDIS_MNEMONIC_DIVSD:
            case ZYDIS_MNEMONIC_MINSS:
            case ZYDIS_MNEMONIC_MINSD:
            case ZYDIS_MNEMONIC_MAXSS:
            case ZYDIS_MNEMONIC_MAXSD:
            case ZYDIS_MNEMONIC_SQRTSS:
            case ZYDIS_MNEMONIC_SQRTSD:
            case ZYDIS_MNEMONIC_VADDSS:
            case ZYDIS_MNEMONIC_VADDSD:
            case ZYDIS_MNEMONIC_VSUBSS:
            case ZYDIS_MNEMONIC_VSUBSD:
            case ZYDIS_MNEMONIC_VMULSS:
            case ZYDIS_MNEMONIC_VMULSD:
            case ZYDIS_MNEMONIC_VDIVSS:
            case ZYDIS_MNEMONIC_VDIVSD:
            case ZYDIS_MNEMONIC_VMINSS:
            case ZYDIS_MNEMONIC_VMINSD:
            case ZYDIS_MNEMONIC_VMAXSS:
            case ZYDIS_MNEMONIC_VMAXSD:
            case ZYDIS_MNEMONIC_VSQRTSS:
            case ZYDIS_MNEMONIC_VSQRTSD:
                ok = liftSseFpScalar(m);
                break;
            // ---- SSE compares with flags ----
            case ZYDIS_MNEMONIC_UCOMISS:
            case ZYDIS_MNEMONIC_UCOMISD:
            case ZYDIS_MNEMONIC_COMISS:
            case ZYDIS_MNEMONIC_COMISD:
            case ZYDIS_MNEMONIC_VUCOMISS:
            case ZYDIS_MNEMONIC_VUCOMISD:
            case ZYDIS_MNEMONIC_VCOMISS:
            case ZYDIS_MNEMONIC_VCOMISD:
                ok = liftSseFpCmp(m);
                break;
            // ---- int <-> FP conversions ----
            case ZYDIS_MNEMONIC_CVTSI2SS:
            case ZYDIS_MNEMONIC_CVTSI2SD:
            case ZYDIS_MNEMONIC_CVTSS2SI:
            case ZYDIS_MNEMONIC_CVTSD2SI:
            case ZYDIS_MNEMONIC_CVTTSS2SI:
            case ZYDIS_MNEMONIC_CVTTSD2SI:
            case ZYDIS_MNEMONIC_VCVTSI2SS:
            case ZYDIS_MNEMONIC_VCVTSI2SD:
            case ZYDIS_MNEMONIC_VCVTSS2SI:
            case ZYDIS_MNEMONIC_VCVTSD2SI:
            case ZYDIS_MNEMONIC_VCVTTSS2SI:
            case ZYDIS_MNEMONIC_VCVTTSD2SI:
                ok = liftSseCvt(m);
                break;
            // ---- packed integer ALU ----
            case ZYDIS_MNEMONIC_PADDB:
            case ZYDIS_MNEMONIC_PADDW:
            case ZYDIS_MNEMONIC_PADDD:
            case ZYDIS_MNEMONIC_PADDQ:
            case ZYDIS_MNEMONIC_PSUBB:
            case ZYDIS_MNEMONIC_PSUBW:
            case ZYDIS_MNEMONIC_PSUBD:
            case ZYDIS_MNEMONIC_PSUBQ:
            case ZYDIS_MNEMONIC_PCMPEQB:
            case ZYDIS_MNEMONIC_PCMPEQW:
            case ZYDIS_MNEMONIC_PCMPEQD:
            case ZYDIS_MNEMONIC_PCMPEQQ:
            case ZYDIS_MNEMONIC_PCMPGTB:
            case ZYDIS_MNEMONIC_PCMPGTW:
            case ZYDIS_MNEMONIC_PCMPGTD:
            case ZYDIS_MNEMONIC_PCMPGTQ:
            case ZYDIS_MNEMONIC_VPADDB:
            case ZYDIS_MNEMONIC_VPADDW:
            case ZYDIS_MNEMONIC_VPADDD:
            case ZYDIS_MNEMONIC_VPADDQ:
            case ZYDIS_MNEMONIC_VPSUBB:
            case ZYDIS_MNEMONIC_VPSUBW:
            case ZYDIS_MNEMONIC_VPSUBD:
            case ZYDIS_MNEMONIC_VPSUBQ:
            case ZYDIS_MNEMONIC_VPCMPEQB:
            case ZYDIS_MNEMONIC_VPCMPEQW:
            case ZYDIS_MNEMONIC_VPCMPEQD:
            case ZYDIS_MNEMONIC_VPCMPEQQ:
            case ZYDIS_MNEMONIC_VPCMPGTB:
            case ZYDIS_MNEMONIC_VPCMPGTW:
            case ZYDIS_MNEMONIC_VPCMPGTD:
            case ZYDIS_MNEMONIC_VPCMPGTQ:
            // saturating add/sub (MMX mm + SSE2/VEX xmm)
            case ZYDIS_MNEMONIC_PADDSB:
            case ZYDIS_MNEMONIC_PADDSW:
            case ZYDIS_MNEMONIC_PADDUSB:
            case ZYDIS_MNEMONIC_PADDUSW:
            case ZYDIS_MNEMONIC_PSUBSB:
            case ZYDIS_MNEMONIC_PSUBSW:
            case ZYDIS_MNEMONIC_PSUBUSB:
            case ZYDIS_MNEMONIC_PSUBUSW:
            case ZYDIS_MNEMONIC_VPADDSB:
            case ZYDIS_MNEMONIC_VPADDSW:
            case ZYDIS_MNEMONIC_VPADDUSB:
            case ZYDIS_MNEMONIC_VPADDUSW:
            case ZYDIS_MNEMONIC_VPSUBSB:
            case ZYDIS_MNEMONIC_VPSUBSW:
            case ZYDIS_MNEMONIC_VPSUBUSB:
            case ZYDIS_MNEMONIC_VPSUBUSW:
                ok = liftSimdAlu(m);
                break;
            // ---- packed bitwise logic (MMX mm + SSE/VEX xmm) ----
            case ZYDIS_MNEMONIC_PAND:
            case ZYDIS_MNEMONIC_PANDN:
            case ZYDIS_MNEMONIC_POR:
            case ZYDIS_MNEMONIC_PXOR:
            case ZYDIS_MNEMONIC_VPAND:
            case ZYDIS_MNEMONIC_VPANDN:
            case ZYDIS_MNEMONIC_VPOR:
            case ZYDIS_MNEMONIC_VPXOR:
                ok = liftSimdLogic(m);
                break;
            // ---- packed multiplies (MMX mm + SSE2 xmm) ----
            case ZYDIS_MNEMONIC_PMULLW:
            case ZYDIS_MNEMONIC_PMULHW:
            case ZYDIS_MNEMONIC_PMULHUW:
            case ZYDIS_MNEMONIC_PMULUDQ:
            case ZYDIS_MNEMONIC_VPMULLW:
            case ZYDIS_MNEMONIC_VPMULHW:
            case ZYDIS_MNEMONIC_VPMULHUW:
            case ZYDIS_MNEMONIC_VPMULUDQ:
            case ZYDIS_MNEMONIC_PMULHRSW:
            case ZYDIS_MNEMONIC_VPMULHRSW:
                ok = liftMmxMul(m);
                break;
            // ---- MMX dword shuffle ----
            case ZYDIS_MNEMONIC_PSHUFW:
                ok = liftPshufw();
                break;
            // ---- packed shifts ----
            case ZYDIS_MNEMONIC_PSLLW:
            case ZYDIS_MNEMONIC_PSLLD:
            case ZYDIS_MNEMONIC_PSLLQ:
            case ZYDIS_MNEMONIC_PSRLW:
            case ZYDIS_MNEMONIC_PSRLD:
            case ZYDIS_MNEMONIC_PSRLQ:
            case ZYDIS_MNEMONIC_PSRAW:
            case ZYDIS_MNEMONIC_PSRAD:
            case ZYDIS_MNEMONIC_PSLLDQ:
            case ZYDIS_MNEMONIC_PSRLDQ:
            case ZYDIS_MNEMONIC_VPSLLW:
            case ZYDIS_MNEMONIC_VPSLLD:
            case ZYDIS_MNEMONIC_VPSLLQ:
            case ZYDIS_MNEMONIC_VPSRLW:
            case ZYDIS_MNEMONIC_VPSRLD:
            case ZYDIS_MNEMONIC_VPSRLQ:
            case ZYDIS_MNEMONIC_VPSRAW:
            case ZYDIS_MNEMONIC_VPSRAD:
            case ZYDIS_MNEMONIC_VPSLLDQ:
            case ZYDIS_MNEMONIC_VPSRLDQ:
                ok = (m == ZYDIS_MNEMONIC_PSLLDQ ||
                      m == ZYDIS_MNEMONIC_PSRLDQ ||
                      m == ZYDIS_MNEMONIC_VPSLLDQ ||
                      m == ZYDIS_MNEMONIC_VPSRLDQ)
                         ? liftSimdByteShift(m)
                         : liftSimdShift(m);
                break;
            // ---- AVX2 per-lane variable shifts ----
            case ZYDIS_MNEMONIC_VPSLLVD:
            case ZYDIS_MNEMONIC_VPSLLVQ:
            case ZYDIS_MNEMONIC_VPSRLVD:
            case ZYDIS_MNEMONIC_VPSRLVQ:
            case ZYDIS_MNEMONIC_VPSRAVD:
                ok = liftSimdVarShift(m);
                break;
            // ---- punpck* ----
            case ZYDIS_MNEMONIC_PUNPCKLBW:
            case ZYDIS_MNEMONIC_PUNPCKLWD:
            case ZYDIS_MNEMONIC_PUNPCKLDQ:
            case ZYDIS_MNEMONIC_PUNPCKLQDQ:
            case ZYDIS_MNEMONIC_PUNPCKHBW:
            case ZYDIS_MNEMONIC_PUNPCKHWD:
            case ZYDIS_MNEMONIC_PUNPCKHDQ:
            case ZYDIS_MNEMONIC_PUNPCKHQDQ:
            case ZYDIS_MNEMONIC_VPUNPCKLBW:
            case ZYDIS_MNEMONIC_VPUNPCKLWD:
            case ZYDIS_MNEMONIC_VPUNPCKLDQ:
            case ZYDIS_MNEMONIC_VPUNPCKLQDQ:
            case ZYDIS_MNEMONIC_VPUNPCKHBW:
            case ZYDIS_MNEMONIC_VPUNPCKHWD:
            case ZYDIS_MNEMONIC_VPUNPCKHDQ:
            case ZYDIS_MNEMONIC_VPUNPCKHQDQ:
                ok = liftSimdUnpack(m);
                break;
            // ---- shuffles ----
            case ZYDIS_MNEMONIC_PSHUFD:
            case ZYDIS_MNEMONIC_PSHUFLW:
            case ZYDIS_MNEMONIC_PSHUFHW:
            case ZYDIS_MNEMONIC_SHUFPS:
            case ZYDIS_MNEMONIC_SHUFPD:
            case ZYDIS_MNEMONIC_VPSHUFD:
            case ZYDIS_MNEMONIC_VPSHUFLW:
            case ZYDIS_MNEMONIC_VPSHUFHW:
            case ZYDIS_MNEMONIC_VSHUFPS:
            case ZYDIS_MNEMONIC_VSHUFPD:
                ok = liftSimdShuffle(m);
                break;
            // ---- movhlps / movlhps ----
            case ZYDIS_MNEMONIC_MOVHLPS:
            case ZYDIS_MNEMONIC_MOVLHPS:
                ok = liftMovHL(m);
                break;
            case ZYDIS_MNEMONIC_MOVHPS:
            case ZYDIS_MNEMONIC_MOVHPD:
            case ZYDIS_MNEMONIC_MOVLPS:
            case ZYDIS_MNEMONIC_MOVLPD:
            case ZYDIS_MNEMONIC_VMOVHPS:
            case ZYDIS_MNEMONIC_VMOVHPD:
            case ZYDIS_MNEMONIC_VMOVLPS:
            case ZYDIS_MNEMONIC_VMOVLPD:
                ok = liftMovHiLo(m);
                break;
            // ---- extract ----
            case ZYDIS_MNEMONIC_EXTRACTPS:
            case ZYDIS_MNEMONIC_VEXTRACTPS:
            case ZYDIS_MNEMONIC_PEXTRB:
            case ZYDIS_MNEMONIC_PEXTRW:
            case ZYDIS_MNEMONIC_PEXTRD:
            case ZYDIS_MNEMONIC_PEXTRQ:
            case ZYDIS_MNEMONIC_VPEXTRB:
            case ZYDIS_MNEMONIC_VPEXTRW:
            case ZYDIS_MNEMONIC_VPEXTRD:
            case ZYDIS_MNEMONIC_VPEXTRQ:
                ok = liftSimdExtract(m);
                break;
            // ---- insert ----
            case ZYDIS_MNEMONIC_INSERTPS:
            case ZYDIS_MNEMONIC_VINSERTPS:
            case ZYDIS_MNEMONIC_PINSRW:
            case ZYDIS_MNEMONIC_PINSRB:
            case ZYDIS_MNEMONIC_PINSRD:
            case ZYDIS_MNEMONIC_PINSRQ:
            case ZYDIS_MNEMONIC_VPINSRW:
            case ZYDIS_MNEMONIC_VPINSRB:
            case ZYDIS_MNEMONIC_VPINSRD:
            case ZYDIS_MNEMONIC_VPINSRQ:
                ok = liftSimdInsert(m);
                break;
            // ---- 128-bit lane permute/insert/extract (AVX2) ----
            case ZYDIS_MNEMONIC_VPERM2I128:
            case ZYDIS_MNEMONIC_VPERM2F128:
            case ZYDIS_MNEMONIC_VINSERTI128:
            case ZYDIS_MNEMONIC_VINSERTF128:
            case ZYDIS_MNEMONIC_VEXTRACTI128:
            case ZYDIS_MNEMONIC_VEXTRACTF128:
                ok = liftSimdLane128(m);
                break;
            // ---- element permutes (AVX2) ----
            case ZYDIS_MNEMONIC_VPERMD:
            case ZYDIS_MNEMONIC_VPERMPS:
            case ZYDIS_MNEMONIC_VPERMPD:
            case ZYDIS_MNEMONIC_VPERMQ:
                ok = liftSimdPermute(m);
                break;
            case ZYDIS_MNEMONIC_VPERMILPS:
            case ZYDIS_MNEMONIC_VPERMILPD:
                ok = liftSimdPermil(m);
                break;
            // ---- horizontal add/sub ----
            case ZYDIS_MNEMONIC_PHADDW:
            case ZYDIS_MNEMONIC_PHADDD:
            case ZYDIS_MNEMONIC_PHADDSW:
            case ZYDIS_MNEMONIC_PHSUBW:
            case ZYDIS_MNEMONIC_PHSUBD:
            case ZYDIS_MNEMONIC_PHSUBSW:
            case ZYDIS_MNEMONIC_VPHADDW:
            case ZYDIS_MNEMONIC_VPHADDD:
            case ZYDIS_MNEMONIC_VPHADDSW:
            case ZYDIS_MNEMONIC_VPHSUBW:
            case ZYDIS_MNEMONIC_VPHSUBD:
            case ZYDIS_MNEMONIC_VPHSUBSW:
                ok = liftSimdHoriz(m);
                break;
            // ---- movmsk ----
            case ZYDIS_MNEMONIC_MOVMSKPS:
            case ZYDIS_MNEMONIC_MOVMSKPD:
            case ZYDIS_MNEMONIC_VMOVMSKPS:
            case ZYDIS_MNEMONIC_VMOVMSKPD:
                ok = liftMovmsk(m);
                break;
            // ---- AVX2 gather (per-lane masked loads; scatter is
            // AVX-512-only and already rejected via EVEX) ----
            case ZYDIS_MNEMONIC_VPGATHERDD:
            case ZYDIS_MNEMONIC_VPGATHERDQ:
            case ZYDIS_MNEMONIC_VPGATHERQD:
            case ZYDIS_MNEMONIC_VPGATHERQQ:
            case ZYDIS_MNEMONIC_VGATHERDPS:
            case ZYDIS_MNEMONIC_VGATHERDPD:
            case ZYDIS_MNEMONIC_VGATHERQPS:
            case ZYDIS_MNEMONIC_VGATHERQPD:
                ok = liftGather(m);
                break;
            // ---- packed FP ----
            case ZYDIS_MNEMONIC_ADDPS:
            case ZYDIS_MNEMONIC_ADDPD:
            case ZYDIS_MNEMONIC_SUBPS:
            case ZYDIS_MNEMONIC_SUBPD:
            case ZYDIS_MNEMONIC_MULPS:
            case ZYDIS_MNEMONIC_MULPD:
            case ZYDIS_MNEMONIC_DIVPS:
            case ZYDIS_MNEMONIC_DIVPD:
            case ZYDIS_MNEMONIC_MINPS:
            case ZYDIS_MNEMONIC_MINPD:
            case ZYDIS_MNEMONIC_MAXPS:
            case ZYDIS_MNEMONIC_MAXPD:
            case ZYDIS_MNEMONIC_SQRTPS:
            case ZYDIS_MNEMONIC_SQRTPD:
            case ZYDIS_MNEMONIC_ANDPS:
            case ZYDIS_MNEMONIC_ANDPD:
            case ZYDIS_MNEMONIC_ANDNPS:
            case ZYDIS_MNEMONIC_ANDNPD:
            case ZYDIS_MNEMONIC_ORPS:
            case ZYDIS_MNEMONIC_ORPD:
            case ZYDIS_MNEMONIC_XORPS:
            case ZYDIS_MNEMONIC_XORPD:
            case ZYDIS_MNEMONIC_VADDPS:
            case ZYDIS_MNEMONIC_VADDPD:
            case ZYDIS_MNEMONIC_VSUBPS:
            case ZYDIS_MNEMONIC_VSUBPD:
            case ZYDIS_MNEMONIC_VMULPS:
            case ZYDIS_MNEMONIC_VMULPD:
            case ZYDIS_MNEMONIC_VDIVPS:
            case ZYDIS_MNEMONIC_VDIVPD:
            case ZYDIS_MNEMONIC_VMINPS:
            case ZYDIS_MNEMONIC_VMINPD:
            case ZYDIS_MNEMONIC_VMAXPS:
            case ZYDIS_MNEMONIC_VMAXPD:
            case ZYDIS_MNEMONIC_VSQRTPS:
            case ZYDIS_MNEMONIC_VSQRTPD:
            case ZYDIS_MNEMONIC_VANDPS:
            case ZYDIS_MNEMONIC_VANDPD:
            case ZYDIS_MNEMONIC_VANDNPS:
            case ZYDIS_MNEMONIC_VANDNPD:
            case ZYDIS_MNEMONIC_VORPS:
            case ZYDIS_MNEMONIC_VORPD:
            case ZYDIS_MNEMONIC_VXORPS:
            case ZYDIS_MNEMONIC_VXORPD:
                ok = liftSimdFp(m);
                break;
            // ---- broadcasts (VEX.128/.256) ----
            case ZYDIS_MNEMONIC_VBROADCASTSS:
            case ZYDIS_MNEMONIC_VBROADCASTSD:
            case ZYDIS_MNEMONIC_VBROADCASTI128:
            case ZYDIS_MNEMONIC_VPBROADCASTB:
            case ZYDIS_MNEMONIC_VPBROADCASTW:
            case ZYDIS_MNEMONIC_VPBROADCASTD:
            case ZYDIS_MNEMONIC_VPBROADCASTQ:
                ok = liftSimdBroadcast(m);
                break;
            // ---- pmovmskb ----
            case ZYDIS_MNEMONIC_PMOVMSKB:
            case ZYDIS_MNEMONIC_VPMOVMSKB:
                ok = liftPmovmskb(m);
                break;
            // ---- integer gaps ----
            case ZYDIS_MNEMONIC_MOVBE:
                ok = liftMovbe();
                break;
            case ZYDIS_MNEMONIC_CRC32:
                ok = liftCrc32();
                break;
            case ZYDIS_MNEMONIC_RDPID:
                ok = liftRdpid();
                break;
            case ZYDIS_MNEMONIC_CPUID:
                ok = liftCpuid();
                break;
            case ZYDIS_MNEMONIC_XGETBV:
                ok = liftXgetbv();
                break;
            case ZYDIS_MNEMONIC_CMPXCHG16B:
                ok = liftCmpxchg16b();
                break;
            case ZYDIS_MNEMONIC_CMPXCHG8B:
                ok = liftCmpxchg8b();
                break;
            // ---- BMI1/BMI2 ----
            case ZYDIS_MNEMONIC_ANDN:
            case ZYDIS_MNEMONIC_BZHI:
            case ZYDIS_MNEMONIC_BEXTR:
            case ZYDIS_MNEMONIC_SHLX:
            case ZYDIS_MNEMONIC_SHRX:
            case ZYDIS_MNEMONIC_SARX:
            case ZYDIS_MNEMONIC_PDEP:
            case ZYDIS_MNEMONIC_PEXT:
            case ZYDIS_MNEMONIC_BLSR:
            case ZYDIS_MNEMONIC_BLSMSK:
            case ZYDIS_MNEMONIC_BLSI:
            case ZYDIS_MNEMONIC_MULX:
            case ZYDIS_MNEMONIC_RORX:
                ok = liftBmi(m);
                break;
            // ---- SSE4.1/4.2 + SSSE3 packed int ----
            case ZYDIS_MNEMONIC_PTEST:
            case ZYDIS_MNEMONIC_VPTEST:
                ok = liftPtest(m);
                break;
            case ZYDIS_MNEMONIC_PHMINPOSUW:
            case ZYDIS_MNEMONIC_VPHMINPOSUW:
                ok = liftPhminposuw(m);
                break;
            case ZYDIS_MNEMONIC_PSADBW:
            case ZYDIS_MNEMONIC_VPSADBW:
                ok = liftPsadbw(m);
                break;
            case ZYDIS_MNEMONIC_MASKMOVQ:
            case ZYDIS_MNEMONIC_MASKMOVDQU:
                ok = liftMaskmov(m);
                break;
            case ZYDIS_MNEMONIC_PSHUFB:
            case ZYDIS_MNEMONIC_VPSHUFB:
                ok = liftPshufb(m);
                break;
            case ZYDIS_MNEMONIC_PALIGNR:
            case ZYDIS_MNEMONIC_VPALIGNR:
                ok = liftPalignr(m);
                break;
            case ZYDIS_MNEMONIC_PCMPISTRI:
            case ZYDIS_MNEMONIC_VPCMPISTRI:
                ok = liftPcmpistri(m);
                break;
            case ZYDIS_MNEMONIC_PMINUB:
            case ZYDIS_MNEMONIC_VPMINUB:
            case ZYDIS_MNEMONIC_PMINUW:
            case ZYDIS_MNEMONIC_VPMINUW:
            case ZYDIS_MNEMONIC_PMINUD:
            case ZYDIS_MNEMONIC_VPMINUD:
            case ZYDIS_MNEMONIC_PMAXUB:
            case ZYDIS_MNEMONIC_VPMAXUB:
            case ZYDIS_MNEMONIC_PMAXUW:
            case ZYDIS_MNEMONIC_VPMAXUW:
            case ZYDIS_MNEMONIC_PMAXUD:
            case ZYDIS_MNEMONIC_VPMAXUD:
            case ZYDIS_MNEMONIC_PMINSB:
            case ZYDIS_MNEMONIC_VPMINSB:
            case ZYDIS_MNEMONIC_PMINSW:
            case ZYDIS_MNEMONIC_VPMINSW:
            case ZYDIS_MNEMONIC_PMINSD:
            case ZYDIS_MNEMONIC_VPMINSD:
            case ZYDIS_MNEMONIC_PMAXSB:
            case ZYDIS_MNEMONIC_VPMAXSB:
            case ZYDIS_MNEMONIC_PMAXSW:
            case ZYDIS_MNEMONIC_VPMAXSW:
            case ZYDIS_MNEMONIC_PMAXSD:
            case ZYDIS_MNEMONIC_VPMAXSD:
            case ZYDIS_MNEMONIC_PAVGB:
            case ZYDIS_MNEMONIC_VPAVGB:
            case ZYDIS_MNEMONIC_PAVGW:
            case ZYDIS_MNEMONIC_VPAVGW:
                ok = liftSimdMinMax(m);
                break;
            case ZYDIS_MNEMONIC_PMOVSXBW:
            case ZYDIS_MNEMONIC_VPMOVSXBW:
            case ZYDIS_MNEMONIC_PMOVSXBD:
            case ZYDIS_MNEMONIC_VPMOVSXBD:
            case ZYDIS_MNEMONIC_PMOVSXBQ:
            case ZYDIS_MNEMONIC_VPMOVSXBQ:
            case ZYDIS_MNEMONIC_PMOVSXWD:
            case ZYDIS_MNEMONIC_VPMOVSXWD:
            case ZYDIS_MNEMONIC_PMOVSXWQ:
            case ZYDIS_MNEMONIC_VPMOVSXWQ:
            case ZYDIS_MNEMONIC_PMOVSXDQ:
            case ZYDIS_MNEMONIC_VPMOVSXDQ:
            case ZYDIS_MNEMONIC_PMOVZXBW:
            case ZYDIS_MNEMONIC_VPMOVZXBW:
            case ZYDIS_MNEMONIC_PMOVZXBD:
            case ZYDIS_MNEMONIC_VPMOVZXBD:
            case ZYDIS_MNEMONIC_PMOVZXBQ:
            case ZYDIS_MNEMONIC_VPMOVZXBQ:
            case ZYDIS_MNEMONIC_PMOVZXWD:
            case ZYDIS_MNEMONIC_VPMOVZXWD:
            case ZYDIS_MNEMONIC_PMOVZXWQ:
            case ZYDIS_MNEMONIC_VPMOVZXWQ:
            case ZYDIS_MNEMONIC_PMOVZXDQ:
            case ZYDIS_MNEMONIC_VPMOVZXDQ:
                ok = liftSimdExtend(m);
                break;
            case ZYDIS_MNEMONIC_PACKSSWB:
            case ZYDIS_MNEMONIC_VPACKSSWB:
            case ZYDIS_MNEMONIC_PACKSSDW:
            case ZYDIS_MNEMONIC_VPACKSSDW:
            case ZYDIS_MNEMONIC_PACKUSWB:
            case ZYDIS_MNEMONIC_VPACKUSWB:
            case ZYDIS_MNEMONIC_PACKUSDW:
            case ZYDIS_MNEMONIC_VPACKUSDW:
                ok = liftSimdPack(m);
                break;
            case ZYDIS_MNEMONIC_PABSB:
            case ZYDIS_MNEMONIC_VPABSB:
            case ZYDIS_MNEMONIC_PABSW:
            case ZYDIS_MNEMONIC_VPABSW:
            case ZYDIS_MNEMONIC_PABSD:
            case ZYDIS_MNEMONIC_VPABSD:
            case ZYDIS_MNEMONIC_PSIGNB:
            case ZYDIS_MNEMONIC_VPSIGNB:
            case ZYDIS_MNEMONIC_PSIGNW:
            case ZYDIS_MNEMONIC_VPSIGNW:
            case ZYDIS_MNEMONIC_PSIGND:
            case ZYDIS_MNEMONIC_VPSIGND:
            case ZYDIS_MNEMONIC_PMADDWD:
            case ZYDIS_MNEMONIC_VPMADDWD:
            case ZYDIS_MNEMONIC_PMADDUBSW:
            case ZYDIS_MNEMONIC_VPMADDUBSW:
                ok = liftSimdMisc(m);
                break;
            // ---- FP<->FP / int<->FP packed conversions ----
            case ZYDIS_MNEMONIC_CVTSS2SD:
            case ZYDIS_MNEMONIC_VCVTSS2SD:
            case ZYDIS_MNEMONIC_CVTSD2SS:
            case ZYDIS_MNEMONIC_VCVTSD2SS:
            case ZYDIS_MNEMONIC_CVTPS2PD:
            case ZYDIS_MNEMONIC_VCVTPS2PD:
            case ZYDIS_MNEMONIC_CVTPD2PS:
            case ZYDIS_MNEMONIC_VCVTPD2PS:
            case ZYDIS_MNEMONIC_CVTDQ2PS:
            case ZYDIS_MNEMONIC_VCVTDQ2PS:
            case ZYDIS_MNEMONIC_CVTPS2DQ:
            case ZYDIS_MNEMONIC_VCVTPS2DQ:
            case ZYDIS_MNEMONIC_CVTTPS2DQ:
            case ZYDIS_MNEMONIC_VCVTTPS2DQ:
            case ZYDIS_MNEMONIC_CVTDQ2PD:
            case ZYDIS_MNEMONIC_VCVTDQ2PD:
            case ZYDIS_MNEMONIC_CVTPD2DQ:
            case ZYDIS_MNEMONIC_VCVTPD2DQ:
            case ZYDIS_MNEMONIC_CVTTPD2DQ:
            case ZYDIS_MNEMONIC_VCVTTPD2DQ:
                ok = liftSseCvtPack(m);
                break;
            // ---- x87 FPU ----
            case ZYDIS_MNEMONIC_FLD:
            case ZYDIS_MNEMONIC_FLD1:
            case ZYDIS_MNEMONIC_FLDZ:
            case ZYDIS_MNEMONIC_FLDPI:
            case ZYDIS_MNEMONIC_FLDL2E:
            case ZYDIS_MNEMONIC_FLDL2T:
            case ZYDIS_MNEMONIC_FLDLG2:
            case ZYDIS_MNEMONIC_FILD:
            case ZYDIS_MNEMONIC_FST:
            case ZYDIS_MNEMONIC_FSTP:
            case ZYDIS_MNEMONIC_FSTPNCE:
            case ZYDIS_MNEMONIC_FIST:
            case ZYDIS_MNEMONIC_FISTP:
            case ZYDIS_MNEMONIC_FISTTP:
            case ZYDIS_MNEMONIC_FADD:
            case ZYDIS_MNEMONIC_FADDP:
            case ZYDIS_MNEMONIC_FSUB:
            case ZYDIS_MNEMONIC_FSUBP:
            case ZYDIS_MNEMONIC_FSUBR:
            case ZYDIS_MNEMONIC_FSUBRP:
            case ZYDIS_MNEMONIC_FMUL:
            case ZYDIS_MNEMONIC_FMULP:
            case ZYDIS_MNEMONIC_FDIV:
            case ZYDIS_MNEMONIC_FDIVP:
            case ZYDIS_MNEMONIC_FDIVR:
            case ZYDIS_MNEMONIC_FDIVRP:
            case ZYDIS_MNEMONIC_FIADD:
            case ZYDIS_MNEMONIC_FISUB:
            case ZYDIS_MNEMONIC_FISUBR:
            case ZYDIS_MNEMONIC_FIMUL:
            case ZYDIS_MNEMONIC_FIDIV:
            case ZYDIS_MNEMONIC_FIDIVR:
            case ZYDIS_MNEMONIC_FCOM:
            case ZYDIS_MNEMONIC_FUCOM:
            case ZYDIS_MNEMONIC_FCOMP:
            case ZYDIS_MNEMONIC_FUCOMP:
            case ZYDIS_MNEMONIC_FCOMPP:
            case ZYDIS_MNEMONIC_FUCOMPP:
            case ZYDIS_MNEMONIC_FICOM:
            case ZYDIS_MNEMONIC_FICOMP:
            case ZYDIS_MNEMONIC_FCOMI:
            case ZYDIS_MNEMONIC_FUCOMI:
            case ZYDIS_MNEMONIC_FCOMIP:
            case ZYDIS_MNEMONIC_FUCOMIP:
            case ZYDIS_MNEMONIC_FCMOVB:
            case ZYDIS_MNEMONIC_FCMOVBE:
            case ZYDIS_MNEMONIC_FCMOVU:
            case ZYDIS_MNEMONIC_FCMOVNE:
            case ZYDIS_MNEMONIC_FCMOVNB:
            case ZYDIS_MNEMONIC_FCMOVNBE:
            case ZYDIS_MNEMONIC_FCMOVNU:
            case ZYDIS_MNEMONIC_FCMOVE:
            case ZYDIS_MNEMONIC_FXCH:
            case ZYDIS_MNEMONIC_FCHS:
            case ZYDIS_MNEMONIC_FABS:
            case ZYDIS_MNEMONIC_FSQRT:
            case ZYDIS_MNEMONIC_FSIN:
            case ZYDIS_MNEMONIC_F2XM1:
            case ZYDIS_MNEMONIC_FCOS:
            case ZYDIS_MNEMONIC_FPREM:
            case ZYDIS_MNEMONIC_FPREM1:
            case ZYDIS_MNEMONIC_FSCALE:
            case ZYDIS_MNEMONIC_FPTAN:
            case ZYDIS_MNEMONIC_FYL2X:
            case ZYDIS_MNEMONIC_FYL2XP1:
            case ZYDIS_MNEMONIC_FPATAN:
            case ZYDIS_MNEMONIC_FINCSTP:
            case ZYDIS_MNEMONIC_FDECSTP:
            case ZYDIS_MNEMONIC_FNINIT:
            case ZYDIS_MNEMONIC_FNSTSW:
            case ZYDIS_MNEMONIC_FNSTCW:
            case ZYDIS_MNEMONIC_FFREE:
            case ZYDIS_MNEMONIC_FFREEP:
            case ZYDIS_MNEMONIC_FXAM:
                ok = liftX87(m);
                break;
            // ---- x87 environment save/restore ----
            case ZYDIS_MNEMONIC_FNSTENV:
            case ZYDIS_MNEMONIC_FNSAVE:
                ok = liftX87EnvSave(m);
                break;
            case ZYDIS_MNEMONIC_FLDENV:
            case ZYDIS_MNEMONIC_FRSTOR:
                ok = liftX87EnvLoad(m);
                break;
            case ZYDIS_MNEMONIC_FXSAVE:
            case ZYDIS_MNEMONIC_FXSAVE64:
            case ZYDIS_MNEMONIC_FXRSTOR:
            case ZYDIS_MNEMONIC_FXRSTOR64:
            case ZYDIS_MNEMONIC_XRSTOR:
            case ZYDIS_MNEMONIC_XRSTOR64:
            case ZYDIS_MNEMONIC_XRSTORS:
            case ZYDIS_MNEMONIC_XRSTORS64:
                ok = liftX87EnvFx(m);
                break;
            // x87 forms with no register-visible effect under the
            // model: fldcw (FCW unmodeled), fnclex (exception flags
            // unmodeled), fnop/fwait, fdisi/feni 8087 nops.
            case ZYDIS_MNEMONIC_FLDCW:
            case ZYDIS_MNEMONIC_FNCLEX:
            case ZYDIS_MNEMONIC_FNOP:
            case ZYDIS_MNEMONIC_FWAIT:
            case ZYDIS_MNEMONIC_FDISI8087_NOP:
            case ZYDIS_MNEMONIC_FENI8087_NOP:
                ok = true;
                break;
            // ---- ADX carry chains ----
            case ZYDIS_MNEMONIC_ADCX:
            case ZYDIS_MNEMONIC_ADOX:
                ok = liftAdcxAdoX(m);
                break;
            // ---- timestamp / random ----
            case ZYDIS_MNEMONIC_RDTSC:
            case ZYDIS_MNEMONIC_RDTSCP:
                ok = liftRdt(m == ZYDIS_MNEMONIC_RDTSCP);
                break;
            case ZYDIS_MNEMONIC_MOVDIRI:
                ok = liftMovdiri();
                break;
            case ZYDIS_MNEMONIC_MOVDIR64B:
                ok = liftMovdir64b();
                break;
            case ZYDIS_MNEMONIC_RDPRU:
                ok = liftRdpru();
                break;
            case ZYDIS_MNEMONIC_RDRAND:
            case ZYDIS_MNEMONIC_RDSEED:
                ok = liftRand(m == ZYDIS_MNEMONIC_RDSEED);
                break;
            // ---- far loads / flag<->ah / xlat ----
            case ZYDIS_MNEMONIC_LFS:
            case ZYDIS_MNEMONIC_LGS:
            case ZYDIS_MNEMONIC_LSS:
                ok = liftFarLoad();
                break;
            case ZYDIS_MNEMONIC_SAHF:
            case ZYDIS_MNEMONIC_LAHF:
                ok = liftFlagByteH(m);
                break;
            case ZYDIS_MNEMONIC_XLAT:
                ok = liftXlat();
                break;
            // Cache/TLB ops with no register-visible effect (same
            // policy as clflush/prefetch).
            case ZYDIS_MNEMONIC_INVLPG:
            case ZYDIS_MNEMONIC_INVLPGA:
            case ZYDIS_MNEMONIC_INVLPGB:
            case ZYDIS_MNEMONIC_WBINVD:
            case ZYDIS_MNEMONIC_INVD:
                ok = true;
                break;
            // Linux SYSCALL: rax=nr, args rdi/rsi/rdx/r10/r8/r9, result
            // in rax; rcx receives the next rip and r11 the flags
            // snapshot. The marker statement keeps the opaque kernel
            // side effect alive in every pass; the register results are
            // modeled honestly — rax/r11 unknown (opaque), rcx the
            // architectural return rip.
            case ZYDIS_MNEMONIC_SYSCALL: {
                out.stmts.push_back(Stmt::makeSyscall(kScX64Syscall));
                writeGpr(kRax, Expr::makeOpaque(), 64);
                writeGpr(kRcx, imm(static_cast<int64_t>(pc + insn.length)),
                         64);
                const uint32_t r11 = gprId(ZYDIS_REGISTER_R11);
                if (r11 != 0) writeGpr(r11, Expr::makeOpaque(), 64);
                ok = true;
                break;
            }
            // The other trap/system opcodes carry no register-level IR
            // semantics — fall through to the opaque marker like every
            // other unsupported instruction.
            case ZYDIS_MNEMONIC_SYSENTER:
            case ZYDIS_MNEMONIC_SYSEXIT:
            case ZYDIS_MNEMONIC_SYSRET:
            case ZYDIS_MNEMONIC_INT:
            case ZYDIS_MNEMONIC_INT1:
            case ZYDIS_MNEMONIC_INT3:
            case ZYDIS_MNEMONIC_INTO:
            case ZYDIS_MNEMONIC_HLT:
            case ZYDIS_MNEMONIC_UD1:
            case ZYDIS_MNEMONIC_UD2:
                break;
            case ZYDIS_MNEMONIC_MOVNTI:
                ok = liftMov();
                break;
            // Hints/fences with no register-visible effect.
            case ZYDIS_MNEMONIC_LFENCE:
            case ZYDIS_MNEMONIC_MFENCE:
            case ZYDIS_MNEMONIC_SFENCE:
            case ZYDIS_MNEMONIC_CLFLUSH:
            case ZYDIS_MNEMONIC_CLFLUSHOPT:
            case ZYDIS_MNEMONIC_CLWB:
            case ZYDIS_MNEMONIC_PREFETCH:
            case ZYDIS_MNEMONIC_PREFETCHNTA:
            case ZYDIS_MNEMONIC_PREFETCHT0:
            case ZYDIS_MNEMONIC_PREFETCHT1:
            case ZYDIS_MNEMONIC_PREFETCHT2:
            case ZYDIS_MNEMONIC_PREFETCHW:
            case ZYDIS_MNEMONIC_PREFETCHWT1:
            case ZYDIS_MNEMONIC_PREFETCHIT0:
            case ZYDIS_MNEMONIC_PREFETCHIT1:
            case ZYDIS_MNEMONIC_EMMS:
                ok = true;
                break;
            case ZYDIS_MNEMONIC_VZEROUPPER:
            case ZYDIS_MNEMONIC_VZEROALL: {
                // vzeroupper clears bits [255:128] of every ymm (the
                // xmm low halves survive); vzeroall clears the full
                // 256 bits — i.e. xmmN and hiN for all N. EVEX can
                // reach lanes 16..31 (whose low chunks live in the
                // kXmmExtBase pseudo range), so both loops cover all
                // 32 architectural lanes.
                const bool all = (m == ZYDIS_MNEMONIC_VZEROALL);
                for (int i = 0; i < kYmmHiCount; ++i) {
                    if (all) {
                        if (i < 16)
                            assign(0x4000u + static_cast<uint32_t>(i),
                                   imm(0));
                        else
                            assign(kXmmExtBase +
                                       static_cast<uint32_t>(i - 16),
                                   imm(0));
                    }
                    assign(kYmmHiBase + i, imm(0));
                }
                ok = true;
                break;
            }
            // k-register moves and logic (VEX-encoded AVX-512 mask
            // register ops): kmov* and kand*/kor*/kxor*/kxnor*/kandn*/
            // knot* in b/w/d/q forms.
            case ZYDIS_MNEMONIC_KMOV:
            case ZYDIS_MNEMONIC_KMOVB:
            case ZYDIS_MNEMONIC_KMOVW:
            case ZYDIS_MNEMONIC_KMOVD:
            case ZYDIS_MNEMONIC_KMOVQ:
                ok = liftKmov(m);
                break;
            case ZYDIS_MNEMONIC_KORTESTB:
            case ZYDIS_MNEMONIC_KORTESTW:
            case ZYDIS_MNEMONIC_KORTESTD:
            case ZYDIS_MNEMONIC_KORTESTQ:
                ok = liftKortest(m);
                break;
            case ZYDIS_MNEMONIC_KAND:
            case ZYDIS_MNEMONIC_KANDB:
            case ZYDIS_MNEMONIC_KANDW:
            case ZYDIS_MNEMONIC_KANDD:
            case ZYDIS_MNEMONIC_KANDQ:
            case ZYDIS_MNEMONIC_KOR:
            case ZYDIS_MNEMONIC_KORB:
            case ZYDIS_MNEMONIC_KORW:
            case ZYDIS_MNEMONIC_KORD:
            case ZYDIS_MNEMONIC_KORQ:
            case ZYDIS_MNEMONIC_KXOR:
            case ZYDIS_MNEMONIC_KXORB:
            case ZYDIS_MNEMONIC_KXORW:
            case ZYDIS_MNEMONIC_KXORD:
            case ZYDIS_MNEMONIC_KXORQ:
            case ZYDIS_MNEMONIC_KXNOR:
            case ZYDIS_MNEMONIC_KXNORB:
            case ZYDIS_MNEMONIC_KXNORW:
            case ZYDIS_MNEMONIC_KXNORD:
            case ZYDIS_MNEMONIC_KXNORQ:
            case ZYDIS_MNEMONIC_KANDN:
            case ZYDIS_MNEMONIC_KANDNB:
            case ZYDIS_MNEMONIC_KANDNW:
            case ZYDIS_MNEMONIC_KANDND:
            case ZYDIS_MNEMONIC_KANDNQ:
            case ZYDIS_MNEMONIC_KANDNR:
            case ZYDIS_MNEMONIC_KNOT:
            case ZYDIS_MNEMONIC_KNOTB:
            case ZYDIS_MNEMONIC_KNOTW:
            case ZYDIS_MNEMONIC_KNOTD:
            case ZYDIS_MNEMONIC_KNOTQ:
                ok = liftKLogic(m);
                break;
            // monitor/mwait set up and wait on the monitor line — no
            // architectural register or memory state a decompiler can
            // observe; cldemote/pcommit are cache hints.
            case ZYDIS_MNEMONIC_MONITOR:
            case ZYDIS_MNEMONIC_MWAIT:
            case ZYDIS_MNEMONIC_CLDEMOTE:
            case ZYDIS_MNEMONIC_PCOMMIT:
                ok = true;
                break;
            default:
                if (isJcc(m)) ok = liftJcc(m);
                else if (isCmov(m)) ok = liftCmov(m);
                else if (isSetcc(m)) ok = liftSetcc(m);
                break;
        }
        // VEX.128 semantics: a VEX-encoded instruction that writes an
        // xmm destination zeroes bits [255:128] of the corresponding
        // ymm (unlike legacy SSE, which preserves them). YMM writes
        // already emitted their own hi-half assigns, so only add the
        // zero for xmm ids whose hi pseudo was not written here.
        if (ok && (insn.attributes & ZYDIS_ATTRIB_HAS_VEX) != 0) {
            std::vector<uint32_t> xmmDsts;
            uint32_t hiMask = 0;
            for (const Stmt& s : out.stmts) {
                if (s.kind != StmtKind::Assign) continue;
                if (s.dst >= kYmmHiBase &&
                    s.dst < kYmmHiBase + kYmmHiCount) {
                    hiMask |= uint32_t{1} << (s.dst - kYmmHiBase);
                } else if (s.dst >= 0x4000 && s.dst < 0x4000 + 16) {
                    xmmDsts.push_back(s.dst);
                }
            }
            for (uint32_t id : xmmDsts) {
                const int n = static_cast<int>(id - 0x4000);
                if (!((hiMask >> n) & 1))
                    assign(kYmmHiBase + n, imm(0));
            }
        }
        if (!ok) {
            // Opaque side-effect marker: passes never delete it, so an
            // unsupported instruction can never silently vanish.
            out.stmts.push_back(Stmt::makeSyscall(kUnsupportedSyscall));
        }
        return std::move(out);
    }
};

}  // namespace

LiftedInsn liftInstruction(Addr pc, std::span<const uint8_t> bytes) {
    ZydisDecodedInstruction insn;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    LiftedInsn out;
    const bool decodeFailed = !decodeFull(bytes, pc, insn, ops);
    if (decodeFailed) {
        out.stmts.push_back(Stmt::makeSyscall(kUnsupportedSyscall));
    } else {
        Lifter lifter(insn, ops, pc);
        out = lifter.run();
    }
    // Debug tracing (DC_X64_LIFT_TRACE=1): report every instruction that
    // yielded an unsupported-marker stmt, with the decode/lift cause —
    // converts corpus-ebreak attribution from archaeology to grep.
    if (getenv("DC_X64_LIFT_TRACE") != nullptr) {
        bool unsupported = false;
        for (const auto& s : out.stmts) {
            if (s.kind == StmtKind::Syscall &&
                s.syscallNum == kUnsupportedSyscall) {
                unsupported = true;
                break;
            }
        }
        if (unsupported) {
            fprintf(stderr, "x64lift[%llx] %s %s\n",
                    static_cast<unsigned long long>(pc),
                    decodeFailed ? "decode-fail" : "lift-fail",
                    decodeFailed ? "?"
                                 : ZydisMnemonicGetString(insn.mnemonic));
        }
    }
    // Every statement/terminator of one instruction shares its insnAddr
    // (ir.hpp contract) — the RV lifters stamp per-instruction already;
    // db xrefs and the IR path emulator's siteAddr depend on it.
    for (auto& s : out.stmts) s.insnAddr = pc;
    out.term.insnAddr = pc;
    return out;
}

}  // namespace x64
}  // namespace dc
