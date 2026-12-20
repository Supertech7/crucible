#pragma once

// Internal helpers shared by the dc_x86 translation units (decode/format
// and lift). Not part of the public interface — see x64_backend.cpp for
// the backend class and the register-id/flag-id conventions.
//
// Register-id scheme (mirrors include/dc/arch.hpp x64Arch() docs):
//   GPRs  : ids 1..16 in Zydis GPR64 enum order (rax=1, rcx=2, rdx=3,
//           rbx=4, rsp=5, rbp=6, rsi=7, rdi=8, r8..r15=9..16).
//   XMM   : ids 0x4000..0x400F (isFp entries in the register file).
//   Flags : pseudo-register ids 0x600..0x604 (CF, ZF, SF, OF, PF) used by
//           the lifter to model EFLAGS lazily; they are NOT members of
//           ArchInfo::regs and sit clear of the frame-slot (<=0x500),
//           CSE-temp (0x1000+) and SSA-split (>=0x2000) pseudo ranges.

#include "dc/arch_backend.hpp"

#include <Zydis.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace dc {
namespace x64 {

// Canonical GPR ids for implicit operands (matches the x64Arch()
// register-id scheme: Zydis GPR64 enum order, rax=1 .. r15=16).
constexpr uint32_t kRax = 1;
constexpr uint32_t kRcx = 2;
constexpr uint32_t kRdx = 3;
constexpr uint32_t kRsp = 5;
constexpr uint32_t kRbp = 6;
constexpr uint32_t kRsi = 7;
constexpr uint32_t kRdi = 8;
constexpr uint32_t kRbx = 4;

// Decode `bytes` at `pc` into IR via the lifter in x64_lift.cpp. On any
// decode failure or unsupported encoding the result is an opaque
// kUnsupportedSyscall marker + Fall terminator.
LiftedInsn liftInstruction(Addr pc, std::span<const uint8_t> bytes);

// Shared decoder/formatter instances. Zydis decode/format entry points
// take `const` context pointers and do not mutate them, so one
// process-wide instance per role is safe (magic-static init is
// thread-safe).
const ZydisDecoder& decoder();
const ZydisFormatter& formatter();

// Decode `bytes` at `pc` into `insn` + `operands` (operand array must
// hold ZYDIS_MAX_OPERAND_COUNT entries). Returns false on failure or
// when the buffer is too short / the encoding invalid.
bool decodeFull(std::span<const uint8_t> bytes, Addr pc,
                ZydisDecodedInstruction& insn,
                ZydisDecodedOperand* operands);

// Map any GPR-class Zydis register (8/16/32/64-bit, incl. REX-extended
// forms) to the canonical 64-bit GPR id (1..16). Returns 0 when `reg` is
// not a general-purpose register. High-byte registers AH/CH/DH/BH map to
// their enclosing GPR — callers that need the byte offset must special-
// case them (the v1 lifter rejects them).
uint32_t gprId(ZydisRegister reg);

// True when `reg` is one of the legacy high-byte registers
// (AH/CH/DH/BH) — the v1 lifter cannot address them (they alias bits
// [15:8] of the low word, not bits [7:0]).
bool isHighByteReg(ZydisRegister reg);

// Map an XMM register to its IR id (0x4000..0x400F). Returns 0 for
// non-XMM or xmm16+ registers.
uint32_t xmmId(ZydisRegister reg);

// Map an MMX register (MM0..MM7) to its IR id. MMX registers are NOT
// separate state: architecturally they alias the physical x87
// registers, so mmN maps onto the same pseudo id as x87 phys slot N
// (kX87PhysBase+N, each a 64-bit pattern — exactly the MMX width).
// Returns 0 for non-MM registers.
uint32_t mmId(ZydisRegister reg);

// YMM register state (VEX.256 / AVX). The IR has no >128-bit register
// values, so each architectural ymmN is split across TWO pseudo regs:
//   bits [127:0]   -> the architectural XMM id 0x4000+N for N<16, or
//                     kXmmExtBase+N-16 for N>=16 (xmm16+ has no
//                     architectural reg-file slot — see below);
//   bits [255:128] -> kYmmHiBase+N (0x620..0x63F for N=0..31), a
//                     dc_x86-internal pseudo-register NOT in
//                     ArchInfo::regs, same convention as the flag/x87
//                     pseudos above.
// A ymm operand reads as Concat(hi, xmm); a ymm write emits two Assigns
// (xmm = low 128, hi = high 128). VEX.128 writes to xmmN must also
// clear hi (the lifter appends `hiN = 0` for every VEX xmm-destination
// write — see the post-pass in Lifter::run); legacy SSE writes preserve
// the upper half (no extra assign). vzeroupper zeroes all hi regs;
// vzeroall zeroes xmm+hi. ymmIndex() maps Zydis YMM regs to 0..31
// (YMM16+ only occur in EVEX/MVEX encodings — VEX tops out at ymm15).
constexpr uint32_t kYmmHiBase = 0x620;
constexpr uint32_t kYmmHiCount = 32;
// Low 128 bits of xmm16..xmm31. The architectural register file
// (x64Arch(), src/arch.cpp) declares only xmm0..15 as isFp entries, so
// the extended lanes live in this internal pseudo range — reachable
// exclusively through EVEX operands (VEX/legacy encodings cannot name
// xmm16+). Ids 0x688..0x697 for lanes 16..31.
constexpr uint32_t kXmmExtBase = 0x688;
constexpr uint32_t kXmmExtCount = 16;
// Returns the ymm lane index 0..31 for YMM0..YMM31, -1 otherwise.
int ymmIndex(ZydisRegister reg);

// ZMM register state (EVEX.512 / AVX-512). Same pseudo-register split
// as ymm, extended to four 128-bit chunks per architectural zmmN:
//   bits [127:0]   -> the architectural XMM id 0x4000+N (N<16) or
//                     kXmmExtBase+N-16 (N>=16)
//   bits [255:128] -> kYmmHiBase+N
//   bits [383:256] -> kZmmHi2Base+N  (0x640..0x65F)
//   bits [511:384] -> kZmmHi3Base+N  (0x660..0x67F)
// A zmm operand reads as Concat(hi3, Concat(hi2, Concat(hi1, xmm)));
// a zmm write emits four Assigns (and zeros every chunk above the
// instruction's vector length — EVEX zeroes to MAXVL=512, unlike VEX's
// 256-bit ceiling). All 32 lanes (zmm0..zmm31) are modeled.
// zmmIndex() maps Zydis ZMM regs to 0..31.
constexpr uint32_t kZmmHi2Base = 0x640;
constexpr uint32_t kZmmHi3Base = 0x660;
constexpr uint32_t kZmmHiCount = 32;
// Returns the zmm lane index 0..31 for ZMM0..ZMM31, -1 otherwise.
int zmmIndex(ZydisRegister reg);

// Opmask registers k0..k7 (AVX-512 writemasks). Each is a 64-bit
// pseudo-register kMaskBase+0..7 (0x680..0x687); only the low bits used
// by the widest mask (64 elements for zmm byte ops) are meaningful.
// kmov writes them; EVEX mask consumption reads them. kMaskId() maps
// Zydis K regs to the pseudo id, 0 for non-K registers.
constexpr uint32_t kMaskBase = 0x680;
uint32_t kMaskId(ZydisRegister reg);

// Logical operand width in bits. Prefers the decoded operand's `size`
// field; falls back to the register width for register operands.
int operandWidthBits(const ZydisDecodedOperand& op);

// EFLAGS pseudo-register ids (see file header).
constexpr uint32_t kFlagCF = 0x600;
constexpr uint32_t kFlagZF = 0x601;
constexpr uint32_t kFlagSF = 0x602;
constexpr uint32_t kFlagOF = 0x603;
constexpr uint32_t kFlagPF = 0x604;
// Direction flag (DF): modeled lazily like the arithmetic flags so the
// string ops (movs/stos/lods/scas/cmps) can express DF-dependent pointer
// updates. cld/std assign it; popf restores it.
constexpr uint32_t kFlagDF = 0x605;

// Scratch pseudo-register used by multi-statement expansions that need a
// temporary (xchg, pop r/m, cmpxchg, xadd, rcl/rcr steps). 0x60F is clear
// of flags (0x600-0x605) and of
// every documented pseudo range.
constexpr uint32_t kScratchReg = 0x60f;
// Second scratch pseudo (0x610, still clear of flags/x87) for expansions
// needing two simultaneous temporaries — e.g. rcl/rcr snapshotting both
// the operand AND the incoming CF before the flag assigns run (a
// flagVal(kFlagCF) leaf inside a LATER stmt would otherwise observe the
// already-committed new CF).
constexpr uint32_t kScratchReg2 = 0x610;

// Lifter-internal multi-statement temporaries (0x6a0..0x6cf, 48 slots).
// Clear of every vector lane range (xmm ext tops out at 0x697) and all
// other documented pseudos. These exist for quadratic-size lowerings —
// e.g. pcmpistri equal-any — where a single-expression DAG would print
// with exponential textual duplication in emission: threading validity
// chains and row results through SSA-versioned scratch pseudos keeps
// every individual statement small, and emission prints the temp names
// instead of re-expanding shared subtrees. They have no architectural
// meaning and never live across instructions.
constexpr uint32_t kLiftTmpBase = 0x6a0;
constexpr uint32_t kLiftTmpCount = 48;

// x87 FPU model (lifter round 4). The x87 register stack is an 8-deep
// rotating file: kX87Top holds the physical slot index (0..7) of logical
// st(0), and kX87PhysBase+0..7 hold the eight physical slots, each a
// 64-bit IEEE-754 double bit pattern. kX87Tmp0/kX87Tmp1 are scratch
// slots for two-register updates (fxch); kX87FSW holds the x87 status
// word image written by the fcom/fucom/ficom family — only the C0..C3
// condition bits (FSW bits 8/10/14) are modeled, everything else reads 0
// (fnstsw ORs the live TOP field in at store time). The 80-bit extended
// format, FCW/FIP/FDP, tag word and exception state are NOT modeled —
// see the precision/rounding notes in x64_lift.cpp.
// Ids sit in 0x611..0x61C so their low 6 bits (17..28) stay clear of
// every architectural register id (GPRs 1..16) for the 0x2000+
// SSA-split encoding.
constexpr uint32_t kX87Top = 0x611;
constexpr uint32_t kX87Tmp0 = 0x612;
constexpr uint32_t kX87Tmp1 = 0x613;
constexpr uint32_t kX87PhysBase = 0x614;  // physical slots +0..+7
constexpr uint32_t kX87FSW = 0x61c;

// Syscall pseudo-number marking an instruction the v1 lifter does not
// model. Syscall statements are opaque side effects: passes never delete
// them, so an unsupported insn can never silently vanish from the IR.
// emit currently renders unknown syscall markers as a generic comment.
constexpr uint32_t kUnsupportedSyscall = 0xffff;

}  // namespace x64

// ---------------------------------------------------------------------------
// x86-32 (IA-32) decode & lift vertical slice reusing Zydis LEGACY_32.
// ---------------------------------------------------------------------------
namespace x86 {

enum class X86CallConv {
    Cdecl,
    Stdcall,
    Fastcall,
    Thiscall,
};

struct X86CallConvInfo {
    const char* name = "";
    std::vector<uint32_t> intArgRegs;  // canonical ids (eax=1, ecx=2, edx=3, ...)
    uint32_t retReg = x64::kRax;       // eax (1)
    bool calleeCleansStack = false;
};

X86CallConvInfo x86CallConvInfo(X86CallConv cc);

struct EmuState32 {
    std::array<uint32_t, 8> gprs{};  // eax, ecx, edx, ebx, esp, ebp, esi, edi
    uint32_t eip = 0;
    bool zf = false;
    bool cf = false;
    bool sf = false;
    bool of = false;
    bool halted = false;
    uint32_t steps = 0;
};

// Bounded IA-32 emulator executing core instructions directly via Zydis
// LEGACY_32. `mem` is mapped at `baseAddr`. Returns true if execution halted
// cleanly (ret to 0 or outside [baseAddr, baseAddr + codeLen)).
bool emulateX86_32(const uint8_t* code, size_t codeLen, uint32_t baseAddr,
                   EmuState32& state, std::vector<uint8_t>& mem,
                   uint32_t maxSteps = 256);

const ZydisDecoder& decoder32();
bool decodeFull32(std::span<const uint8_t> bytes, Addr pc,
                  ZydisDecodedInstruction& insn,
                  ZydisDecodedOperand* operands);
LiftedInsn liftInstruction32(Addr pc, std::span<const uint8_t> bytes);

}  // namespace x86

// ---------------------------------------------------------------------------
// x86-16 (real mode / BIOS / DOS / MBR) decode & lift slice (Zydis LEGACY_16).
// ---------------------------------------------------------------------------
namespace x86_16 {

const ZydisDecoder& decoder16();
bool decodeFull16(std::span<const uint8_t> bytes, Addr pc,
                  ZydisDecodedInstruction& insn,
                  ZydisDecodedOperand* operands);
std::string formatInstruction16(Addr pc, std::span<const uint8_t> bytes);
LiftedInsn liftInstruction16(Addr pc, std::span<const uint8_t> bytes);

}  // namespace x86_16

const IArchBackend& x86Backend();

}  // namespace dc
