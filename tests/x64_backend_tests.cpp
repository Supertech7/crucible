// x86-64 IArchBackend tests (Phase 2, x86-64 slice): decode/format
// round-trips on hand-encoded bytes, lift smoke over the supported
// subset, unsupported-encoding rejection, and the backendFor()
// self-registration. Built as its own executable (dc_x86_tests) like
// dc_arch_tests so it does not disturb the shared dc_tests harness.

#include "dc/arch_backend.hpp"
#include "dc/cfg.hpp"
#include "dc/dalvik.hpp"
#include "dc/ebpf_helpers.hpp"
#include "dc/image.hpp"
#include "dc/lua_vm.hpp"
#include "dc/vm_dispatch.hpp"
#include "dc/vm_sections.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int failures = 0;

#define CHECK(condition, ...)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,           \
                         __LINE__, #condition);                                   \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

using dc::Addr;
using dc::DecodedInsn;
using dc::Insn;
using dc::InsnId;
using dc::LiftedInsn;
using dc::StmtKind;
using dc::TermKind;

// Decode `bytes` at `pc` through the backend; CHECKs success and returns
// the DecodedInsn (empty bytes on failure).
DecodedInsn dec(const dc::IArchBackend& be, std::vector<uint8_t> bytes,
                Addr pc) {
    auto d = be.decode(std::span<const uint8_t>(bytes), pc);
    CHECK(d.ok);
    if (!d.ok) {
        std::fprintf(stderr, "  decode failed at 0x%llx: %s\n",
                     static_cast<unsigned long long>(pc), d.error.c_str());
        return {};
    }
    return std::move(d.value);
}

// The opaque-marker pseudo syscall number (dc_x86 kUnsupportedSyscall,
// documented in libs/dc_x86/src/x64_common.hpp).
constexpr uint32_t kUnsupportedMarker = 0xffffu;

// True when the lift contains the unsupported-instruction marker.
bool hasUnsupportedMarker(const LiftedInsn& l) {
    for (const auto& s : l.stmts) {
        if (s.kind == StmtKind::Syscall && s.syscallNum == kUnsupportedMarker) {
            return true;
        }
    }
    return false;
}

}  // namespace

namespace dc {
namespace x86 {
struct EmuState32 {
    std::array<uint32_t, 8> gprs{};
    uint32_t eip = 0;
    bool zf = false;
    bool cf = false;
    bool sf = false;
    bool of = false;
    bool halted = false;
    uint32_t steps = 0;
};
bool emulateX86_32(const uint8_t* code, size_t codeLen, uint32_t baseAddr,
                   EmuState32& state, std::vector<uint8_t>& mem,
                   uint32_t maxSteps = 256);
enum class X86CallConv { Cdecl, Stdcall, Fastcall, Thiscall };
struct X86CallConvInfo {
    const char* name = "";
    std::vector<uint32_t> intArgRegs;
    uint32_t retReg = 1;
    bool calleeCleansStack = false;
};
X86CallConvInfo x86CallConvInfo(X86CallConv cc);
}  // namespace x86
namespace x86_16 {
std::string formatInstruction16(Addr pc, std::span<const uint8_t> bytes);
LiftedInsn liftInstruction16(Addr pc, std::span<const uint8_t> bytes);
}  // namespace x86_16
}  // namespace dc

int main() {
    const dc::IArchBackend& be = dc::x64Backend();

    // Identity / descriptor.
    CHECK(be.archId() == dc::ArchId::X64);
    CHECK(be.archInfo().id == dc::ArchId::X64);
    CHECK(be.archInfo().addrBits == 64);
    CHECK(be.archInfo().name == "x64");
    CHECK(be.registerFile().size() == 32);   // 16 GPR + 16 XMM
    CHECK(be.callingConventions().intArgRegs.size() == 6);
    CHECK(be.callingConventions().retReg == 1);    // rax
    CHECK(be.callingConventions().stackPointer == 5);  // rsp
    CHECK(be.callingConventions().isCallerSaved(1));   // rax
    CHECK(be.callingConventions().isCalleeSaved(4));   // rbx
    CHECK(be.callingConventions().isCalleeSaved(6));   // rbp
    CHECK(be.stepBackend() == nullptr);
    CHECK(be.maxInsnBytes() == 15);
    CHECK(be.minInsnBytes() == 1);
    CHECK(!be.canAssemble());
    CHECK(!be.assemble("nop", 0x1000).ok);

    // Registry: the dc_x86 TU self-registers both x64 and x86-32 backends.
    CHECK(dc::backendFor(dc::ArchId::X64) == &be);
    CHECK(dc::backendFor(dc::ArchId::X86) != nullptr);
    CHECK(dc::backendFor(dc::ArchId::X86)->archId() == dc::ArchId::X86);
    CHECK(dc::backendFor(dc::ArchId::ARM) == nullptr);

    // ---- decode + format round-trips -------------------------------
    {
        // mov rax, imm64: REX.W B8+rd, imm64
        DecodedInsn d = dec(be, {0x48, 0xB8, 0x88, 0x77, 0x66, 0x55,
                                 0x44, 0x33, 0x22, 0x11}, 0x1000);
        CHECK(d.insn.length == 10);
        CHECK(d.bytes.size() == 10);
        CHECK(d.insn.pc == 0x1000);
        CHECK(d.insn.id == InsnId::Invalid);
        const std::string f = be.formatDecoded(d);
        CHECK(f.find("mov") != std::string::npos);
        CHECK(f.find("rax") != std::string::npos);
    }
    {
        // add rax, rbx: 48 01 D8
        DecodedInsn d = dec(be, {0x48, 0x01, 0xD8}, 0x2000);
        CHECK(d.insn.length == 3);
        CHECK(be.formatDecoded(d).find("add") != std::string::npos);
    }
    {
        // cmp rax, rbx (48 39 D8) + jne +5 (75 05)
        DecodedInsn c = dec(be, {0x48, 0x39, 0xD8}, 0x3000);
        DecodedInsn j = dec(be, {0x75, 0x05}, 0x3003);
        CHECK(c.insn.length == 3);
        CHECK(j.insn.length == 2);
        const LiftedInsn lj = be.liftDecoded(j);
        CHECK(lj.term.kind == TermKind::CondJump);
        CHECK(lj.term.target == 0x3003 + 2 + 5);
        CHECK(lj.term.fallthrough == 0x3003 + 2);
        CHECK(lj.term.cond != nullptr);
    }
    {
        // call rel32: E8 <rel32> at 0x4000 -> target 0x4005 + disp
        DecodedInsn d = dec(be, {0xE8, 0x78, 0x56, 0x34, 0x12}, 0x4000);
        CHECK(d.insn.length == 5);
        const LiftedInsn l = be.liftDecoded(d);
        CHECK(l.term.kind == TermKind::Fall);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Call);
        CHECK(l.stmts[0].callee && l.stmts[0].callee->kind ==
                  dc::Expr::Kind::Imm);
        CHECK(l.stmts[0].callee->imm ==
              static_cast<int64_t>(0x4005 + 0x12345678));
    }
    {
        // ret (C3) and ret imm16 (C2 08 00): bare ret is a Return
        // terminator; ret imm16 snapshots [rsp], bumps rsp by 8+imm,
        // and ends in an IndirectJump (Return can only pop exactly 8).
        DecodedInsn r = dec(be, {0xC3}, 0x5000);
        CHECK(be.liftDecoded(r).term.kind == TermKind::Return);
        DecodedInsn r2 = dec(be, {0xC2, 0x08, 0x00}, 0x5001);
        const LiftedInsn l2 = be.liftDecoded(r2);
        CHECK(l2.term.kind == TermKind::IndirectJump);
        CHECK(l2.term.targetExpr != nullptr);
        CHECK(l2.stmts.size() >= 2);  // scratch snapshot + rsp adjust
    }
    {
        // push rax (50), pop rbx (5B), push imm8 (6A 2A)
        DecodedInsn p = dec(be, {0x50}, 0x6000);
        LiftedInsn lp = be.liftDecoded(p);
        CHECK(lp.term.kind == TermKind::Fall);
        CHECK(lp.stmts.size() == 2);  // store + rsp -= 8
        DecodedInsn o = dec(be, {0x5B}, 0x6001);
        LiftedInsn lo = be.liftDecoded(o);
        CHECK(lo.stmts.size() == 2);  // dst = [rsp]; rsp += 8
        DecodedInsn pi = dec(be, {0x6A, 0x2A}, 0x6002);
        CHECK(be.liftDecoded(pi).stmts.size() == 2);
    }
    {
        // shl rax, 3: 48 C1 E0 03
        DecodedInsn d = dec(be, {0x48, 0xC1, 0xE0, 0x03}, 0x7000);
        CHECK(d.insn.length == 4);
        CHECK(be.liftDecoded(d).term.kind == TermKind::Fall);
        // shr rcx, cl: 48 D3 E9
        DecodedInsn s = dec(be, {0x48, 0xD3, 0xE9}, 0x7004);
        CHECK(be.liftDecoded(s).term.kind == TermKind::Fall);
    }
    {
        // lea rax, [rbx + rcx*4 + 0x10]: 48 8D 44 8B 10
        DecodedInsn d = dec(be, {0x48, 0x8D, 0x44, 0x8B, 0x10}, 0x8000);
        CHECK(d.insn.length == 5);
        CHECK(be.formatDecoded(d).find("lea") != std::string::npos);
        CHECK(be.liftDecoded(d).term.kind == TermKind::Fall);
    }
    {
        // movzx eax, bl: 0F B6 C3 ; movsxd rax, ebx: 48 63 C3
        DecodedInsn z = dec(be, {0x0F, 0xB6, 0xC3}, 0x9000);
        CHECK(be.liftDecoded(z).term.kind == TermKind::Fall);
        DecodedInsn s = dec(be, {0x48, 0x63, 0xC3}, 0x9003);
        CHECK(be.liftDecoded(s).term.kind == TermKind::Fall);
    }
    {
        // mov rax, [rip + disp32]: 48 8B 05 78 56 34 12
        DecodedInsn d = dec(be, {0x48, 0x8B, 0x05, 0x78, 0x56, 0x34,
                                 0x12}, 0xA000);
        CHECK(d.insn.length == 7);
        CHECK(be.liftDecoded(d).term.kind == TermKind::Fall);
    }
    {
        // jmp rel8 (EB 03) -> Jump; jmp rax (FF E0) -> IndirectJump
        DecodedInsn j = dec(be, {0xEB, 0x03}, 0xB000);
        LiftedInsn lj = be.liftDecoded(j);
        CHECK(lj.term.kind == TermKind::Jump);
        CHECK(lj.term.target == 0xB000 + 2 + 3);
        DecodedInsn ji = dec(be, {0xFF, 0xE0}, 0xB002);
        CHECK(be.liftDecoded(ji).term.kind == TermKind::IndirectJump);
    }

    // ---- lift smoke on a tiny sequence -------------------------------
    {
        // push rbp; mov rbp, rsp; ... ; leave; ret  — classic prologue/
        // epilogue fragment at 0xC000.
        const std::vector<std::vector<uint8_t>> seq = {
            {0x55},                   // push rbp
            {0x48, 0x89, 0xE5},       // mov rbp, rsp
            {0x48, 0x83, 0xEC, 0x20}, // sub rsp, 0x20
            {0xC9},                   // leave
            {0xC3},                   // ret
        };
        Addr pc = 0xC000;
        for (const auto& bytes : seq) {
            DecodedInsn d = dec(be, bytes, pc);
            CHECK(d.insn.length == bytes.size());
            LiftedInsn l = be.liftDecoded(d);
            CHECK(l.term.kind == TermKind::Fall ||
                  l.term.kind == TermKind::Return);
            pc += d.insn.length;
        }
        CHECK(pc == 0xC000 + 1 + 3 + 4 + 1 + 1);
    }

    // ---- expanded lifter coverage ------------------------------------
    {
        // Helpers local to this block: does the lift contain an Assign
        // to `reg`, and does it contain any Store?
        auto countAssigns = [](const LiftedInsn& l, uint32_t reg) {
            int n = 0;
            for (const auto& s : l.stmts)
                if (s.kind == StmtKind::Assign && s.dst == reg) ++n;
            return n;
        };
        auto hasStore = [](const LiftedInsn& l) {
            for (const auto& s : l.stmts)
                if (s.kind == dc::StmtKind::Store) return true;
            return false;
        };
        auto lifted = [&](std::vector<uint8_t> bytes, Addr pc) {
            DecodedInsn d = dec(be, bytes, pc);
            LiftedInsn l = be.liftDecoded(d);
            if (hasUnsupportedMarker(l)) {
                std::fprintf(stderr, "  unsupported marker at 0x%llx bytes:",
                             static_cast<unsigned long long>(pc));
                for (uint8_t b : bytes) std::fprintf(stderr, " %02x", b);
                std::fprintf(stderr, "\n");
            }
            CHECK(!hasUnsupportedMarker(l));
            return l;
        };

        // movsb (A4): store [rdi]<-[rsi] + rsi/rdi updates, Fall.
        {
            LiftedInsn l = lifted({0xA4}, 0x10000);
            CHECK(l.term.kind == TermKind::Fall);
            CHECK(hasStore(l));
            CHECK(countAssigns(l, 7) >= 1);  // rsi
            CHECK(countAssigns(l, 8) >= 1);  // rdi
        }
        // rep movsb (F3 A4): body + rcx-- + CondJump back to pc.
        {
            LiftedInsn l = lifted({0xF3, 0xA4}, 0x10010);
            CHECK(l.term.kind == TermKind::CondJump);
            CHECK(l.term.target == 0x10010);
            CHECK(l.term.cond != nullptr);
            CHECK(countAssigns(l, 2) >= 1);  // rcx
        }
        // repne scasb (F2 AE): flags + rdi + rcx + CondJump.
        {
            LiftedInsn l = lifted({0xF2, 0xAE}, 0x10020);
            CHECK(l.term.kind == TermKind::CondJump);
            CHECK(l.term.target == 0x10020);
            CHECK(countAssigns(l, 0x601) >= 1);  // ZF pseudo
        }
        // stosd (AB), lodsq (48 AD), cmpsw (66 A7).
        lifted({0xAB}, 0x10030);
        lifted({0x48, 0xAD}, 0x10031);
        lifted({0x66, 0xA7}, 0x10033);
        // cld/std assign the DF pseudo (0x605).
        {
            LiftedInsn l = lifted({0xFC}, 0x10040);  // cld
            CHECK(countAssigns(l, 0x605) == 1);
            LiftedInsn l2 = lifted({0xFD}, 0x10041);  // std
            CHECK(countAssigns(l2, 0x605) == 1);
        }
        // pushfq (9C) / popfq (9D).
        {
            LiftedInsn l = lifted({0x9C}, 0x10050);
            CHECK(hasStore(l));
            CHECK(countAssigns(l, 5) == 1);  // rsp -= 8
            LiftedInsn l2 = lifted({0x9D}, 0x10051);
            CHECK(countAssigns(l2, 0x600) == 1);  // CF restored
            CHECK(countAssigns(l2, 5) == 1);      // rsp += 8
        }
        // bit scans.
        lifted({0x0F, 0xBC, 0xC1}, 0x10060);        // bsf ecx,eax
        lifted({0x0F, 0xBD, 0xC1}, 0x10063);        // bsr ecx,eax
        lifted({0xF3, 0x0F, 0xBC, 0xC1}, 0x10066);  // tzcnt
        lifted({0xF3, 0x0F, 0xBD, 0xC1}, 0x1006A);  // lzcnt
        lifted({0xF3, 0x0F, 0xB8, 0xC1}, 0x1006E);  // popcnt
        // 16-bit tzcnt writes only cx and preserves rax-style upper bits
        // through Concat(hi48, low16). The lane widths are semantic IR
        // metadata, not merely the mutable width of the low expression.
        {
            LiftedInsn l = lifted({0x66, 0xF3, 0x0F, 0xBC, 0xC8}, 0x10072);
            const dc::Expr* cat = nullptr;
            for (const auto& st : l.stmts) {
                if (st.kind == StmtKind::Assign && st.dst == 2 &&  // rcx
                    st.value && st.value->kind == dc::Expr::Kind::Concat) {
                    cat = st.value.get();
                    break;
                }
            }
            CHECK(cat != nullptr);
            if (cat) {
                CHECK(cat->concatHiBits == 48);
                CHECK(cat->concatLoBits == 16);
                CHECK(cat->bits == 64);
            }
        }
        // bswap rax (48 0F C8) / bswap eax (0F C8).
        lifted({0x48, 0x0F, 0xC8}, 0x10072);
        lifted({0x0F, 0xC8}, 0x10075);
        // xadd rax,rbx (48 0F C1 D8), cmpxchg rcx,rbx (48 0F B1 D9).
        lifted({0x48, 0x0F, 0xC1, 0xD8}, 0x10078);
        lifted({0x48, 0x0F, 0xB1, 0xD9}, 0x1007C);
        // rotates: rol/ror eax,1 + imm + cl; rcl/rcr imm counts.
        lifted({0xD1, 0xC0}, 0x10080);        // rol eax,1
        lifted({0xD1, 0xC8}, 0x10082);        // ror eax,1
        lifted({0xC1, 0xC0, 0x05}, 0x10084);  // rol eax,5
        lifted({0xD3, 0xC8}, 0x10087);        // ror eax,cl
        lifted({0xD1, 0xD0}, 0x10089);        // rcl eax,1
        lifted({0xC1, 0xD0, 0x03}, 0x1008B);  // rcl eax,3
        lifted({0xD1, 0xD8}, 0x1008E);        // rcr eax,1
        // shld/shrd imm + cl forms.
        lifted({0x0F, 0xA4, 0xC1, 0x05}, 0x10090);  // shld ecx,eax,5
        lifted({0x0F, 0xAC, 0xC1, 0x03}, 0x10094);  // shrd ecx,eax,3
        lifted({0x0F, 0xA5, 0xC1}, 0x10098);       // shld ecx,eax,cl
        lifted({0x0F, 0xAD, 0xC1}, 0x1009B);       // shrd ecx,eax,cl
        // mul/div/idiv.
        {
            LiftedInsn l = lifted({0x48, 0xF7, 0xE0}, 0x100A0);  // mul rax
            CHECK(countAssigns(l, 1) == 1);   // rax
            CHECK(countAssigns(l, 3) == 1);   // rdx
            lifted({0xF7, 0xF1}, 0x100A3);    // div ecx
            lifted({0x48, 0xF7, 0xF8}, 0x100A5);  // idiv rax
        }
        // bt/bts/btr/btc (reg + imm index forms).
        lifted({0x0F, 0xA3, 0xC1}, 0x100B0);        // bt ecx,eax
        lifted({0x0F, 0xAB, 0xC1}, 0x100B3);        // bts ecx,eax
        lifted({0x0F, 0xB3, 0xC1}, 0x100B6);        // btr ecx,eax
        lifted({0x0F, 0xBB, 0xC1}, 0x100B9);        // btc ecx,eax
        lifted({0x0F, 0xBA, 0xE1, 0x05}, 0x100BC);// bt ecx,5
        // SSE moves.
        lifted({0x0F, 0x10, 0x00}, 0x100C0);        // movups xmm0,[rax]
        lifted({0x0F, 0x11, 0x00}, 0x100C3);        // movups [rax],xmm0
        lifted({0x66, 0x0F, 0x6F, 0xC1}, 0x100C6);// movdqa xmm0,xmm1
        lifted({0x66, 0x0F, 0x7F, 0x00}, 0x100CA);// movdqa [rax],xmm0
        lifted({0xF3, 0x0F, 0x10, 0xC1}, 0x100CE);// movss xmm0,xmm1
        lifted({0xF3, 0x0F, 0x11, 0x00}, 0x100D2);// movss [rax],xmm0
        lifted({0xF2, 0x0F, 0x10, 0xC1}, 0x100D6);// movsd xmm0,xmm1
        lifted({0xF2, 0x0F, 0x11, 0x00}, 0x100DA);// movsd [rax],xmm0
        lifted({0x66, 0x0F, 0x6E, 0xC1}, 0x100DE);// movd xmm0,ecx
        lifted({0x66, 0x0F, 0x7E, 0xC1}, 0x100E2);// movd ecx,xmm0
        lifted({0xF3, 0x0F, 0x7E, 0xC1}, 0x100E6);// movq xmm0,xmm1
        lifted({0x66, 0x0F, 0x6E, 0xC0}, 0x100EA);// movq xmm0,rax
        lifted({0x66, 0x0F, 0x7E, 0xC0}, 0x100EE);// movq rax,xmm0
        lifted({0x66, 0x0F, 0xD6, 0xC1}, 0x100F2);// movq xmm1,xmm0
        // shr rcx,cl (48 D3 E9): the implicit-CL count must be honored
        // (regression: it used to lift as a count of 1). No marker, and
        // rcx gets an Assign.
        {
            LiftedInsn l = lifted({0x48, 0xD3, 0xE9}, 0x10100);
            CHECK(l.term.kind == TermKind::Fall);
            CHECK(countAssigns(l, 2) >= 1);  // rcx
        }
        // movsd string op (A5) vs SSE movsd (F2 0F 10) — both covered.
        lifted({0xA5}, 0x10110);
        lifted({0xF2, 0x0F, 0x10, 0xC1}, 0x10111);

        // ---- SSE/AVX scalar FP (round 2) --------------------------
        lifted({0xF3, 0x0F, 0x58, 0xC1}, 0x10200); // addss xmm0,xmm1
        lifted({0xF2, 0x0F, 0x58, 0xC1}, 0x10204); // addsd xmm0,xmm1
        lifted({0xF3, 0x0F, 0x5D, 0xC1}, 0x10208); // minss xmm0,xmm1
        lifted({0xF2, 0x0F, 0x5F, 0xC1}, 0x1020C); // maxsd xmm0,xmm1
        lifted({0xF3, 0x0F, 0x51, 0xC1}, 0x10210); // sqrtss xmm0,xmm1
        lifted({0xC5, 0xFA, 0x58, 0xC2}, 0x10214); // vaddss xmm0,xmm0,xmm2
        lifted({0xC5, 0xFB, 0x58, 0xC2}, 0x10218); // vaddsd xmm0,xmm0,xmm2
        lifted({0xC5, 0xF8, 0x10, 0xC1}, 0x1021C); // vmovups xmm0,xmm1
        // FP compares write ZF/PF/CF (and OF/SF for comiss*).
        {
            LiftedInsn l = lifted({0x0F, 0x2E, 0xC1}, 0x10220); // ucomiss
            CHECK(!hasUnsupportedMarker(l));
            CHECK(countAssigns(l, 0x601) >= 1);  // ZF
            CHECK(countAssigns(l, 0x600) >= 1);  // CF
            CHECK(countAssigns(l, 0x604) >= 1);  // PF
        }
        {
            LiftedInsn l = lifted({0x66, 0x0F, 0x2F, 0xC1}, 0x10224); // comisd
            CHECK(!hasUnsupportedMarker(l));
            CHECK(countAssigns(l, 0x603) >= 1);  // OF cleared
            CHECK(countAssigns(l, 0x602) >= 1);  // SF cleared
        }
        // int <-> FP conversions.
        {
            LiftedInsn l = lifted({0xF3, 0x0F, 0x2A, 0xC1}, 0x10230);
            const dc::Expr* cat = nullptr;
            for (const auto& st : l.stmts) {
                if (st.kind == StmtKind::Assign && st.dst == 0x4000 &&
                    st.value && st.value->kind == dc::Expr::Kind::Concat) {
                    cat = st.value.get();
                    break;
                }
            }
            CHECK(cat != nullptr);  // cvtsi2ss xmm0,ecx
            if (cat) {
                CHECK(cat->concatHiBits == 96);
                CHECK(cat->concatLoBits == 32);
            }
        }
        lifted({0xF3, 0x0F, 0x2D, 0xC1}, 0x10234);       // cvtss2si eax,xmm1
        lifted({0xF2, 0x48, 0x0F, 0x2C, 0xC1}, 0x10238); // cvttsd2si rax,xmm1
        // packed integer ALU (incl. SSE4.1 q forms).
        lifted({0x66, 0x0F, 0xFC, 0xC1}, 0x10240);       // paddb xmm0,xmm1
        lifted({0x66, 0x0F, 0xFB, 0xC1}, 0x10244);       // psubq xmm0,xmm1
        lifted({0x66, 0x0F, 0x74, 0xC1}, 0x10248);       // pcmpeqb
        lifted({0x66, 0x0F, 0x38, 0x29, 0xC1}, 0x1024C); // pcmpeqq
        lifted({0x66, 0x0F, 0x65, 0xC1}, 0x10250);       // pcmpgtw
        lifted({0x66, 0x0F, 0x38, 0x37, 0xC1}, 0x10254); // pcmpgtq
        lifted({0xC5, 0xF1, 0xFC, 0xC2}, 0x10258);       // vpaddb xmm0,xmm1,xmm2
        lifted({0xC5, 0xF1, 0x76, 0xC2}, 0x1025C);       // vpcmpeqd
        // Packed lane joining records the accumulated subvector width at
        // every nested Concat. paddb is upper-15-bytes : byte0; psubq is
        // qword1 : qword0. These layouts must survive even when lane
        // expressions are rewritten or their width wrappers fold away.
        {
            LiftedInsn l = lifted({0x66, 0x0F, 0xFC, 0xC1}, 0x10240);
            const dc::Expr* cat = nullptr;
            for (const auto& st : l.stmts) {
                if (st.kind == StmtKind::Assign && st.dst == 0x4000 &&
                    st.value && st.value->kind == dc::Expr::Kind::Concat) {
                    cat = st.value.get();
                    break;
                }
            }
            CHECK(cat != nullptr);
            if (cat) {
                CHECK(cat->concatHiBits == 120);
                CHECK(cat->concatLoBits == 8);
                CHECK(cat->bits == 128);
            }
        }
        {
            LiftedInsn l = lifted({0x66, 0x0F, 0xFB, 0xC1}, 0x10244);
            const dc::Expr* cat = nullptr;
            for (const auto& st : l.stmts) {
                if (st.kind == StmtKind::Assign && st.dst == 0x4000 &&
                    st.value && st.value->kind == dc::Expr::Kind::Concat) {
                    cat = st.value.get();
                    break;
                }
            }
            CHECK(cat != nullptr);
            if (cat) {
                CHECK(cat->concatHiBits == 64);
                CHECK(cat->concatLoBits == 64);
                CHECK(cat->bits == 128);
            }
        }
        // packed shifts (imm + register count, byte shifts).
        lifted({0x66, 0x0F, 0x71, 0xF0, 0x05}, 0x10260); // psllw xmm0,5
        lifted({0x66, 0x0F, 0xE1, 0xC1}, 0x10266);       // psraw xmm0,xmm1
        lifted({0x66, 0x0F, 0x73, 0xD8, 0x04}, 0x1026A); // psrldq xmm0,4
        {
            // Byte shift by exactly 8: the zero half is a bare 64-bit
            // immediate (maskTo is identity at 64), so the concat must
            // carry both lane widths explicitly or emission cannot prove
            // the 64:64 layout.
            LiftedInsn l = lifted({0x66, 0x0F, 0x73, 0xFA, 0x08}, 0x1026B);
            const dc::Expr* cat = nullptr;
            for (const auto& st : l.stmts) {
                if (st.kind == StmtKind::Assign && st.dst == 0x4002 &&
                    st.value && st.value->kind == dc::Expr::Kind::Concat) {
                    cat = st.value.get();
                    break;
                }
            }
            CHECK(cat != nullptr);
            if (cat) {
                CHECK(cat->concatHiBits == 64);
                CHECK(cat->concatLoBits == 64);
                CHECK(cat->bits == 128);
            }
        }
        lifted({0xC5, 0xE9, 0x71, 0xD0, 0x05}, 0x1026F); // vpsrlw xmm2,xmm0,5
        // unpack + shuffle.
        lifted({0x66, 0x0F, 0x60, 0xC1}, 0x10274);       // punpcklbw
        lifted({0x66, 0x0F, 0x6D, 0xC1}, 0x10278);       // punpckhqdq
        lifted({0x66, 0x0F, 0x70, 0xC1, 0x1B}, 0x1027C); // pshufd
        lifted({0xC5, 0xF9, 0x70, 0xC1, 0x1B}, 0x10281); // vpshufd
        lifted({0x0F, 0xC6, 0xC1, 0x1B}, 0x10286);       // shufps
        lifted({0x66, 0x0F, 0xC6, 0xC1, 0x01}, 0x1028A); // shufpd
        lifted({0x0F, 0x12, 0xC1}, 0x1028F);             // movhlps
        lifted({0x0F, 0x16, 0xC1}, 0x10292);             // movlhps
        // extract / insert.
        lifted({0x66, 0x0F, 0x3A, 0x17, 0xC1, 0x02}, 0x10295); // extractps
        lifted({0x66, 0x0F, 0x3A, 0x16, 0xC1, 0x01}, 0x1029B); // pextrd
        lifted({0x66, 0x48, 0x0F, 0x3A, 0x16, 0xC1, 0x01},
               0x102A1);                                        // pextrq rax
        lifted({0x66, 0x0F, 0x3A, 0x21, 0xC1, 0x10}, 0x102A7); // insertps
        lifted({0x66, 0x0F, 0x3A, 0x22, 0xC1, 0x02}, 0x102AD); // pinsrd
        lifted({0x66, 0x48, 0x0F, 0x3A, 0x22, 0xC1, 0x01},
               0x102B3);                                        // pinsrq
        lifted({0x66, 0x0F, 0xC4, 0xC0, 0x03}, 0x102B8); // pinsrw xmm0,eax,3
        lifted({0x66, 0x0F, 0xC5, 0xC8, 0x02}, 0x102BD); // pextrw ecx,xmm0,2
        // pmovmskb.
        lifted({0x66, 0x0F, 0xD7, 0xC1}, 0x102B9);       // pmovmskb eax,xmm1
        // packed FP arithmetic + bitwise logic.
        lifted({0x0F, 0x58, 0xC1}, 0x102BD);             // addps
        lifted({0x66, 0x0F, 0x58, 0xC1}, 0x102C0);       // addpd
        lifted({0x0F, 0x54, 0xC1}, 0x102C3);             // andps
        lifted({0x0F, 0x57, 0xC1}, 0x102C6);             // xorps
        lifted({0xC5, 0xF0, 0x58, 0xC2}, 0x102C9);       // vaddps xmm0,xmm1,xmm2
        // integer gaps: movbe / crc32 / rdpid / xgetbv / cmpxchg16b /
        // movnti.
        lifted({0x0F, 0x38, 0xF0, 0x03}, 0x102CD);       // movbe eax,[rbx]
        lifted({0x0F, 0x38, 0xF1, 0x03}, 0x102D1);       // movbe [rbx],eax
        lifted({0xF2, 0x0F, 0x38, 0xF0, 0xC1}, 0x102D5); // crc32 eax,cl
        lifted({0xF2, 0x0F, 0x38, 0xF1, 0xC1}, 0x102DA); // crc32 eax,ecx
        lifted({0xF2, 0x48, 0x0F, 0x38, 0xF1, 0xC1},
               0x102DF);                                 // crc32 rax,rcx
        lifted({0xF3, 0x0F, 0xC7, 0xF8}, 0x102E5);       // rdpid rax
        lifted({0x0F, 0x01, 0xD0}, 0x102E9);             // xgetbv
        lifted({0x48, 0x0F, 0xC7, 0x0B}, 0x102EC);       // cmpxchg16b [rbx]
        lifted({0x0F, 0xC3, 0x03}, 0x102F0);             // movnti [rbx],eax
        // cpuid -> opaque clobbers of eax..edx (no marker).
        {
            LiftedInsn l = lifted({0x0F, 0xA2}, 0x102F4);
            CHECK(!hasUnsupportedMarker(l));
            CHECK(countAssigns(l, 1) >= 1);  // rax
            CHECK(countAssigns(l, 4) >= 1);  // rbx
            CHECK(countAssigns(l, 2) >= 1);  // rcx
            CHECK(countAssigns(l, 3) >= 1);  // rdx
        }
        // hint/fence insns are nops (no marker).
        lifted({0x0F, 0xAE, 0xE8}, 0x102F8);             // lfence
        lifted({0xC5, 0xF8, 0x77}, 0x102FB);             // vzeroupper
        lifted({0x0F, 0x0D, 0x00}, 0x102FE);             // prefetch [rax]
        // ---- round 3: BMI1/BMI2 ----
        lifted({0xC4, 0xE2, 0x70, 0xF2, 0xC8}, 0x10300); // andn ecx,ecx,eax
        lifted({0xC4, 0xE2, 0xF0, 0xF2, 0xC8}, 0x10305); // andn rcx,rcx,rax
        lifted({0xC4, 0xE2, 0x79, 0xF7, 0xC1}, 0x1030A); // shlx eax,ecx,eax
        lifted({0xC4, 0xE2, 0x7A, 0xF7, 0xC1}, 0x1030F); // sarx eax,ecx,eax
        lifted({0xC4, 0xE2, 0x7B, 0xF7, 0xC1}, 0x10314); // shrx eax,ecx,eax
        lifted({0xC4, 0xE2, 0xFB, 0xF7, 0xC1}, 0x10319); // shrx rax,rcx,rax
        lifted({0xC4, 0xE2, 0x78, 0xF7, 0xC1}, 0x1031E); // bextr eax,ecx,eax
        lifted({0xC4, 0xE2, 0xF8, 0xF5, 0xC1}, 0x10323); // bzhi rax,rcx,rax
        lifted({0xC4, 0xE2, 0x7A, 0xF5, 0xC1}, 0x10328); // pext eax,eax,ecx
        lifted({0xC4, 0xE2, 0x7B, 0xF5, 0xC1}, 0x1032D); // pdep eax,eax,ecx
        lifted({0xC4, 0xE2, 0xFA, 0xF5, 0xC1}, 0x10332); // pext rax,rax,rcx
        lifted({0xC4, 0xE2, 0xFB, 0xF5, 0xC1}, 0x10337); // pdep rax,rax,rcx
        lifted({0xC4, 0xE2, 0x78, 0xF3, 0xC9}, 0x1033C); // blsr eax,ecx
        lifted({0xC4, 0xE2, 0x78, 0xF3, 0xD1}, 0x10341); // blsmsk eax,ecx
        lifted({0xC4, 0xE2, 0x78, 0xF3, 0xD9}, 0x10346); // blsi eax,ecx
        lifted({0xC4, 0xE2, 0xFB, 0xF6, 0xC1}, 0x1034B); // mulx rax,rax,rcx
        lifted({0xC4, 0xE3, 0x7B, 0xF0, 0xC3, 0x05}, 0x10350); // rorx eax,ebx,5
        lifted({0xC4, 0xE3, 0xFB, 0xF0, 0xC3, 0x05}, 0x10356); // rorx rax,rbx,5
        // ---- SSE4.1/4.2 + SSSE3 packed int ----
        lifted({0x66, 0x0F, 0x38, 0x17, 0xC1}, 0x1035C); // ptest xmm0,xmm1
        lifted({0xC4, 0xE2, 0x79, 0x17, 0xC1}, 0x10361); // vptest xmm0,xmm1
        lifted({0x66, 0x0F, 0x38, 0x20, 0xC1}, 0x10366); // pmovsxbw
        lifted({0x66, 0x0F, 0x38, 0x21, 0xC1}, 0x1036B); // pmovsxbd
        lifted({0x66, 0x0F, 0x38, 0x22, 0xC1}, 0x10370); // pmovsxbq
        lifted({0x66, 0x0F, 0x38, 0x23, 0xC1}, 0x10375); // pmovsxwd
        lifted({0x66, 0x0F, 0x38, 0x24, 0xC1}, 0x1037A); // pmovsxwq
        lifted({0x66, 0x0F, 0x38, 0x25, 0xC1}, 0x1037F); // pmovsxdq
        lifted({0x66, 0x0F, 0x38, 0x30, 0xC1}, 0x10384); // pmovzxbw
        lifted({0x66, 0x0F, 0x38, 0x31, 0xC1}, 0x10389); // pmovzxbd
        lifted({0x66, 0x0F, 0x38, 0x32, 0xC1}, 0x1038E); // pmovzxbq
        lifted({0x66, 0x0F, 0x38, 0x33, 0xC1}, 0x10393); // pmovzxwd
        lifted({0x66, 0x0F, 0x38, 0x34, 0xC1}, 0x10398); // pmovzxwq
        lifted({0x66, 0x0F, 0x38, 0x35, 0xC1}, 0x1039D); // pmovzxdq
        lifted({0xC4, 0xE2, 0x79, 0x20, 0xC1}, 0x103A2); // vpmovsxbw
        lifted({0x66, 0x0F, 0x38, 0x38, 0xC1}, 0x103A7); // pminsb
        lifted({0x66, 0x0F, 0x38, 0x39, 0xC1}, 0x103AC); // pminsd
        lifted({0x66, 0x0F, 0x38, 0x3A, 0xC1}, 0x103B1); // pminuw
        lifted({0x66, 0x0F, 0x38, 0x3B, 0xC1}, 0x103B6); // pminud
        lifted({0x66, 0x0F, 0x38, 0x3C, 0xC1}, 0x103BB); // pmaxsb
        lifted({0x66, 0x0F, 0x38, 0x3D, 0xC1}, 0x103C0); // pmaxsd
        lifted({0x66, 0x0F, 0x38, 0x3E, 0xC1}, 0x103C5); // pmaxuw
        lifted({0x66, 0x0F, 0x38, 0x3F, 0xC1}, 0x103CA); // pmaxud
        lifted({0x66, 0x0F, 0xDA, 0xC1}, 0x103CF);       // pminub
        lifted({0x66, 0x0F, 0xDE, 0xC1}, 0x103D3);       // pmaxub
        lifted({0x66, 0x0F, 0xEA, 0xC1}, 0x103D7);       // pminsw
        lifted({0x66, 0x0F, 0xEE, 0xC1}, 0x103DB);       // pmaxsw
        lifted({0xC4, 0xE2, 0x79, 0x38, 0xC1}, 0x103DF); // vpminsb
        lifted({0xC4, 0xE2, 0x79, 0x3A, 0xC1}, 0x103E4); // vpminuw
        lifted({0x66, 0x0F, 0x63, 0xC1}, 0x103E9);       // packsswb
        lifted({0x66, 0x0F, 0x6B, 0xC1}, 0x103ED);       // packssdw
        lifted({0x66, 0x0F, 0x67, 0xC1}, 0x103F1);       // packuswb
        lifted({0x66, 0x0F, 0x38, 0x2B, 0xC1}, 0x103F5); // packusdw
        lifted({0xC4, 0xE1, 0x79, 0x63, 0xC1}, 0x103FA); // vpacksswb
        lifted({0xC4, 0xE1, 0x79, 0x6B, 0xC1}, 0x103FF); // vpackssdw
        lifted({0xC4, 0xE1, 0x79, 0x67, 0xC1}, 0x10404); // vpackuswb
        lifted({0xC4, 0xE2, 0x79, 0x2B, 0xC1}, 0x10409); // vpackusdw
        lifted({0x66, 0x0F, 0x38, 0x00, 0xC1}, 0x1040E); // pshufb
        lifted({0xC4, 0xE2, 0x79, 0x00, 0xC1}, 0x10413); // vpshufb
        lifted({0x66, 0x0F, 0x3A, 0x0F, 0xC1, 0x05}, 0x10418); // palignr
        lifted({0xC4, 0xE3, 0x79, 0x0F, 0xC1, 0x05}, 0x1041E); // vpalignr
        lifted({0x66, 0x0F, 0xF6, 0xC1}, 0x10424);       // psadbw
        lifted({0xC4, 0xE1, 0x79, 0xF6, 0xC1}, 0x10428); // vpsadbw
        lifted({0x66, 0x0F, 0x38, 0x41, 0xC1}, 0x1042D); // phminposuw
        lifted({0xC4, 0xE2, 0x79, 0x41, 0xC1}, 0x10432); // vphminposuw
        lifted({0x66, 0x0F, 0x38, 0x1C, 0xC1}, 0x10437); // pabsb
        lifted({0x66, 0x0F, 0x38, 0x08, 0xC1}, 0x1043C); // psignb
        lifted({0x66, 0x0F, 0xF5, 0xC1}, 0x10441);       // pmaddwd
        lifted({0xC4, 0xE1, 0x79, 0xF5, 0xC1}, 0x10445); // vpmaddwd
        lifted({0x66, 0x0F, 0x38, 0x04, 0xC1}, 0x1044A); // pmaddubsw
        lifted({0xC4, 0xE2, 0x79, 0x04, 0xC1}, 0x1044F); // vpmaddubsw
        lifted({0xC4, 0xE2, 0x79, 0x1C, 0xC1}, 0x10454); // vpabsb
        // ---- FP<->FP / int<->FP packed conversions ----
        {
            auto checkScalarCvt = [&](std::vector<uint8_t> bytes, Addr pc,
                                      unsigned hiBits, unsigned loBits) {
                LiftedInsn l = lifted(std::move(bytes), pc);
                bool found = false;
                for (const auto& st : l.stmts) {
                    if (st.kind != StmtKind::Assign || st.dst != 0x4000 ||
                        !st.value || st.value->kind != dc::Expr::Kind::Concat)
                        continue;
                    found = true;
                    CHECK(st.value->concatHiBits == hiBits);
                    CHECK(st.value->concatLoBits == loBits);
                    break;
                }
                CHECK(found);
            };
            checkScalarCvt({0xF3, 0x0F, 0x5A, 0xC1}, 0x10459, 64, 64);
            checkScalarCvt({0xF2, 0x0F, 0x5A, 0xC1}, 0x1045D, 96, 32);
        }
        lifted({0x0F, 0x5A, 0xC1}, 0x10461);             // cvtps2pd
        lifted({0x66, 0x0F, 0x5A, 0xC1}, 0x10464);       // cvtpd2ps
        lifted({0x0F, 0x5B, 0xC1}, 0x10468);             // cvtdq2ps
        lifted({0x66, 0x0F, 0x5B, 0xC1}, 0x1046B);       // cvtps2dq
        lifted({0xF3, 0x0F, 0x5B, 0xC1}, 0x1046F);       // cvttps2dq
        lifted({0xF3, 0x0F, 0xE6, 0xC1}, 0x10473);       // cvtdq2pd
        lifted({0xF2, 0x0F, 0xE6, 0xC1}, 0x10477);       // cvtpd2dq
        lifted({0x66, 0x0F, 0xE6, 0xC1}, 0x1047B);       // cvttpd2dq
        lifted({0xC5, 0xF8, 0x5B, 0xC1}, 0x1047F);       // vcvtdq2ps
        lifted({0xC5, 0xF9, 0x5B, 0xC1}, 0x10483);       // vcvtps2dq
        lifted({0xC5, 0xF9, 0x5A, 0xC1}, 0x10487);       // vcvtpd2ps
        // cmpxchg8b m64.
        lifted({0x0F, 0xC7, 0x08}, 0x1048B);             // cmpxchg8b [rax]
    }

    // ---- round-4 coverage: x87 FPU + misc ---------------------------
    {
        auto lifted = [&](std::vector<uint8_t> bytes, Addr pc) {
            DecodedInsn d = dec(be, bytes, pc);
            LiftedInsn l = be.liftDecoded(d);
            if (hasUnsupportedMarker(l)) {
                std::fprintf(stderr, "  unsupported marker at 0x%llx bytes:",
                             static_cast<unsigned long long>(pc));
                for (uint8_t b : bytes) std::fprintf(stderr, " %02x", b);
                std::fprintf(stderr, "\n");
            }
            CHECK(!hasUnsupportedMarker(l));
            return l;
        };
        auto hasStore = [](const LiftedInsn& l) {
            for (const auto& s : l.stmts)
                if (s.kind == dc::StmtKind::Store) return true;
            return false;
        };

        // x87 loads/stores.
        lifted({0xD9, 0x00}, 0x11000);                     // fld dword [rax]
        lifted({0xDD, 0x00}, 0x11002);                     // fld qword [rax]
        lifted({0xD9, 0x18}, 0x11004);                     // fstp dword [rax]
        lifted({0xDD, 0x18}, 0x11006);                     // fstp qword [rax]
        // fstp tbyte [rax] (DB 38) stays opaque: m80 is unmodeled
        // (checked in the marker block below).
        lifted({0xDB, 0x00}, 0x1100A);                     // fild dword [rax]
        lifted({0xDF, 0x28}, 0x1100C);                     // fild qword [rax]
        lifted({0xDB, 0x1B}, 0x1100E);                     // fistp dword [rbx]
        lifted({0xDF, 0x3B}, 0x11010);                     // fistp qword [rbx]
        lifted({0xD9, 0xC0}, 0x11012);                     // fld st0
        lifted({0xD9, 0xC1}, 0x11014);                     // fld st1
        // x87 arithmetic (register + memory forms, P forms).
        lifted({0xD8, 0xC1}, 0x11016);                     // fadd st0, st1
        lifted({0xDC, 0xC1}, 0x11018);                     // fadd st1, st0
        lifted({0xDE, 0xC1}, 0x1101A);                     // faddp st1, st0
        lifted({0xD8, 0xE1}, 0x1101C);                     // fsub st0, st1
        lifted({0xDE, 0xE9}, 0x1101E);                     // fsubp st1, st0
        lifted({0xDE, 0xF9}, 0x11020);                     // fdivp st1, st0
        lifted({0xDC, 0x0B}, 0x11022);                     // fmul qword [rbx]
        lifted({0xDC, 0x33}, 0x11024);                     // fdiv qword [rbx]
        lifted({0xDE, 0xC9}, 0x11026);                     // fmulp st1, st0
        lifted({0xDE, 0xD9}, 0x11028);                     // fcompp
        lifted({0xDF, 0xF1}, 0x1102A);                     // fcomip st1
        lifted({0xDB, 0xE9}, 0x1102C);                     // fucomi st1
        lifted({0xDF, 0xE9}, 0x1102E);                     // fucomip st1
        lifted({0xD8, 0xD1}, 0x11030);                     // fcom st1
        lifted({0xDD, 0xE1}, 0x11032);                     // fucom st1
        lifted({0xDA, 0xC1}, 0x11034);                     // fcmovb st1
        lifted({0xDA, 0xC9}, 0x11036);                     // fcmove st1
        lifted({0xD9, 0xC9}, 0x11038);                     // fxch st1
        // x87 unary / transcendental (intrinsic-backed).
        lifted({0xD9, 0xE0}, 0x1103A);                     // fchs
        lifted({0xD9, 0xE1}, 0x1103C);                     // fabs
        lifted({0xD9, 0xFA}, 0x1103E);                     // fsqrt
        lifted({0xD9, 0xFE}, 0x11040);                     // fsin
        lifted({0xD9, 0xFF}, 0x11042);                     // fcos
        lifted({0xD9, 0xF0}, 0x11044);                     // f2xm1
        lifted({0xD9, 0xF2}, 0x11046);                     // fptan
        lifted({0xD9, 0xF3}, 0x11048);                     // fpatan
        lifted({0xD9, 0xF1}, 0x1104A);                     // fyl2x
        lifted({0xD9, 0xF9}, 0x1104C);                     // fyl2xp1
        lifted({0xD9, 0xF8}, 0x1104E);                     // fprem
        lifted({0xD9, 0xF5}, 0x11050);                     // fprem1
        lifted({0xD9, 0xFD}, 0x11052);                     // fscale
        // x87 constants / top / status word / misc.
        lifted({0xD9, 0xE8}, 0x11054);                     // fld1
        lifted({0xD9, 0xEB}, 0x11056);                     // fldpi
        lifted({0xD9, 0xEE}, 0x11058);                     // fldz
        lifted({0xD9, 0xF7}, 0x1105A);                     // fincstp
        lifted({0xD9, 0xF6}, 0x1105C);                     // fdecstp
        lifted({0xDB, 0xE3}, 0x1105E);                     // fninit
        lifted({0xDF, 0xE0}, 0x11060);                     // fnstsw ax
        lifted({0xDD, 0x38}, 0x11062);                     // fnstsw [rax]
        lifted({0xD9, 0x38}, 0x11064);                     // fnstcw [rax]
        lifted({0xD9, 0x28}, 0x11066);                     // fldcw [rax]
        lifted({0xDD, 0xC1}, 0x11068);                     // ffree st1
        lifted({0xDF, 0xC1}, 0x1106A);                     // ffreep st1
        lifted({0x9B}, 0x1106C);                           // fwait
        // fst qword [rax] has a Store; fstp st(i) pops.
        CHECK(hasStore(lifted({0xDD, 0x10}, 0x11070)));    // fst qword [rax]
        CHECK(hasStore(lifted({0xD9, 0x10}, 0x11072)));    // fst dword [rax]

        // ADX carry chain (Zydis does not decode ADOX in this build —
        // the lifter still has the case for completeness).
        lifted({0x66, 0x0F, 0x38, 0xF6, 0xC3}, 0x11100);   // adcx rax, rbx
        // Timestamp.
        lifted({0x0F, 0x31}, 0x1110A);                     // rdtsc
        lifted({0x0F, 0x01, 0xF9}, 0x1110C);               // rdtscp
        // Random.
        lifted({0x66, 0x0F, 0xC7, 0xF0}, 0x1110F);         // rdrand ax? see note
        lifted({0x66, 0x0F, 0xC7, 0xF8}, 0x11114);         // rdseed rax
        // Far loads: only the offset lands in the GPR.
        lifted({0x0F, 0xB4, 0x03}, 0x11119);               // lfs eax, [rbx]
        lifted({0x0F, 0xB5, 0x03}, 0x1111C);               // lgs eax, [rbx]
        lifted({0x0F, 0xB2, 0x03}, 0x1111F);               // lss eax, [rbx]
        // Flag <-> AH and xlat.
        lifted({0x9E}, 0x11122);                           // sahf
        lifted({0x9F}, 0x11123);                           // lahf
        lifted({0xD7}, 0x11124);                           // xlat
        // Cache ops as nops.
        lifted({0x0F, 0x01, 0x38}, 0x11125);               // invlpg [rax]
        lifted({0x0F, 0x09}, 0x11128);                     // wbinvd
        lifted({0x0F, 0x08}, 0x1112A);                     // invd
        // x87 environment save/restore (round 5): all modeled — the
        // env image stores the live FSW/TOP and the ST slots carry the
        // modeled 64-bit double patterns; loads read them back.
        CHECK(hasStore(lifted({0xD9, 0x30}, 0x11080)));   // fnstenv [rax]
        CHECK(hasStore(lifted({0xDD, 0x30}, 0x11082)));   // fnsave [rax]
        {
            // fxsave ST/MM slots are fixed 64:64 concatenations: low qword
            // = modeled double bits, high qword = zero. The zero operands
            // cannot carry width metadata structurally (constant extraction
            // folds), so the lifter must record the layout explicitly.
            LiftedInsn l = lifted({0x0F, 0xAE, 0x00}, 0x11084); // fxsave [rax]
            bool sawStSlot = false;
            bool sawZeroSlot = false;
            for (const auto& st : l.stmts) {
                if (st.kind != StmtKind::Store || st.width != 16 ||
                    !st.value || st.value->kind != dc::Expr::Kind::Concat ||
                    st.value->concatHiBits != 64 ||
                    st.value->concatLoBits != 64)
                    continue;
                if (st.value->rhs && st.value->rhs->kind == dc::Expr::Kind::Imm)
                    sawZeroSlot = true;
                else
                    sawStSlot = true;
            }
            CHECK(sawStSlot);
            CHECK(sawZeroSlot);
        }
        lifted({0xD9, 0x28}, 0x11088);                    // fldenv [rax]
        lifted({0xDD, 0x20}, 0x1108A);                    // frstor [rax]
        {
            LiftedInsn l = lifted({0x0F, 0xAE, 0x08}, 0x1108C); // fxrstor
            CHECK(!hasUnsupportedMarker(l));
        }
        {
            // xrstor [rax] (0F AE /5): legacy-region reload reuses the
            // fxrstor machinery.
            LiftedInsn l = lifted({0x0F, 0xAE, 0x28}, 0x1108E);
            CHECK(!hasUnsupportedMarker(l));
        }
        {
            // stmxcsr [rax] (0F AE /3): stores the MXCSR reset image.
            LiftedInsn l = lifted({0x0F, 0xAE, 0x18}, 0x11095);
            CHECK(!hasUnsupportedMarker(l));
            CHECK(hasStore(l));
        }
        {
            // ldmxcsr [rax] (0F AE /2): no-op under unmodeled control.
            LiftedInsn l = lifted({0x0F, 0xAE, 0x10}, 0x11097);
            CHECK(!hasUnsupportedMarker(l));
        }
        {
            // rstorssp [rax] (F3 0F 01 /5): CET no-op.
            LiftedInsn l = lifted({0xF3, 0x0F, 0x01, 0x28}, 0x11099);
            CHECK(!hasUnsupportedMarker(l));
        }
        // 66h-prefixed 16-bit env layouts.
        CHECK(hasStore(lifted({0x66, 0xD9, 0x30}, 0x11090))); // fnstenv m14
        CHECK(hasStore(lifted({0x66, 0xDD, 0x30}, 0x11093))); // fnsave m94
        lifted({0x66, 0xD9, 0x28}, 0x11096);              // fldenv m14
        lifted({0x66, 0xDD, 0x20}, 0x11099);              // frstor m94
        // fxam and the m80 fldt/fstpt forms are now modeled — fxam
        // classifies into exact FSW condition bits; m80 round-trips as
        // Concat(load16 at +8, load64 at +0) / split stores.
        {
            LiftedInsn l = lifted({0xD9, 0xE5}, 0x111F0);  // fxam
            CHECK(!hasUnsupportedMarker(l));
        }
        {
            LiftedInsn l = lifted({0xDB, 0x38}, 0x111F2);  // fstp tbyte [rax]
            CHECK(!hasUnsupportedMarker(l));
            CHECK(hasStore(l));
        }
        {
            LiftedInsn l = lifted({0xDB, 0x28}, 0x111F4);  // fld tbyte [rax]
            CHECK(!hasUnsupportedMarker(l));
        }
        // Still-unsupported x87 forms -> marker expected.
        for (const auto& bytes : std::vector<std::vector<uint8_t>>{
                 {0xDF, 0x30},          // fbstp [rax]
                 {0xDF, 0x20},          // fbld [rax]
                 {0xD9, 0xF4},          // fxtract
                 {0xD9, 0xFB},          // fsincos
                 // EVEX/AVX-512 forms outside the lifted subset stay
                 // opaque: non-default embedded rounding, permutes and
                 // the gather/scatter-prefetch hints. Masked stores and
                 // scatters lift to per-lane predicated Stores (see the
                 // EVEX block above).
                 {0x62, 0xF2, 0x75, 0x48, 0x36, 0xC2},  // vpermd zmm0,zmm1,zmm2
                 {0x62, 0xF1, 0x74, 0x39, 0x58, 0xC2},  // vaddps z0{k1},z1,z2 {rd-sae}
                 {0x62, 0xF1, 0x74, 0x59, 0x58, 0xC2},  // vaddps z0{k1},z1,z2 {ru-sae}
                 {0x62, 0xF1, 0x74, 0x79, 0x58, 0xC2},  // vaddps z0{k1},z1,z2 {rz-sae}
             }) {
            DecodedInsn d = dec(be, bytes, 0x11200);
            CHECK(hasUnsupportedMarker(be.liftDecoded(d)));
        }
        // Resumable trap gates -> marker expected, but no static exit.
        for (const auto& bytes : std::vector<std::vector<uint8_t>>{
                 {0xCD, 0x03},          // int 3
                 {0xF1},                // int1
             }) {
            DecodedInsn d = dec(be, bytes, 0x11300);
            const LiftedInsn l = be.liftDecoded(d);
            CHECK(hasUnsupportedMarker(l));
            CHECK(!l.term.trap);
        }
        // hlt/ud0/ud1/ud2 have no ordinary fallthrough and need no opaque
        // instruction marker: the trap-flagged Return is the explicit exit.
        for (const auto& bytes : std::vector<std::vector<uint8_t>>{
                 {0xF4},                // hlt
                 {0x0F, 0xFF, 0xC0},    // ud0 eax, eax
                 {0x0F, 0xB9, 0xC0},    // ud1 eax, eax
                 {0x0F, 0x0B},          // ud2
             }) {
            DecodedInsn d = dec(be, bytes, 0x11300);
            const LiftedInsn l = be.liftDecoded(d);
            CHECK(!hasUnsupportedMarker(l));
            CHECK(l.stmts.empty());
            CHECK(l.term.kind == TermKind::Return);
            CHECK(l.term.trap);
        }
        // syscall (0F 05) -> kScX64Syscall marker + honest register
        // modeling: rax/r11 opaque, rcx = next rip.
        {
            DecodedInsn d = dec(be, {0x0F, 0x05}, 0x11300);
            LiftedInsn l = be.liftDecoded(d);
            CHECK(!hasUnsupportedMarker(l));
            bool sawSc = false;
            for (const auto& s : l.stmts) {
                if (s.kind == StmtKind::Syscall &&
                    s.syscallNum == dc::kScX64Syscall)
                    sawSc = true;
            }
            CHECK(sawSc);
        }
        // CET saveprevssp is shadow-stack bookkeeping only: silent in the
        // application dataflow model, just like incssp/rstorssp.
        {
            DecodedInsn d = dec(be, {0xF3, 0x0F, 0x01, 0xEA}, 0x11320);
            const LiftedInsn l = be.liftDecoded(d);
            CHECK(!hasUnsupportedMarker(l));
            CHECK(l.stmts.empty());
            CHECK(l.term.kind == TermKind::Fall);
        }
        // xsave/xsavec keep distinct opaque processor-state markers instead
        // of collapsing to the generic unsupported-instruction ebreak.
        for (const auto& tc : std::vector<std::pair<std::vector<uint8_t>, uint32_t>>{
                 {{0x0F, 0xAE, 0x64, 0x24, 0x40}, dc::kScX64Xsave},   // xsave 0x40(rsp)
                 {{0x0F, 0xC7, 0x64, 0x24, 0x40}, dc::kScX64Xsavec},  // xsavec 0x40(rsp)
             }) {
            DecodedInsn d = dec(be, tc.first, 0x11330);
            const LiftedInsn l = be.liftDecoded(d);
            CHECK(!hasUnsupportedMarker(l));
            bool sawMarker = false;
            for (const auto& s : l.stmts)
                sawMarker |= s.kind == StmtKind::Syscall &&
                             s.syscallNum == tc.second;
            CHECK(sawMarker);
            CHECK(l.term.kind == TermKind::Fall);
        }
        // pcmpistrm uses the same string matrix as pcmpistri but returns
        // the IntRes2 mask in xmm0; crucially it must not write ecx.
        {
            DecodedInsn d = dec(be, {0x66, 0x0F, 0x3A, 0x62, 0xCB, 0x02},
                                0x11340);
            const LiftedInsn l = be.liftDecoded(d);
            CHECK(!hasUnsupportedMarker(l));
            bool writesXmm0 = false;
            bool writesRcx = false;
            for (const auto& s : l.stmts) {
                if (s.kind != StmtKind::Assign) continue;
                writesXmm0 |= s.dst == 0x4000;
                writesRcx |= s.dst == 2;
            }
            CHECK(writesXmm0);
            CHECK(!writesRcx);
        }
        // Negative controls: word elements and aggregations outside the
        // proven equal-any/equal-each matrix must remain opaque rather than
        // risk a wrong string result.
        for (uint8_t ib : {0x01, 0x04}) {
            DecodedInsn d = dec(be, {0x66, 0x0F, 0x3A, 0x62, 0xCB, ib},
                                0x11350);
            CHECK(hasUnsupportedMarker(be.liftDecoded(d)));
        }
    }

    // ---- round 5: MMX + env-save family + audit quick wins ---------
    {
        auto lifted = [&](std::vector<uint8_t> bytes, Addr pc) {
            DecodedInsn d = dec(be, bytes, pc);
            LiftedInsn l = be.liftDecoded(d);
            if (hasUnsupportedMarker(l)) {
                std::fprintf(stderr, "  unsupported marker at 0x%llx bytes:",
                             static_cast<unsigned long long>(pc));
                for (uint8_t b : bytes) std::fprintf(stderr, " %02x", b);
                std::fprintf(stderr, "\n");
            }
            CHECK(!hasUnsupportedMarker(l));
            return l;
        };
        auto hasStore = [](const LiftedInsn& l) {
            for (const auto& s : l.stmts)
                if (s.kind == dc::StmtKind::Store) return true;
            return false;
        };

        // MMX moves (0F 6E/7E/6F/7F without prefixes are the mm forms;
        // mm regs alias the x87 phys slots).
        lifted({0x0F, 0x6E, 0xC0}, 0x12000);   // movd mm0, eax
        lifted({0x0F, 0x7E, 0xC0}, 0x12003);   // movd eax, mm0
        lifted({0x0F, 0x6F, 0xC1}, 0x12006);   // movq mm0, mm1
        lifted({0x0F, 0x6F, 0x00}, 0x12009);   // movq mm0, [rax]
        lifted({0x0F, 0x7F, 0x08}, 0x1200C);   // movq [rax], mm1
        lifted({0x0F, 0xE7, 0x08}, 0x1200F);   // movntq [rax], mm1
        CHECK(hasStore(lifted({0x0F, 0xE7, 0x08}, 0x12012)));
        // MMX packed integer ALU (mm, mm/m64 forms).
        lifted({0x0F, 0xFC, 0xC1}, 0x12015);   // paddb mm0, mm1
        lifted({0x0F, 0xFA, 0xC1}, 0x12018);   // psubd mm0, mm1
        lifted({0x0F, 0xDC, 0xC1}, 0x1201B);   // paddusb mm0, mm1
        lifted({0x0F, 0xE9, 0xC1}, 0x1201E);   // psubsw mm0, mm1
        lifted({0x0F, 0xED, 0xC1}, 0x12021);   // paddsw mm0, mm1
        lifted({0x0F, 0x74, 0xC1}, 0x120C5);   // pcmpeqb mm0, mm1
        lifted({0x0F, 0x64, 0xC1}, 0x12024);   // pcmpgtb mm0, mm1
        // MMX bitwise logic + multiplies.
        lifted({0x0F, 0xDB, 0xC1}, 0x12027);   // pand mm0, mm1
        lifted({0x0F, 0xEB, 0xC1}, 0x1202A);   // por mm0, mm1
        lifted({0x0F, 0xEF, 0xC1}, 0x1202D);   // pxor mm0, mm1
        lifted({0x0F, 0xDF, 0xC1}, 0x12030);   // pandn mm0, mm1
        lifted({0x0F, 0xD5, 0xC1}, 0x12033);   // pmullw mm0, mm1
        lifted({0x0F, 0xE5, 0xC1}, 0x12036);   // pmulhw mm0, mm1
        lifted({0x0F, 0xE4, 0xC1}, 0x12039);   // pmulhuw mm0, mm1
        lifted({0x0F, 0xF4, 0xC1}, 0x1203C);   // pmuludq mm0, mm1
        lifted({0x0F, 0xF5, 0xC1}, 0x1203F);   // pmaddwd mm0, mm1
        // MMX shifts (imm + register count forms). 0F 71/72 group:
        // /2=psrl*, /4=psra*, /6=psll*.
        lifted({0x0F, 0x71, 0xF0, 0x05}, 0x12042); // psllw mm0, 5
        lifted({0x0F, 0x71, 0xD0, 0x03}, 0x12046); // psrlw mm0, 3
        lifted({0x0F, 0x71, 0xE0, 0x01}, 0x1204A); // psraw mm0, 1
        lifted({0x0F, 0x72, 0xE0, 0x02}, 0x1204E); // psrad mm0, 2
        lifted({0x0F, 0xD1, 0xC1}, 0x12052);   // psllw mm0, mm1
        lifted({0x0F, 0xE1, 0xC1}, 0x12055);   // psraw mm0, mm1
        lifted({0x0F, 0xD1, 0x00}, 0x12058);   // psllw mm0, [rax]
        // MMX unpack / pack / shuffle / misc.
        lifted({0x0F, 0x60, 0xC1}, 0x1205B);   // punpcklbw mm0, mm1
        lifted({0x0F, 0x68, 0xC1}, 0x1205E);   // punpckhbw mm0, mm1
        lifted({0x0F, 0x62, 0xC1}, 0x12061);   // punpckldq mm0, mm1
        lifted({0x0F, 0x63, 0xC1}, 0x12064);   // packsswb mm0, mm1
        lifted({0x0F, 0x6B, 0xC1}, 0x12067);   // packssdw mm0, mm1
        lifted({0x0F, 0x67, 0xC1}, 0x1206A);   // packuswb mm0, mm1
        lifted({0x0F, 0x70, 0xC1, 0x1B}, 0x1206D); // pshufw mm0, mm1, 1b
        lifted({0x0F, 0x70, 0x08, 0xE4}, 0x12071); // pshufw mm1, [rax], e4
        lifted({0x0F, 0xF6, 0xC1}, 0x12075);   // psadbw mm0, mm1
        lifted({0x0F, 0xE0, 0xC1}, 0x12078);   // pavgb mm0, mm1
        lifted({0x0F, 0xE3, 0xC1}, 0x1207B);   // pavgw mm0, mm1
        lifted({0x0F, 0xDE, 0xC1}, 0x1207E);   // pmaxub mm0, mm1
        lifted({0x0F, 0xDA, 0xC1}, 0x12081);   // pminub mm0, mm1
        lifted({0x0F, 0xEE, 0xC1}, 0x12084);   // pmaxsw mm0, mm1
        lifted({0x0F, 0xEA, 0xC1}, 0x12087);   // pminsw mm0, mm1
        // MMX extract/insert/maskmov/emms.
        lifted({0x0F, 0xC5, 0xC0, 0x02}, 0x1208A); // pextrw eax, mm0, 2
        lifted({0x0F, 0xC4, 0xC0, 0x03}, 0x1208E); // pinsrw mm0, eax, 3
        lifted({0x0F, 0xD7, 0xC0}, 0x12092);   // pmovmskb eax, mm0
        {
            LiftedInsn l = lifted({0x0F, 0xF7, 0xC1}, 0x12095); // maskmovq
            CHECK(hasStore(l));
        }
        lifted({0x0F, 0x77}, 0x12098);         // emms
        // VEX-encoded logic/mul on xmm still fine through the same
        // handlers (regression: they must not reject xmm).
        lifted({0xC5, 0xF9, 0xDB, 0xC1}, 0x1209A); // vpand xmm0,xmm0,xmm1
        lifted({0xC5, 0xF9, 0xE5, 0xC1}, 0x1209E); // vpmulhw xmm0,xmm0,xmm1
        lifted({0xC5, 0xF9, 0xD5, 0xC1}, 0x120A2); // vpmullw xmm0,xmm0,xmm1
        // Audit quick wins.
        lifted({0x0F, 0x01, 0xC8}, 0x120A7);   // monitor
        lifted({0x0F, 0x01, 0xC9}, 0x120AA);   // mwait
        lifted({0x0F, 0x1C, 0x00}, 0x120AD);   // cldemote [rax]
        lifted({0x0F, 0xAE, 0x38}, 0x120B0);   // pcommit [rax]
        CHECK(hasStore(lifted({0x0F, 0x38, 0xF9, 0x08}, 0x120B3))); // movdiri
        CHECK(hasStore(lifted({0x66, 0x0F, 0x38, 0xF8, 0x03}, 0x120B7))); // movdir64b
        {
            LiftedInsn l = lifted({0x0F, 0x01, 0xFD}, 0x120BB); // rdpru eax,ecx
            CHECK(!hasUnsupportedMarker(l));
        }
    }

    // ---- VEX.256 / YMM support --------------------------------------
    {
        auto lifted = [&](std::vector<uint8_t> bytes, Addr pc) {
            DecodedInsn d = dec(be, bytes, pc);
            LiftedInsn l = be.liftDecoded(d);
            if (hasUnsupportedMarker(l)) {
                std::fprintf(stderr, "  unsupported marker at 0x%llx bytes:",
                             static_cast<unsigned long long>(pc));
                for (uint8_t b : bytes) std::fprintf(stderr, " %02x", b);
                std::fprintf(stderr, "\n");
            }
            CHECK(!hasUnsupportedMarker(l));
            return l;
        };
        auto hasAssign = [](const LiftedInsn& l, uint32_t dst) {
            for (const auto& s : l.stmts)
                if (s.kind == StmtKind::Assign && s.dst == dst) return true;
            return false;
        };
        // YMM register state = xmm id 0x4000+N (low) + pseudo 0x620+N
        // (high half). A ymm write must produce BOTH assigns.
        constexpr uint32_t kXmm0 = 0x4000;
        constexpr uint32_t kYmm0Hi = 0x620;
        {
            LiftedInsn l = lifted({0xC5, 0xFD, 0x6F, 0xC1}, 0x13000); // vmovdqa ymm0,ymm1
            CHECK(hasAssign(l, kXmm0));
            CHECK(hasAssign(l, kYmm0Hi));
        }
        lifted({0xC5, 0xFC, 0x58, 0xC2}, 0x13004);   // vaddps ymm0,ymm0,ymm2
        lifted({0xC5, 0xFD, 0x58, 0xC1}, 0x13008);   // vaddpd ymm0,ymm0,ymm1
        lifted({0xC5, 0xFD, 0x5C, 0xC1}, 0x1300C);   // vsubpd
        lifted({0xC5, 0xFD, 0x59, 0xC1}, 0x13010);   // vmulpd
        lifted({0xC5, 0xFD, 0x5E, 0xC1}, 0x13014);   // vdivpd
        lifted({0xC5, 0xFD, 0x5F, 0xC1}, 0x13018);   // vmaxpd
        lifted({0xC5, 0xFD, 0x51, 0xC1}, 0x1301C);   // vsqrtpd ymm0,ymm1
        lifted({0xC5, 0xFD, 0x54, 0xC1}, 0x13020);   // vandpd
        lifted({0xC5, 0xFD, 0x56, 0xC1}, 0x13024);   // vorpd
        lifted({0xC5, 0xFD, 0xEF, 0xC0}, 0x13028);   // vpxor ymm0,ymm0,ymm0
        lifted({0xC5, 0xFD, 0xEB, 0xC0}, 0x1302C);   // vpor
        lifted({0xC5, 0xFD, 0xDB, 0xC0}, 0x13030);   // vpand
        lifted({0xC5, 0xFD, 0xDF, 0xC0}, 0x13034);   // vpandn
        // Integer ALU + compares.
        lifted({0xC5, 0xFD, 0xFC, 0xC1}, 0x13038);   // vpaddb
        lifted({0xC5, 0xFD, 0xD4, 0xC1}, 0x1303C);   // vpaddq
        lifted({0xC5, 0xFD, 0xF8, 0xC1}, 0x13040);   // vpsubb
        lifted({0xC5, 0xFD, 0x74, 0xC1}, 0x13044);   // vpcmpeqb
        lifted({0xC5, 0xFD, 0x64, 0xC1}, 0x13048);   // vpcmpgtb
        // Shifts (imm + variable).
        lifted({0xC5, 0xFD, 0x71, 0xF0, 0x05}, 0x1304C); // vpsllw ymm0,ymm0,5
        lifted({0xC5, 0xFD, 0x73, 0xD0, 0x03}, 0x13051); // vpsrlq ymm0,ymm0,3
        lifted({0xC4, 0xE2, 0x7D, 0x47, 0xC1}, 0x13056); // vpsllvd ymm0,ymm0,ymm1
        lifted({0xC4, 0xE2, 0x7D, 0x46, 0xC1}, 0x1305B); // vpsravd
        lifted({0xC4, 0xE2, 0x7D, 0x45, 0xC1}, 0x13060); // vpsrlvd
        // Unpack / pack / shuffle.
        lifted({0xC5, 0xFD, 0x6C, 0xC1}, 0x13065);   // vpunpcklqdq
        lifted({0xC5, 0xFD, 0x68, 0xC1}, 0x13069);   // vpunpckhbw
        lifted({0xC5, 0xFD, 0x63, 0xC1}, 0x1306D);   // vpacksswb
        lifted({0xC5, 0xFD, 0x67, 0xC1}, 0x13071);   // vpackuswb
        lifted({0xC5, 0xFD, 0x70, 0xC1, 0x1B}, 0x13075); // vpshufd ymm0,ymm1,1b
        lifted({0xC5, 0xFF, 0x70, 0xC9, 0x1B}, 0x1307B); // vpshuflw ymm1,ymm1,1b
        lifted({0xC5, 0xFE, 0x70, 0xC9, 0x1B}, 0x13080); // vpshufhw ymm1,ymm1,1b
        lifted({0xC4, 0xE3, 0x7D, 0x0F, 0xC1, 0x08}, 0x13085); // vpalignr ymm0,ymm0,ymm1,8
        lifted({0xC4, 0xE2, 0x7D, 0x08, 0xC1}, 0x1308C); // vpsignb ymm0,ymm0,ymm1
        // pshufb ymm (VEX.66.0F38.W0 00 /r ib).
        lifted({0xC4, 0xE2, 0x75, 0x00, 0xC2, 0x1B}, 0x13090); // vpshufb ymm0,ymm1,ymm2,1b
        // Broadcasts.
        lifted({0xC4, 0xE2, 0x7D, 0x78, 0xC0}, 0x13097); // vpbroadcastb ymm0,xmm0
        lifted({0xC4, 0xE2, 0x7D, 0x58, 0xC0}, 0x1309C); // vpbroadcastd ymm0,xmm0
        lifted({0xC4, 0xE2, 0x79, 0x18, 0xC0}, 0x130A1); // vbroadcastss xmm0,xmm0
        lifted({0xC4, 0xE2, 0x7D, 0x19, 0xC0}, 0x130A6); // vbroadcastsd ymm0,xmm0
        // vzeroupper / vzeroall: clear the ymm hi pseudos.
        {
            LiftedInsn l = lifted({0xC5, 0xF8, 0x77}, 0x130A0); // vzeroupper
            CHECK(hasAssign(l, kYmm0Hi));
            CHECK(hasAssign(l, 0x620 + 15));
            CHECK(!hasAssign(l, kXmm0));  // low halves survive
        }
        {
            LiftedInsn l = lifted({0xC5, 0xFC, 0x77}, 0x130A3); // vzeroall
            CHECK(hasAssign(l, kYmm0Hi));
            CHECK(hasAssign(l, kXmm0));
        }
        // VEX.128 xmm write must zero the corresponding ymm hi half:
        // vpaddd xmm0,xmm0,xmm1 (C5 F1 FE C1 is VEX.128? verify below).
        {
            LiftedInsn l = lifted({0xC5, 0xF9, 0xFE, 0xC1}, 0x130A6); // vpaddd xmm0,xmm0,xmm1
            CHECK(hasAssign(l, kXmm0));
            CHECK(hasAssign(l, kYmm0Hi));   // hi := 0
        }
        // Legacy SSE write preserves the upper half: paddd xmm0,xmm1
        // (66 0F FE C1) must NOT write the hi pseudo.
        {
            LiftedInsn l = lifted({0x66, 0x0F, 0xFE, 0xC1}, 0x130AA);
            CHECK(hasAssign(l, kXmm0));
            CHECK(!hasAssign(l, kYmm0Hi));
        }
        // m256 memory move: vmovdqu ymm0, [rax] / vmovdqu [rax], ymm0.
        lifted({0xC5, 0xFE, 0x6F, 0x00}, 0x130AE);   // vmovdqu ymm0,[rax]
        lifted({0xC5, 0xFE, 0x7F, 0x00}, 0x130B2);   // vmovdqu [rax],ymm0
        lifted({0xC5, 0xFC, 0x10, 0x00}, 0x130B6);   // vmovups ymm0,[rax]
        lifted({0xC5, 0xFC, 0x11, 0x00}, 0x130BA);   // vmovups [rax],ymm0
        // pmovmskb ymm -> 32-bit GPR.
        lifted({0xC5, 0xFD, 0xD7, 0xC0}, 0x130BE); // vpmovmskb eax,ymm0
        // vinsertps / vextractps xmm forms unchanged.
        lifted({0xC4, 0xE3, 0x79, 0x21, 0xC1, 0x08}, 0x130C3); // vinsertps xmm0,xmm0,xmm1,8
        lifted({0xC4, 0xE3, 0x79, 0x17, 0xC1, 0x08}, 0x130C9); // vextractps ecx,xmm0,8
        // ---- AVX2 lane-wise residuals -------------------------------
        // vperm2i128 / vperm2f128 ymm0,ymm1,ymm2,0x21 — both 128-bit
        // halves of ymm0 must be written.
        {
            LiftedInsn l = lifted({0xC4, 0xE3, 0x75, 0x46, 0xC2, 0x21}, 0x130D0);
            CHECK(hasAssign(l, kXmm0));
            CHECK(hasAssign(l, kYmm0Hi));
        }
        lifted({0xC4, 0xE3, 0x75, 0x06, 0xC2, 0x21}, 0x130D6); // vperm2f128
        // vinserti128 / vinsertf128 ymm0,ymm1,xmm2,1
        lifted({0xC4, 0xE3, 0x75, 0x38, 0xC2, 0x01}, 0x130DC); // vinserti128
        lifted({0xC4, 0xE3, 0x75, 0x18, 0xC2, 0x01}, 0x130E2); // vinsertf128
        // vextracti128 / vextractf128 xmm0,ymm1,1
        lifted({0xC4, 0xE3, 0x7D, 0x39, 0xC8, 0x01}, 0x130E8); // vextracti128
        lifted({0xC4, 0xE3, 0x7D, 0x19, 0xC8, 0x01}, 0x130EE); // vextractf128
        // Element permutes (ymm-only): vpermd/vpermps index-vector,
        // vpermpd/vpermq imm8.
        lifted({0xC4, 0xE2, 0x75, 0x36, 0xC2}, 0x130F4);   // vpermd
        lifted({0xC4, 0xE2, 0x75, 0x16, 0xC2}, 0x130F9);   // vpermps
        lifted({0xC4, 0xE3, 0xFD, 0x01, 0xC1, 0x1B}, 0x130FE); // vpermpd
        lifted({0xC4, 0xE3, 0xFD, 0x00, 0xC1, 0x1B}, 0x13104); // vpermq
        // In-lane element permutes, imm and register-index forms,
        // xmm and ymm widths.
        lifted({0xC4, 0xE3, 0x7D, 0x04, 0xC1, 0x1B}, 0x1310A); // vpermilps ymm,imm
        lifted({0xC4, 0xE2, 0x75, 0x0C, 0xC2}, 0x13110);   // vpermilps ymm,ymm
        lifted({0xC4, 0xE3, 0x7D, 0x05, 0xC1, 0x1B}, 0x13115); // vpermilpd ymm,imm
        lifted({0xC4, 0xE2, 0x75, 0x0D, 0xC2}, 0x1311B);   // vpermilpd ymm,ymm
        lifted({0xC4, 0xE3, 0x79, 0x04, 0xC1, 0x1B}, 0x13120); // vpermilps xmm,imm
        lifted({0xC4, 0xE3, 0x79, 0x05, 0xC1, 0x1B}, 0x13126); // vpermilpd xmm,imm
        // Horizontal add/sub (SSSE3): VEX ymm + xmm, legacy SSE xmm,
        // legacy MMX mm.
        lifted({0xC4, 0xE2, 0x75, 0x01, 0xC2}, 0x1312C);   // vphaddw ymm
        lifted({0xC4, 0xE2, 0x75, 0x02, 0xC2}, 0x13131);   // vphaddd ymm
        lifted({0xC4, 0xE2, 0x75, 0x03, 0xC2}, 0x13136);   // vphaddsw ymm
        lifted({0xC4, 0xE2, 0x75, 0x05, 0xC2}, 0x1313B);   // vphsubw ymm
        lifted({0xC4, 0xE2, 0x75, 0x06, 0xC2}, 0x13140);   // vphsubd ymm
        lifted({0xC4, 0xE2, 0x75, 0x07, 0xC2}, 0x13145);   // vphsubsw ymm
        lifted({0xC4, 0xE2, 0x71, 0x01, 0xC2}, 0x1314A);   // vphaddw xmm
        lifted({0xC4, 0xE2, 0x71, 0x07, 0xC2}, 0x1314F);   // vphsubsw xmm
        lifted({0x66, 0x0F, 0x38, 0x01, 0xC1}, 0x13154);   // phaddw xmm
        lifted({0x66, 0x0F, 0x38, 0x02, 0xC1}, 0x13159);   // phaddd xmm
        lifted({0x66, 0x0F, 0x38, 0x03, 0xC1}, 0x1315E);   // phaddsw xmm
        lifted({0x66, 0x0F, 0x38, 0x05, 0xC1}, 0x13163);   // phsubw xmm
        lifted({0x66, 0x0F, 0x38, 0x06, 0xC1}, 0x13168);   // phsubd xmm
        lifted({0x66, 0x0F, 0x38, 0x07, 0xC1}, 0x1316D);   // phsubsw xmm
        lifted({0x0F, 0x38, 0x01, 0xC1}, 0x13172);         // phaddw mm
        lifted({0x0F, 0x38, 0x03, 0xC1}, 0x13176);         // phaddsw mm
        lifted({0x0F, 0x38, 0x05, 0xC1}, 0x1317A);         // phsubw mm
        lifted({0x0F, 0x38, 0x07, 0xC1}, 0x1317E);         // phsubsw mm
        // movmskps/movmskpd: legacy + VEX, xmm and ymm sources.
        lifted({0x0F, 0x50, 0xC1}, 0x13182);               // movmskps eax,xmm1
        lifted({0x66, 0x0F, 0x50, 0xC1}, 0x13185);          // movmskpd eax,xmm1
        lifted({0xC5, 0xF8, 0x50, 0xC1}, 0x13189);          // vmovmskps eax,xmm1
        lifted({0xC5, 0xFC, 0x50, 0xC1}, 0x1318D);          // vmovmskps eax,ymm1
        lifted({0xC5, 0xF9, 0x50, 0xC1}, 0x13191);          // vmovmskpd eax,xmm1
        lifted({0xC5, 0xFD, 0x50, 0xC1}, 0x13195);          // vmovmskpd eax,ymm1
        // pmulhrsw / vpmulhrsw: s16 mul-high with rounding + saturation.
        lifted({0x66, 0x0F, 0x38, 0x0B, 0xC1}, 0x13199);   // pmulhrsw xmm
        lifted({0x0F, 0x38, 0x0B, 0xC1}, 0x1319E);          // pmulhrsw mm
        lifted({0xC4, 0xE2, 0x71, 0x0B, 0xC2}, 0x131A2);    // vpmulhrsw xmm
        lifted({0xC4, 0xE2, 0x75, 0x0B, 0xC2}, 0x131A7);    // vpmulhrsw ymm
        // ymm pd<->ps/dq conversions (per-128-lane in-lane forms).
        // vcvtps2pd/vcvtdq2pd ymm: Zydis reports the src as xmm/m128;
        // the lifter reconstructs the architectural ymm/m256 read.
        lifted({0xC5, 0xFC, 0x5A, 0xC1}, 0x131AC);         // vcvtps2pd ymm0,ymm1
        lifted({0xC5, 0xFE, 0xE6, 0xC1}, 0x131B1);         // vcvtdq2pd ymm0,ymm1
        // xmm dst from ymm src: full 256-bit source converted.
        lifted({0xC5, 0xFD, 0x5A, 0xC1}, 0x131B6);         // vcvtpd2ps xmm0,ymm1
        lifted({0xC5, 0xFF, 0xE6, 0xC1}, 0x131BA);         // vcvtpd2dq xmm0,ymm1
        lifted({0xC5, 0xFD, 0xE6, 0xC1}, 0x131BE);         // vcvttpd2dq xmm0,ymm1
    }

    // ---- AVX2 gather/scatter ---------------------------------------
    {
        // Gathers lift lane-wise: per-lane Select(maskMSB,
        // Load(base + sext(idx)*scale + disp), oldLane) re-concatenated
        // into the destination, plus the mask-register writeback.
        // Encodings: VEX.66.0F38 map, modrm.reg=dst(xmm2/ymm2),
        // vvvv=mask(xmm3/ymm3), SIB=[rax + xmm1/ymm1 * 1].
        // (VEX has NO scatter encoding — VPSCATTER*/VSCATTER* are
        // AVX-512 EVEX-only and stay rejected; see the EVEX block.)
        auto lifted = [&](std::vector<uint8_t> bytes, Addr pc) {
            DecodedInsn d = dec(be, bytes, pc);
            LiftedInsn l = be.liftDecoded(d);
            if (hasUnsupportedMarker(l)) {
                std::fprintf(stderr, "  unsupported marker at 0x%llx bytes:",
                             static_cast<unsigned long long>(pc));
                for (uint8_t b : bytes) std::fprintf(stderr, " %02x", b);
                std::fprintf(stderr, "\n");
            }
            CHECK(!hasUnsupportedMarker(l));
            return l;
        };
        auto hasAssign = [](const LiftedInsn& l, uint32_t dst) {
            for (const auto& s : l.stmts)
                if (s.kind == StmtKind::Assign && s.dst == dst) return true;
            return false;
        };
        auto hasSelect = [](const LiftedInsn& l) {
            for (const auto& s : l.stmts) {
                if (s.kind != StmtKind::Assign || !s.value) continue;
                // walk the expr tree for a Select node
                std::vector<dc::ExprPtr> stack{s.value};
                while (!stack.empty()) {
                    dc::ExprPtr e = stack.back();
                    stack.pop_back();
                    if (!e) continue;
                    if (e->kind == dc::Expr::Kind::Select) return true;
                    if (e->lhs) stack.push_back(e->lhs);
                    if (e->rhs) stack.push_back(e->rhs);
                    if (e->selElse) stack.push_back(e->selElse);
                    for (const auto& a : e->args) stack.push_back(a);
                }
            }
            return false;
        };
        auto hasLoad = [](const LiftedInsn& l) {
            for (const auto& s : l.stmts) {
                if (s.kind != StmtKind::Assign || !s.value) continue;
                std::vector<dc::ExprPtr> stack{s.value};
                while (!stack.empty()) {
                    dc::ExprPtr e = stack.back();
                    stack.pop_back();
                    if (!e) continue;
                    if (e->kind == dc::Expr::Kind::Load) return true;
                    if (e->lhs) stack.push_back(e->lhs);
                    if (e->rhs) stack.push_back(e->rhs);
                    if (e->selElse) stack.push_back(e->selElse);
                    for (const auto& a : e->args) stack.push_back(a);
                }
            }
            return false;
        };
        constexpr uint32_t kXmm2 = 0x4002;   // dst reg id
        constexpr uint32_t kXmm3 = 0x4003;   // mask reg id
        constexpr uint32_t kYmm2Xmm = 0x4002;
        constexpr uint32_t kYmm2Hi = 0x620 + 2;
        constexpr uint32_t kYmm3Xmm = 0x4003;
        constexpr uint32_t kYmm3Hi = 0x620 + 3;

        // ---- VEX.128 (xmm dst, xmm index, xmm mask) ----
        {
            // vpgatherdd xmm2, [rax+xmm1], xmm3 — 4 dword lanes.
            LiftedInsn l = lifted({0xC4, 0xE2, 0x61, 0x90, 0x14, 0x08},
                                  0x14000);
            CHECK(hasAssign(l, kXmm2));
            CHECK(hasAssign(l, kXmm3));   // mask writeback
            CHECK(hasSelect(l));
            CHECK(hasLoad(l));
        }
        lifted({0xC4, 0xE2, 0xE1, 0x90, 0x14, 0x08}, 0x14010); // vpgatherdq xmm
        lifted({0xC4, 0xE2, 0x61, 0x91, 0x14, 0x08}, 0x14020); // vpgatherqd xmm
        lifted({0xC4, 0xE2, 0xE1, 0x91, 0x14, 0x08}, 0x14030); // vpgatherqq xmm
        lifted({0xC4, 0xE2, 0x61, 0x92, 0x14, 0x08}, 0x14040); // vgatherdps xmm
        lifted({0xC4, 0xE2, 0xE1, 0x92, 0x14, 0x08}, 0x14050); // vgatherdpd xmm
        lifted({0xC4, 0xE2, 0x61, 0x93, 0x14, 0x08}, 0x14060); // vgatherqps xmm
        lifted({0xC4, 0xE2, 0xE1, 0x93, 0x14, 0x08}, 0x14070); // vgatherqpd xmm

        // ---- VEX.256 (ymm dst where applicable) ----
        {
            // vpgatherdd ymm2, [rax+ymm1], ymm3 — 8 dword lanes.
            LiftedInsn l = lifted({0xC4, 0xE2, 0x65, 0x90, 0x14, 0x08},
                                  0x14100);
            CHECK(hasAssign(l, kYmm2Xmm));
            CHECK(hasAssign(l, kYmm2Hi));
            CHECK(hasAssign(l, kYmm3Xmm));
            CHECK(hasAssign(l, kYmm3Hi));
            CHECK(hasSelect(l));
            CHECK(hasLoad(l));
        }
        lifted({0xC4, 0xE2, 0xE5, 0x90, 0x14, 0x08}, 0x14110); // vpgatherdq ymm
        // vpgatherqd ymm-index form: xmm dst, ymm index, xmm mask.
        {
            LiftedInsn l = lifted({0xC4, 0xE2, 0x65, 0x91, 0x14, 0x08},
                                  0x14120);
            CHECK(hasAssign(l, kXmm2));
            CHECK(hasAssign(l, kXmm3));
            // xmm-container result: the dst/mask assigns target the
            // xmm ids only; the kYmmHiBase+2 assign that may appear
            // is the generic VEX xmm-dst upper-ymm zeroing, not a
            // 256-bit gather result.
        }
        lifted({0xC4, 0xE2, 0xE5, 0x91, 0x14, 0x08}, 0x14130); // vpgatherqq ymm
        lifted({0xC4, 0xE2, 0x65, 0x92, 0x14, 0x08}, 0x14140); // vgatherdps ymm
        lifted({0xC4, 0xE2, 0xE5, 0x92, 0x14, 0x08}, 0x14150); // vgatherdpd ymm
        // vgatherqps ymm-index form: xmm dst (4 floats), ymm index.
        {
            LiftedInsn l = lifted({0xC4, 0xE2, 0x65, 0x93, 0x14, 0x08},
                                  0x14160);
            CHECK(hasAssign(l, kXmm2));
            CHECK(hasAssign(l, kXmm3));
        }
        lifted({0xC4, 0xE2, 0xE5, 0x93, 0x14, 0x08}, 0x14170); // vgatherqpd ymm
    }

    // ---- AVX-512 / EVEX ------------------------------------------------
    {
        // Same lifted()/hasAssign()/hasSelect()/hasLoad()/hasStore()
        // helpers as the blocks above; EVEX encodings were produced
        // with ZydisEncoder and verified through ZydisDecoder.
        auto lifted = [&](std::vector<uint8_t> bytes, Addr pc) {
            DecodedInsn d = dec(be, bytes, pc);
            LiftedInsn l = be.liftDecoded(d);
            if (hasUnsupportedMarker(l)) {
                std::fprintf(stderr, "  unsupported marker at 0x%llx bytes:",
                             static_cast<unsigned long long>(pc));
                for (uint8_t b : bytes) std::fprintf(stderr, " %02x", b);
                std::fprintf(stderr, "\n");
            }
            CHECK(!hasUnsupportedMarker(l));
            return l;
        };
        auto hasAssign = [](const LiftedInsn& l, uint32_t dst) {
            for (const auto& s : l.stmts)
                if (s.kind == StmtKind::Assign && s.dst == dst) return true;
            return false;
        };
        auto hasSelect = [](const LiftedInsn& l) {
            for (const auto& s : l.stmts) {
                if (s.kind != StmtKind::Assign || !s.value) continue;
                std::vector<dc::ExprPtr> stack{s.value};
                while (!stack.empty()) {
                    dc::ExprPtr e = stack.back();
                    stack.pop_back();
                    if (!e) continue;
                    if (e->kind == dc::Expr::Kind::Select) return true;
                    if (e->lhs) stack.push_back(e->lhs);
                    if (e->rhs) stack.push_back(e->rhs);
                    if (e->selElse) stack.push_back(e->selElse);
                    for (const auto& a : e->args) stack.push_back(a);
                }
            }
            return false;
        };
        auto hasLoad = [](const LiftedInsn& l) {
            for (const auto& s : l.stmts) {
                if (s.kind != StmtKind::Assign || !s.value) continue;
                std::vector<dc::ExprPtr> stack{s.value};
                while (!stack.empty()) {
                    dc::ExprPtr e = stack.back();
                    stack.pop_back();
                    if (!e) continue;
                    if (e->kind == dc::Expr::Kind::Load) return true;
                    if (e->lhs) stack.push_back(e->lhs);
                    if (e->rhs) stack.push_back(e->rhs);
                    if (e->selElse) stack.push_back(e->selElse);
                    for (const auto& a : e->args) stack.push_back(a);
                }
            }
            return false;
        };
        auto hasStore = [](const LiftedInsn& l) {
            for (const auto& s : l.stmts)
                if (s.kind == StmtKind::Store) return true;
            return false;
        };

        // Pseudo-register ids: xmmN = 0x4000+N, ymm hi = 0x620+N,
        // zmm hi2 = 0x640+N, zmm hi3 = 0x660+N, kN = 0x680+N.
        constexpr uint32_t kXmm0 = 0x4000, kXmm1 = 0x4001, kXmm2 = 0x4002;
        constexpr uint32_t kYmm0Hi = 0x620, kYmm1Hi = 0x621;
        constexpr uint32_t kZmm0Hi2 = 0x640, kZmm1Hi2 = 0x641;
        constexpr uint32_t kZmm0Hi3 = 0x660, kZmm1Hi3 = 0x661;
        constexpr uint32_t kK0 = 0x680, kK1 = 0x681, kK3 = 0x683;

        // ---- integer ALU, unmasked zmm/ymm/xmm ---------------------
        {
            // vpandd zmm0, zmm1, zmm2 — four 128-bit chunks assigned.
            LiftedInsn l = lifted({0x62, 0xF1, 0x75, 0x48, 0xDB, 0xC2},
                                  0x15000);
            CHECK(hasAssign(l, kXmm0));
            CHECK(hasAssign(l, kYmm0Hi));
            CHECK(hasAssign(l, kZmm0Hi2));
            CHECK(hasAssign(l, kZmm0Hi3));
        }
        lifted({0x62, 0xF1, 0x75, 0x48, 0xFC, 0xC2}, 0x15010); // vpaddb z0,z1,z2
        lifted({0x62, 0xF1, 0xF5, 0x48, 0xD4, 0xC2}, 0x15020); // vpaddq z0,z1,z2
        lifted({0x62, 0xF1, 0x75, 0x48, 0xE8, 0xC2}, 0x15030); // vpsubsb z0,z1,z2
        lifted({0x62, 0xF1, 0x75, 0x48, 0xDC, 0xC2}, 0x15040); // vpaddusb z0,z1,z2
        lifted({0x62, 0xF1, 0x75, 0x48, 0xD5, 0xC2}, 0x15050); // vpmullw z0,z1,z2
        lifted({0x62, 0xF2, 0x75, 0x48, 0x40, 0xC2}, 0x15060); // vpmulld z0,z1,z2
        lifted({0x62, 0xF2, 0xF5, 0x48, 0x40, 0xC2}, 0x15070); // vpmullq z0,z1,z2
        lifted({0x62, 0xF1, 0x75, 0x48, 0xDF, 0xC2}, 0x15080); // vpandnd z0,z1,z2
        // logic ops at ymm/xmm widths.
        lifted({0x62, 0xF1, 0x75, 0x28, 0xEB, 0xC2}, 0x15090); // vpord ymm0,ymm1,ymm2
        lifted({0x62, 0xF1, 0xF5, 0x08, 0xEF, 0xC2}, 0x150A0); // vpxorq xmm0,xmm1,xmm2

        // ---- FP ALU -------------------------------------------------
        lifted({0x62, 0xF1, 0x74, 0x48, 0x58, 0xC2}, 0x15100); // vaddps z0,z1,z2
        lifted({0x62, 0xF1, 0xF5, 0x48, 0x58, 0xC2}, 0x15110); // vaddpd z0,z1,z2
        lifted({0x62, 0xF1, 0x74, 0x48, 0x5C, 0xC2}, 0x15120); // vsubps z0,z1,z2
        lifted({0x62, 0xF1, 0x74, 0x48, 0x59, 0xC2}, 0x15130); // vmulps z0,z1,z2
        lifted({0x62, 0xF1, 0xF5, 0x48, 0x59, 0xC2}, 0x15140); // vmulpd z0,z1,z2
        lifted({0x62, 0xF1, 0x74, 0x48, 0x5E, 0xC2}, 0x15150); // vdivps z0,z1,z2
        lifted({0x62, 0xF1, 0x74, 0x48, 0x5D, 0xC2}, 0x15160); // vminps z0,z1,z2
        lifted({0x62, 0xF1, 0xF5, 0x48, 0x5F, 0xC2}, 0x15170); // vmaxpd z0,z1,z2
        lifted({0x62, 0xF1, 0x74, 0x48, 0x54, 0xC2}, 0x15180); // vandps z0,z1,z2
        lifted({0x62, 0xF1, 0x74, 0x48, 0x57, 0xC2}, 0x15190); // vxorps z0,z1,z2
        lifted({0x62, 0xF1, 0x74, 0x48, 0x56, 0xC2}, 0x151A0); // vorps z0,z1,z2
        lifted({0x62, 0xF1, 0x74, 0x48, 0x55, 0xC2}, 0x151B0); // vandnps z0,z1,z2
        // ymm/xmm FP forms.
        lifted({0x62, 0xF1, 0x74, 0x28, 0x58, 0xC2}, 0x151C0); // vaddps ymm0,ymm1,ymm2
        lifted({0x62, 0xF1, 0xF5, 0x08, 0x58, 0xC2}, 0x151D0); // vaddpd xmm0,xmm1,xmm2
        lifted({0x62, 0xF1, 0x74, 0x28, 0x59, 0xC2}, 0x151E0); // vmulps ymm0,ymm1,ymm2

        // ---- masked forms --------------------------------------------
        {
            // vpaddd ymm0{k4}, ymm1, ymm2 — merging mask -> Select.
            LiftedInsn l = lifted({0x62, 0xF1, 0x75, 0x2C, 0xFE, 0xC2},
                                  0x15200);
            CHECK(hasAssign(l, kXmm0));
            CHECK(hasAssign(l, kYmm0Hi));
            CHECK(hasSelect(l));
        }
        {
            // vpxord zmm0{k1}{z}, zmm0, zmm0 — zeroing mask -> Select.
            LiftedInsn l = lifted({0x62, 0xF1, 0x7D, 0xC9, 0xEF, 0xC0},
                                  0x15210);
            CHECK(hasSelect(l));
            CHECK(hasAssign(l, kXmm0));
            CHECK(hasAssign(l, kZmm0Hi3));
        }
        {
            // vpxord xmm0{k1}, xmm0, xmm0 — 128-bit masked merge.
            LiftedInsn l = lifted({0x62, 0xF1, 0x7D, 0x09, 0xEF, 0xC0},
                                  0x15220);
            CHECK(hasSelect(l));
            CHECK(hasAssign(l, kXmm0));
        }
        {
            // vpxord ymm0{k2}{z}, ymm0, ymm0 — 256-bit zeroing.
            LiftedInsn l = lifted({0x62, 0xF1, 0x7D, 0xAA, 0xEF, 0xC0},
                                  0x15230);
            CHECK(hasSelect(l));
        }
        {
            // vpandd xmm0{k3}, xmm14, xmm2 — masked xmm ALU.
            LiftedInsn l = lifted({0x62, 0xF1, 0x0D, 0x0B, 0xDB, 0xC2},
                                  0x15240);
            CHECK(hasSelect(l));
            CHECK(hasAssign(l, kXmm0));
        }
        lifted({0x62, 0xF1, 0x74, 0xC9, 0x58, 0xC2}, 0x15250); // vaddps z{k1}{z}
        lifted({0x62, 0xF1, 0x74, 0x29, 0x58, 0xC2}, 0x15260); // vaddps ymm{k1}
        lifted({0x62, 0xF1, 0x74, 0x09, 0x58, 0xC2}, 0x15270); // vaddps xmm{k1}
        lifted({0x62, 0xF1, 0xF5, 0x8D, 0xFB, 0xC2}, 0x15280); // vpsubq xmm{k5}{z}
        lifted({0x62, 0xF1, 0x74, 0xAE, 0x59, 0xC2}, 0x15290); // vmulps ymm{k6}{z}

        // ---- k-destination compares ----------------------------------
        {
            // vpcmpeqd k0, zmm1, zmm2 — writes k0 (0x680).
            LiftedInsn l = lifted({0x62, 0xF1, 0x75, 0x48, 0x76, 0xC2},
                                  0x15300);
            CHECK(hasAssign(l, kK0));
        }
        lifted({0x62, 0xF1, 0x75, 0x48, 0x74, 0xC2}, 0x15310); // vpcmpeqb k0,z1,z2
        lifted({0x62, 0xF1, 0x75, 0x48, 0x75, 0xC2}, 0x15320); // vpcmpeqw k0,z1,z2
        lifted({0x62, 0xF2, 0xF5, 0x48, 0x29, 0xC2}, 0x15330); // vpcmpeqq k0,z1,z2
        lifted({0x62, 0xF1, 0x75, 0x48, 0x64, 0xC2}, 0x15340); // vpcmpgtb k0,z1,z2
        lifted({0x62, 0xF1, 0x75, 0x48, 0x65, 0xC2}, 0x15350); // vpcmpgtw k0,z1,z2
        lifted({0x62, 0xF2, 0xF5, 0x48, 0x37, 0xC2}, 0x15360); // vpcmpgtq k0,z1,z2
        {
            // vpcmpeqd k0{k1}{z}, zmm14, zmm2 — masked k compare.
            LiftedInsn l = lifted({0x62, 0xF1, 0x0D, 0x49, 0x76, 0xC2},
                                  0x15370);
            CHECK(hasAssign(l, kK0));
            CHECK(hasSelect(l));
        }
        {
            // vpcmpgtd k3{k2}, zmm1, zmm2 — masked compare into k3.
            LiftedInsn l = lifted({0x62, 0xF1, 0x75, 0x4A, 0x66, 0xDA},
                                  0x15380);
            CHECK(hasAssign(l, kK3));
        }

        // ---- shifts ---------------------------------------------------
        lifted({0x62, 0xF1, 0x7D, 0x48, 0x71, 0xF0, 0x05}, 0x15400); // vpsllw z0,z0,5
        lifted({0x62, 0xF1, 0x7D, 0x48, 0x71, 0xD0, 0x05}, 0x15410); // vpsrlw z0,z0,5
        lifted({0x62, 0xF1, 0x7D, 0x48, 0x71, 0xE0, 0x05}, 0x15420); // vpsraw z0,z0,5
        lifted({0x62, 0xF1, 0x7D, 0x48, 0x72, 0xF0, 0x05}, 0x15430); // vpslld z0,z0,5
        lifted({0x62, 0xF1, 0x7D, 0x48, 0x72, 0xD0, 0x05}, 0x15440); // vpsrld z0,z0,5
        lifted({0x62, 0xF1, 0x7D, 0x48, 0x72, 0xE0, 0x05}, 0x15450); // vpsrad z0,z0,5
        lifted({0x62, 0xF1, 0xFD, 0x48, 0x73, 0xF0, 0x05}, 0x15460); // vpsllq z0,z0,5
        lifted({0x62, 0xF1, 0xFD, 0x48, 0x73, 0xD0, 0x05}, 0x15470); // vpsrlq z0,z0,5
        lifted({0x62, 0xF1, 0xFD, 0x48, 0x72, 0xE0, 0x05}, 0x15480); // vpsraq z0,z0,5
        lifted({0x62, 0xF1, 0x7D, 0x49, 0x71, 0xF0, 0x05}, 0x15490); // vpsllw z{k1},z0,5
        lifted({0x62, 0xF1, 0x7D, 0x28, 0x71, 0xF0, 0x05}, 0x154A0); // vpsllw ymm0,ymm0,5
        lifted({0x62, 0xF1, 0x7D, 0x08, 0x71, 0xE0, 0x03}, 0x154B0); // vpsraw xmm0,xmm0,3
        // xmm/m128 count forms.
        lifted({0x62, 0xF1, 0x7D, 0x48, 0xF1, 0xC2}, 0x154C0); // vpsllw z0,z0,xmm2
        lifted({0x62, 0xF1, 0xFD, 0x48, 0xD3, 0xC2}, 0x154D0); // vpsrlq z0,z0,xmm2
        lifted({0x62, 0xF1, 0x7D, 0x4A, 0xE2, 0xC2}, 0x154E0); // vpsrad z{k2},z0,xmm2
        // variable-count forms.
        lifted({0x62, 0xF2, 0xF5, 0x48, 0x12, 0xC2}, 0x154F0); // vpsllvw z0,z1,z2
        lifted({0x62, 0xF2, 0x75, 0x48, 0x47, 0xC2}, 0x15500); // vpsllvd z0,z1,z2
        lifted({0x62, 0xF2, 0xF5, 0x48, 0x47, 0xC2}, 0x15510); // vpsllvq z0,z1,z2
        lifted({0x62, 0xF2, 0xF5, 0x48, 0x10, 0xC2}, 0x15520); // vpsrlvw z0,z1,z2
        lifted({0x62, 0xF2, 0x75, 0x48, 0x45, 0xC2}, 0x15530); // vpsrlvd z0,z1,z2
        lifted({0x62, 0xF2, 0xF5, 0x48, 0x45, 0xC2}, 0x15540); // vpsrlvq z0,z1,z2
        lifted({0x62, 0xF2, 0xF5, 0x48, 0x11, 0xC2}, 0x15550); // vpsravw z0,z1,z2
        lifted({0x62, 0xF2, 0x75, 0x48, 0x46, 0xC2}, 0x15560); // vpsravd z0,z1,z2
        lifted({0x62, 0xF2, 0xF5, 0x48, 0x46, 0xC2}, 0x15570); // vpsravq z0,z1,z2
        lifted({0x62, 0xF2, 0x75, 0x28, 0x47, 0xC2}, 0x15580); // vpsllvd ymm0,ymm1,ymm2
        lifted({0x62, 0xF2, 0x75, 0x08, 0x47, 0xC2}, 0x15590); // vpsllvd xmm0,xmm1,xmm2
        {
            // vpsravd z0{k7}{z}, z1, z2 — masked variable shift.
            LiftedInsn l = lifted({0x62, 0xF2, 0x75, 0xCF, 0x46, 0xC2},
                                  0x155A0);
            CHECK(hasSelect(l));
            CHECK(hasAssign(l, kXmm0));
        }

        // ---- moves -----------------------------------------------------
        lifted({0x62, 0xF1, 0x7D, 0x48, 0x6F, 0xC1}, 0x15600); // vmovdqa32 z0,z1
        lifted({0x62, 0xF1, 0xFD, 0x48, 0x6F, 0xC1}, 0x15610); // vmovdqa64 z0,z1
        lifted({0x62, 0xF1, 0x7F, 0x48, 0x6F, 0xC1}, 0x15620); // vmovdqu8 z0,z1
        lifted({0x62, 0xF1, 0xFF, 0x48, 0x6F, 0xC1}, 0x15630); // vmovdqu16 z0,z1
        lifted({0x62, 0xF1, 0x7E, 0x48, 0x6F, 0xC1}, 0x15640); // vmovdqu32 z0,z1
        lifted({0x62, 0xF1, 0xFE, 0x48, 0x6F, 0xC1}, 0x15650); // vmovdqu64 z0,z1
        {
            // vmovdqu64 z0, [rax] — 512-bit load -> 4 chunk assigns.
            LiftedInsn l = lifted({0x62, 0xF1, 0xFE, 0x48, 0x6F, 0x00},
                                  0x15660);
            CHECK(hasLoad(l));
            CHECK(hasAssign(l, kXmm0));
            CHECK(hasAssign(l, kZmm0Hi3));
        }
        lifted({0x62, 0xF1, 0xFE, 0x48, 0x7F, 0x00}, 0x15670); // vmovdqu64 [rax],z0
        {
            // vmovdqu64 z0{k1}{z}, [rax] — masked load -> Select.
            LiftedInsn l = lifted({0x62, 0xF1, 0xFE, 0xC9, 0x6F, 0x00},
                                  0x15680);
            CHECK(hasLoad(l));
            CHECK(hasSelect(l));
        }
        lifted({0x62, 0xF1, 0x7E, 0x08, 0x6F, 0x00}, 0x15690); // vmovdqu32 xmm0,[rax]
        lifted({0x62, 0xF1, 0xFE, 0x28, 0x6F, 0x00}, 0x156A0); // vmovdqu64 ymm0,[rax]
        lifted({0x62, 0xF1, 0x7E, 0x49, 0x6F, 0xC1}, 0x156B0); // vmovdqu32 z0{k1},z1
        lifted({0x62, 0xF1, 0x7D, 0x0A, 0x6F, 0xC1}, 0x156C0); // vmovdqa32 xmm0{k2},xmm1

        // ---- embedded broadcast memory operands ------------------------
        {
            // vpaddd z0, z1, [rax]{1to16} — broadcast dword load.
            LiftedInsn l = lifted({0x62, 0xF1, 0x75, 0x58, 0xFE, 0x00},
                                  0x15700);
            CHECK(hasLoad(l));
            CHECK(hasAssign(l, kZmm0Hi3));
        }
        lifted({0x62, 0xF1, 0x74, 0x58, 0x58, 0x00}, 0x15710); // vaddps z0,z1,[rax]{1to16}
        lifted({0x62, 0xF1, 0xF5, 0x38, 0xD4, 0x00}, 0x15720); // vpaddq ymm0,ymm1,[rax]{1to4}

        // ---- kmov / k-logic (VEX-encoded) ------------------------------
        {
            // kmovd k1, eax / kmovd eax, k1 / kmovq k2, rax.
            LiftedInsn l = lifted({0xC5, 0xFB, 0x92, 0xC8}, 0x15800);
            CHECK(hasAssign(l, kK1));   // k1 = 0x681
            lifted({0xC5, 0xFB, 0x93, 0xC1}, 0x15810);              // kmovd eax,k1
            lifted({0xC4, 0xE1, 0xFB, 0x92, 0xD0}, 0x15820);          // kmovq k2,rax
            lifted({0xC4, 0xE1, 0xFB, 0x93, 0xC2}, 0x15830);          // kmovq rax,k2
        }
        lifted({0xC4, 0xE1, 0xED, 0x41, 0xCB}, 0x15840); // kandd k1,k2,k3
        lifted({0xC4, 0xE1, 0xD4, 0x45, 0xE6}, 0x15850); // korq k4,k5,k6
        lifted({0xC4, 0xE1, 0xFD, 0x47, 0xF9}, 0x15860); // kxord k7,k0,k1
        lifted({0xC4, 0xE1, 0xED, 0x46, 0xCB}, 0x15870); // kxnord k1,k2,k3
        lifted({0xC4, 0xE1, 0xD5, 0x42, 0xE6}, 0x15880); // kandnd k4,k5,k6
        lifted({0xC4, 0xE1, 0xF9, 0x44, 0xD3}, 0x15890); // knotd k2,k3
        lifted({0xC5, 0xED, 0x41, 0xCB}, 0x158A0);       // kandb k1,k2,k3

        // ---- extended lanes 16..31 (EVEX-only) ----------------------
        // xmm16+ low chunks live in the kXmmExtBase pseudo range
        // (0x688..0x697); the hi chunks index the same 32-entry
        // kYmmHiBase/kZmmHi2Base/kZmmHi3Base arrays as lanes 0..15.
        constexpr uint32_t kXmm16Lo = 0x688, kXmm17Lo = 0x689;
        constexpr uint32_t kXmm31Lo = 0x697, kYmm20Lo = 0x68C;
        constexpr uint32_t kYmm16Hi = 0x630, kYmm20Hi = 0x634;
        constexpr uint32_t kYmm31Hi = 0x63F;
        constexpr uint32_t kZmm16Hi2 = 0x650, kZmm31Hi2 = 0x65F;
        constexpr uint32_t kZmm16Hi3 = 0x670, kZmm31Hi3 = 0x67F;
        {
            // vpandd zmm16, zmm1, zmm2 — all four chunks assigned.
            LiftedInsn l = lifted({0x62, 0xE1, 0x75, 0x48, 0xDB, 0xC2},
                                  0x15900);
            CHECK(hasAssign(l, kXmm16Lo));
            CHECK(hasAssign(l, kYmm16Hi));
            CHECK(hasAssign(l, kZmm16Hi2));
            CHECK(hasAssign(l, kZmm16Hi3));
        }
        {
            // vpaddd ymm20{k3}, ymm1, ymm2 — masked merge on lane 20.
            LiftedInsn l = lifted({0x62, 0xE1, 0x75, 0x2B, 0xFE, 0xE2},
                                  0x15910);
            CHECK(hasAssign(l, kYmm20Lo));
            CHECK(hasAssign(l, kYmm20Hi));
            CHECK(hasSelect(l));
        }
        {
            // vmovdqu64 zmm31{k7}, zmm30 — masked move on lane 31.
            LiftedInsn l = lifted({0x62, 0x01, 0xFE, 0x4F, 0x6F, 0xFE},
                                  0x15920);
            CHECK(hasAssign(l, kXmm31Lo));
            CHECK(hasAssign(l, kYmm31Hi));
            CHECK(hasAssign(l, kZmm31Hi2));
            CHECK(hasAssign(l, kZmm31Hi3));
            CHECK(hasSelect(l));
        }
        {
            // vmovdqu32 xmm16{k1}, xmm1 — 128-bit masked move, lane 16.
            LiftedInsn l = lifted({0x62, 0xE1, 0x7E, 0x09, 0x6F, 0xC1},
                                  0x15930);
            CHECK(hasAssign(l, kXmm16Lo));
            CHECK(hasSelect(l));
        }
        {
            // vpexpandd zmm16{k1}, zmm17 — compress/expand on lane 16.
            LiftedInsn l = lifted({0x62, 0xA2, 0x7D, 0x49, 0x89, 0xC1},
                                  0x15940);
            CHECK(hasAssign(l, kXmm16Lo));
            CHECK(hasAssign(l, kZmm16Hi3));
            CHECK(hasSelect(l));
        }
        lifted({0x62, 0xE1, 0x75, 0x08, 0xEF, 0xCA}, 0x15950); // vpxord xmm17,xmm1,xmm2

        // ---- vpcompressd/q + vpexpandd/q ------------------------------
        // Control-mask lane compress/expand: per-lane Select trees
        // over CPop rank expressions (see liftEvexCompressExpand).
        {
            // vpcompressd zmm0{k1}, zmm2 — merging control mask.
            LiftedInsn l = lifted({0x62, 0xF2, 0x7D, 0x49, 0x8B, 0xD0},
                                  0x15A00);
            CHECK(hasAssign(l, kXmm0));
            CHECK(hasAssign(l, kZmm0Hi3));
            CHECK(hasSelect(l));
        }
        {
            // vpcompressd zmm0{k1}{z}, zmm2 — zeroing control mask.
            LiftedInsn l = lifted({0x62, 0xF2, 0x7D, 0xC9, 0x8B, 0xD0},
                                  0x15A10);
            CHECK(hasSelect(l));
            CHECK(hasAssign(l, kXmm0));
        }
        lifted({0x62, 0xF2, 0x7D, 0x49, 0x89, 0xC2}, 0x15A20); // vpexpandd zmm0{k1},zmm2
        lifted({0x62, 0xD2, 0x7D, 0x2D, 0x89, 0xF9}, 0x15A30); // vpexpandd ymm7{k5},ymm9
        lifted({0x62, 0xF2, 0x7D, 0x8A, 0x89, 0xDC}, 0x15A40); // vpexpandd xmm3{k2}{z},xmm4
        lifted({0x62, 0xF2, 0xFD, 0x2A, 0x8B, 0xE3}, 0x15A50); // vpcompressq ymm3{k2},ymm4
        lifted({0x62, 0x72, 0xFD, 0x4E, 0x8B, 0xC1}, 0x15A60); // vpcompressq zmm1{k6},zmm0
        lifted({0x62, 0xF2, 0xFD, 0xCC, 0x89, 0xD5}, 0x15A70); // vpexpandq zmm2{k4}{z},zmm5
        lifted({0x62, 0xD2, 0xFD, 0x2F, 0x89, 0xC7}, 0x15A80); // vpexpandq ymm0{k7},ymm15
        lifted({0x62, 0x02, 0xFD, 0x8F, 0x8B, 0xF7}, 0x15A90); // vpcompressq xmm31{k7}{z},xmm30
        lifted({0x62, 0x52, 0x7D, 0x09, 0x8B, 0xDA}, 0x15AA0); // vpcompressd xmm10{k1},xmm11

        // ---- EVEX gathers (masked per-lane loads) --------------------
        {
            // vpgatherdd zmm0{k1}, [rax+zmm2*4] — 16 dword lanes.
            LiftedInsn l = lifted({0x62, 0xF2, 0x7D, 0x49, 0x90, 0x04, 0x90},
                                  0x15B00);
            CHECK(hasLoad(l));
            CHECK(hasSelect(l));
            CHECK(hasAssign(l, kXmm0));
            CHECK(hasAssign(l, kZmm0Hi3));
        }
        lifted({0x62, 0xF2, 0x7D, 0x2D, 0x92, 0x04, 0x90}, 0x15B10); // vgatherdps ymm0{k5},[rax+ymm2*4]
        lifted({0x62, 0xF2, 0x7D, 0x09, 0x90, 0x04, 0x90}, 0x15B20); // vpgatherdd xmm0{k1},[rax+xmm2*4]
        lifted({0x62, 0xF2, 0xFD, 0x49, 0x91, 0x04, 0xD0}, 0x15B30); // vpgatherqq zmm0{k1},[rax+zmm2*8]
        lifted({0x62, 0xF2, 0xFD, 0x0A, 0x91, 0x04, 0xF9}, 0x15B40); // vpgatherqq xmm0{k2},[rcx+xmm7*8]
        lifted({0x62, 0xF2, 0xFD, 0x09, 0x92, 0x04, 0xD0}, 0x15B50); // vgatherdpd xmm0{k1},[rax+xmm2*8]
        lifted({0x62, 0xF2, 0xFD, 0x29, 0x93, 0x04, 0xD0}, 0x15B60); // vgatherqpd ymm0{k1},[rax+ymm2*8]
        lifted({0x62, 0xF2, 0x7D, 0x4B, 0x92, 0x04, 0x90}, 0x15B70); // vgatherdps zmm0{k3},[rax+zmm2*4]

        // ---- EVEX masked stores (per-lane predicated Stores) --------
        {
            auto countStores = [](const LiftedInsn& l) {
                int n = 0;
                for (const auto& s : l.stmts)
                    if (s.kind == StmtKind::Store) ++n;
                return n;
            };
            auto allStoresMasked = [](const LiftedInsn& l) {
                for (const auto& s : l.stmts)
                    if (s.kind == StmtKind::Store && !s.mask) return false;
                return true;
            };
            // vmovdqu64 [rax]{k1}, zmm0 — 8 qword lanes, mask = k1.
            {
                LiftedInsn l = lifted({0x62, 0xF1, 0xFE, 0x49, 0x7F, 0x00},
                                      0x15B80);
                CHECK(countStores(l) == 1);
                CHECK(allStoresMasked(l));
            }
            // vmovdqu64 [rax+0x40]{k1}, zmm0 — same with disp8.
            CHECK(allStoresMasked(lifted(
                {0x62, 0xF1, 0xFE, 0x49, 0x7F, 0x40, 0x01}, 0x15B90)));
            // vmovdqu64 [rcx]{k2}, ymm3 — 4 lanes, mask = k2.
            CHECK(allStoresMasked(lifted(
                {0x62, 0xF1, 0xFE, 0x2A, 0x7F, 0x19}, 0x15BA0)));
            // vmovdqu32 [rax]{k3}, xmm0 — 4 dword lanes, mask = k3.
            CHECK(allStoresMasked(lifted(
                {0x62, 0xF1, 0x7E, 0x0B, 0x7F, 0x00}, 0x15BB0)));
            // vmovdqa64 [rax]{k1}, zmm0 / vmovdqa32 [rax]{k1}, xmm0.
            CHECK(allStoresMasked(lifted(
                {0x62, 0xF1, 0xFD, 0x49, 0x7F, 0x00}, 0x15BC0)));
            CHECK(allStoresMasked(lifted(
                {0x62, 0xF1, 0x7D, 0x09, 0x7F, 0x00}, 0x15BD0)));
            // vmovdqu8 [rax]{k1}, zmm0 — 64 byte lanes.
            CHECK(allStoresMasked(lifted(
                {0x62, 0xF1, 0x7F, 0x49, 0x7F, 0x00}, 0x15BE0)));
        }

        // ---- EVEX scatters (one masked Store per lane) ---------------
        {
            auto countStores = [](const LiftedInsn& l) {
                int n = 0;
                for (const auto& s : l.stmts)
                    if (s.kind == StmtKind::Store) ++n;
                return n;
            };
            auto allStoresMasked = [](const LiftedInsn& l) {
                for (const auto& s : l.stmts)
                    if (s.kind == StmtKind::Store && !s.mask) return false;
                return true;
            };
            // vpscatterdd zmm0{k1}, [rax+zmm2*4] — 16 dword lanes.
            {
                LiftedInsn l = lifted({0x62, 0xF2, 0x7D, 0x49, 0xA0, 0x04, 0x90},
                                      0x15C10);
                CHECK(countStores(l) == 16);
                CHECK(allStoresMasked(l));
            }
            // vpscatterdd [rax+zmm2*4+disp8]{k1}, zmm0 — compressed disp.
            CHECK(allStoresMasked(lifted(
                {0x62, 0xF2, 0x7D, 0x49, 0xA0, 0x44, 0x90, 0x40}, 0x15C20)));
            // vpscatterdd ymm0{k1}, [rax+ymm2*4] — 8 lanes.
            CHECK(countStores(lifted(
                {0x62, 0xF2, 0x7D, 0x29, 0xA0, 0x04, 0x90}, 0x15C30)) == 8);
            // vpscatterdd xmm0{k1}, [rax+xmm2*4] — 4 lanes.
            CHECK(countStores(lifted(
                {0x62, 0xF2, 0x7D, 0x09, 0xA0, 0x04, 0x90}, 0x15C40)) == 4);
            // Integer scatters, qword variants (index/data width rules):
            // vpscatterdq zmm (dword idx, qword data) -> 8 lanes.
            CHECK(countStores(lifted(
                {0x62, 0xF2, 0xFD, 0x49, 0xA0, 0x04, 0x90}, 0x15C50)) == 8);
            // vpscatterqd zmm (qword idx, dword data).
            CHECK(allStoresMasked(lifted(
                {0x62, 0xF2, 0x7D, 0x49, 0xA1, 0x04, 0x90}, 0x15C60)));
            // vpscatterqq zmm (qword idx, qword data) -> 8 lanes.
            CHECK(countStores(lifted(
                {0x62, 0xF2, 0xFD, 0x49, 0xA1, 0x04, 0x90}, 0x15C70)) == 8);
            // FP scatters: vscatterdps/vscatterdpd/vscatterqps/vscatterqpd.
            CHECK(allStoresMasked(lifted(
                {0x62, 0xF2, 0x7D, 0x49, 0xA2, 0x04, 0x90}, 0x15C80))); // dps
            CHECK(allStoresMasked(lifted(
                {0x62, 0xF2, 0xFD, 0x49, 0xA2, 0x04, 0x90}, 0x15C90))); // dpd
            CHECK(allStoresMasked(lifted(
                {0x62, 0xF2, 0x7D, 0x49, 0xA3, 0x04, 0x90}, 0x15CA0))); // qps
            CHECK(allStoresMasked(lifted(
                {0x62, 0xF2, 0xFD, 0x49, 0xA3, 0x04, 0x90}, 0x15CB0))); // qpd
            // ymm/xmm forms of the FP scatters.
            CHECK(countStores(lifted(
                {0x62, 0xF2, 0x7D, 0x29, 0xA2, 0x04, 0x90}, 0x15CC0)) == 8);
            CHECK(countStores(lifted(
                {0x62, 0xF2, 0x7D, 0x09, 0xA2, 0x04, 0x90}, 0x15CD0)) == 4);
        }

        // ---- embedded rounding ---------------------------------------
        {
            // vaddps z0{k1}, z1, z2 {rn-sae} — RN is the architectural
            // default and sae suppresses only FP exceptions (unmodeled
            // in the IR), so this lifts like the plain masked form.
            LiftedInsn l = lifted({0x62, 0xF1, 0x74, 0x19, 0x58, 0xC2},
                                  0x15C00);
            CHECK(hasSelect(l));
            CHECK(hasAssign(l, kXmm0));
        }
        // {rd-sae}/{ru-sae}/{rz-sae} stay opaque — the IR has no
        // rounding-mode operand (the marker block at ~0x11200 covers
        // all three).

        // ---- Unicorn-differential fix coverage (smoke) --------------
        // Each of these encodings was verified against the Unicorn
        // oracle; they must lift cleanly (no unsupported marker).
        {
            auto countAssigns = [](const LiftedInsn& l, uint32_t reg) {
                int n = 0;
                for (const auto& s : l.stmts)
                    if (s.kind == StmtKind::Assign && s.dst == reg) ++n;
                return n;
            };
            // cwd (66 99): assigns rdx (id 3), Fall.
            LiftedInsn l = lifted({0x66, 0x99}, 0x16000);
            CHECK(l.term.kind == TermKind::Fall);
            CHECK(countAssigns(l, 3) >= 1);
            // cdq (99): also rdx.
            CHECK(countAssigns(lifted({0x99}, 0x16010), 3) >= 1);
            // cqo (48 99): rdx.
            CHECK(countAssigns(lifted({0x48, 0x99}, 0x16020), 3) >= 1);
            // cdqe (48 98): rax (id 1).
            CHECK(countAssigns(lifted({0x48, 0x98}, 0x16030), 1) >= 1);
            // xadd rdi,rdi (48 0F C1 FF): rdi (id 8), Fall.
            LiftedInsn xa = lifted({0x48, 0x0F, 0xC1, 0xFF}, 0x16040);
            CHECK(xa.term.kind == TermKind::Fall);
            CHECK(countAssigns(xa, 8) >= 1);
            // xadd al,al (0F C0 C0): al write only.
            CHECK(lifted({0x0F, 0xC0, 0xC0}, 0x16050).term.kind ==
                  TermKind::Fall);
            // cmpxchg rdi,rbx (48 0F B1 DF): rdi + rax writes, Fall.
            LiftedInsn cx = lifted({0x48, 0x0F, 0xB1, 0xDF}, 0x16060);
            CHECK(cx.term.kind == TermKind::Fall);
            CHECK(countAssigns(cx, 8) >= 1);
            CHECK(countAssigns(cx, 1) >= 1);
            // 1-op imul ebx (F7 EB): edx:eax result, Fall.
            LiftedInsn im = lifted({0xF7, 0xEB}, 0x16070);
            CHECK(im.term.kind == TermKind::Fall);
            CHECK(countAssigns(im, 1) >= 1);
            CHECK(countAssigns(im, 3) >= 1);
            // movsxd rax,ebx (48 63 C3): rax.
            CHECK(countAssigns(lifted({0x48, 0x63, 0xC3}, 0x16080), 1) >= 1);
            // movsx rdi,bl (48 0F BE FB? -> 48 0F BE FB is movsx rdi,bl?)
            // use movsx eax, bl (0F BE C3): eax.
            CHECK(countAssigns(lifted({0x0F, 0xBE, 0xC3}, 0x16090), 1) >= 1);
            // sar rax,1 (48 C1 F8 01): rax, Fall.
            CHECK(countAssigns(lifted({0x48, 0xC1, 0xF8, 0x01}, 0x160A0),
                               1) >= 1);
            // shr edx,1 (D1 EA): OF uses sign-change form; Fall.
            CHECK(lifted({0xD1, 0xEA}, 0x160B0).term.kind == TermKind::Fall);
            // shl edi,1 (D1 E7): Fall.
            CHECK(lifted({0xD1, 0xE7}, 0x160C0).term.kind == TermKind::Fall);
            // shld eax,ecx,3 (0F A4 C8 03): eax.
            CHECK(countAssigns(lifted({0x0F, 0xA4, 0xC8, 0x03}, 0x160D0),
                               1) >= 1);
            // bt eax,0x28 (0F BA E0 28): imm index >= w on reg dst.
            CHECK(lifted({0x0F, 0xBA, 0xE0, 0x28}, 0x160E0).term.kind ==
                  TermKind::Fall);
            // xlat (D7): al write + Fall.
            CHECK(lifted({0xD7}, 0x160F0).term.kind == TermKind::Fall);
            // loop $-2 (E2 FE): CondJump back to self.
            LiftedInsn lp = lifted({0xE2, 0xFE}, 0x16100);
            CHECK(lp.term.kind == TermKind::CondJump);
            CHECK(lp.term.target == 0x16100);
            // jrcxz $-2 (E3 FE): CondJump (ZF==RCX==0 modeled).
            CHECK(lifted({0xE3, 0xFE}, 0x16110).term.kind ==
                  TermKind::CondJump);
            // pop rsp (5C): assigns rsp (id 5).
            CHECK(countAssigns(lifted({0x5C}, 0x16120), 5) >= 1);
            // pop qword [rsp] (8F 04 24): rsp-EA destination.
            CHECK(lifted({0x8F, 0x04, 0x24}, 0x16130).term.kind ==
                  TermKind::Fall);
            // ret imm16 (C2 08 00): nonzero imm -> snapshot return
            // addr + rsp adjust, then IndirectJump (Return only pops
            // exactly 8).
            CHECK(lifted({0xC2, 0x08, 0x00}, 0x16140).term.kind ==
                  TermKind::IndirectJump);
            // jmp qword [rsp] (FF 24 24) -> IndirectJump.
            CHECK(lifted({0xFF, 0x24, 0x24}, 0x16150).term.kind ==
                  TermKind::IndirectJump);
            // call qword [rsp+0] (FF 54 24 00): Call stmt + Fall.
            {
                LiftedInsn cl = lifted({0xFF, 0x54, 0x24, 0x00}, 0x16160);
                CHECK(cl.term.kind == TermKind::Fall);
                bool sawCall = false;
                for (const auto& s : cl.stmts)
                    if (s.kind == StmtKind::Call) sawCall = true;
                CHECK(sawCall);
            }
            // xchg rax,rbx (48 87 D8 / 48 93+rd forms).
            CHECK(lifted({0x48, 0x87, 0xD8}, 0x16170).term.kind ==
                  TermKind::Fall);
            CHECK(lifted({0x48, 0x93}, 0x16180).term.kind == TermKind::Fall);
        }
    }

    // ---- unsupported / invalid ---------------------------------------
    {
        // cpuid (0F A2) -> opaque clobber assigns for eax..edx (covered
        // in the expanded-coverage block below); it must NOT produce
        // the unsupported marker anymore.
        DecodedInsn d = dec(be, {0x0F, 0xA2}, 0xD000);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(!hasUnsupportedMarker(l));
        CHECK(l.term.kind == TermKind::Fall);
        // rdtsc (0F 31) -> opaque value writes rax/rdx + opaque CF (covered
        // in the expanded-coverage block below); it must NOT produce the
        // unsupported marker anymore.
        DecodedInsn rd = dec(be, {0x0F, 0x31}, 0xD001);
        CHECK(!hasUnsupportedMarker(be.liftDecoded(rd)));
        // syscall -> kScX64Syscall marker (Linux syscall semantics
        // modeled: rax/r11 opaque results, rcx return-rip).
        DecodedInsn sc = dec(be, {0x0F, 0x05}, 0xD003);
        CHECK(!hasUnsupportedMarker(be.liftDecoded(sc)));
        // rcl rax, cl (48 D3 D0) -> CL-count rotate-through-carry IS
        // modeled now (single (w+1)-bit rotate over a CF:v snapshot);
        // it must not produce the unsupported marker.
        DecodedInsn rc = dec(be, {0x48, 0xD3, 0xD0}, 0xD004);
        CHECK(!hasUnsupportedMarker(be.liftDecoded(rc)));
        // Truncated / invalid encodings.
        const uint8_t trunc1[1] = {0xFF};   // grp needs a ModRM byte
        const uint8_t trunc2[1] = {0x0F};   // two-byte opcode needs more
        CHECK(!be.decode(trunc1, 0xD008).ok);
        CHECK(!be.decode(trunc2, 0xD009).ok);
        CHECK(!be.decode(std::span<const uint8_t>(), 0xD00A).ok);
    }

    // ---- Insn-only path (decode cache) --------------------------------
    {
        // lift(Insn&) / formatInsn(Insn&) recover bytes via the pc-keyed
        // cache populated by decode() — the path cfg.cpp's discovery
        // sweep still uses.
        DecodedInsn d = dec(be, {0x48, 0x01, 0xD8}, 0xE000);
        CHECK(be.formatInsn(d.insn).find("add") != std::string::npos);
        LiftedInsn l = be.lift(d.insn);
        CHECK(l.term.kind == TermKind::Fall);
        CHECK(!l.stmts.empty());
        // An Insn that was never decode()d gets the opaque marker.
        Insn ghost;
        ghost.pc = 0xDEAD;
        ghost.length = 3;
        LiftedInsn gl = be.lift(ghost);
        CHECK(hasUnsupportedMarker(gl));
    }

    // ---- liftDecoded vs lift(Insn) agreement ---------------------------
    {
        DecodedInsn d = dec(be, {0x75, 0x05}, 0xF000);
        LiftedInsn a = be.liftDecoded(d);
        LiftedInsn b = be.lift(d.insn);
        CHECK(a.term.kind == b.term.kind);
        CHECK(a.term.target == b.term.target);
        CHECK(a.stmts.size() == b.stmts.size());
    }

    // ---- buildFunction decodeHalt (cfg.cpp Fall->Return rewrite) -----
    // `into` (0xCE) is impossible in 64-bit mode: Zydis rejects it, so
    // the decode loop halts at decodeHaltPc and the truncated tail is
    // synthesized as a Return carrying Terminator::decodeHalt — the
    // flag IR consumers (difftest walker -> Fault, emit -> WARNING,
    // PathEmu/recover -> honest skip) use to tell it apart from a real
    // ret. Same shape as the rv64_cfg_tests decodeHalt cases and the
    // f_decode_halt* fixtures in tests/make_x64_difftest.py.
    {
        // Premise: the byte really is undecodable in this mode.
        const uint8_t intoOnly[1] = {0xCE};
        CHECK(!be.decode(intoOnly, 0x5000).ok);

        auto makeX64Image = [](Addr base,
                               const std::vector<uint8_t>& code) {
            dc::BinaryImage img;
            img.setArch(dc::ArchId::X64);
            img.setImageBase(base);
            img.entryPoints.push_back(base);
            dc::ImageSegment seg;
            seg.vaddr = base;
            seg.memsz = code.size();
            seg.filesz = code.size();
            seg.perms = dc::Perm::Read | dc::Perm::Exec;
            seg.space = dc::AddrSpace::Ram;
            img.addSegment(seg, std::span<const uint8_t>(
                                       code.data(), code.size()));
            dc::ImageSection sec;
            sec.name = ".text";
            sec.addr = base;
            sec.size = code.size();
            sec.perms = dc::Perm::Read | dc::Perm::Exec;
            sec.fileBacked = true;
            img.sections.push_back(sec);
            return img;
        };
        auto x64Sym = [](const char* name, Addr addr, Addr size) {
            dc::ElfSymbol s;
            s.name = name;
            s.value = addr;
            s.size = size;
            s.info = 0x12;   // STB_GLOBAL | STT_FUNC
            return s;
        };

        // mov eax, edi (8B C7) / add eax, esi (01 F0) / into (CE) /
        // dead mov eax,7 (B8..) + ret — the bytes past 0xCE are real
        // code neither side ever reaches (mid-function halt, not
        // tail padding).
        const std::vector<uint8_t> kHalt = {
            0x8B, 0xC7,                    // mov eax, edi   @+0
            0x01, 0xF0,                    // add eax, esi   @+2
            0xCE,                          // into           @+4 HALT
            0xB8, 0x07, 0x00, 0x00, 0x00,  // mov eax, 7     @+5 dead
            0xC3,                          // ret            @+10 dead
        };
        {
            dc::BinaryImage img = makeX64Image(0x6000, kHalt);
            dc::ImageProgramView view(img);
            auto fnR = dc::buildFunction(
                view, x64Sym("halt", 0x6000, kHalt.size()));
            CHECK(fnR.ok);
            if (fnR.ok) {
                const dc::Function& fn = fnR.value;
                CHECK(fn.decodeHaltPc == 0x6004);
                CHECK(!fn.blocks.empty());
                // The tail block ends at the halt pc and its
                // synthesized Return is flagged; no other block may
                // carry the flag.
                const dc::BasicBlock* tail = nullptr;
                for (const auto& b : fn.blocks)
                    if (b.end == 0x6004) tail = &b;
                CHECK(tail != nullptr);
                if (tail) {
                    CHECK(tail->term.kind == dc::TermKind::Return);
                    CHECK(tail->term.decodeHalt);
                }
                for (const auto& b : fn.blocks)
                    if (&b != tail) CHECK(!b.term.decodeHalt);
            }
        }

        // Same halt, but a REAL ret is the last decoded insn: the
        // decodeHaltPc still lands on the bad bytes yet no terminator
        // may carry the flag (block.end == decodeHaltPc alone would
        // false-positive here).
        const std::vector<uint8_t> kHaltAfterRet = {
            0x8B, 0xC7,                    // mov eax, edi   @+0
            0xC3,                          // ret            @+2
            0xCE,                          // into           @+3 HALT
            0xB8, 0x03, 0x00, 0x00, 0x00,  // mov eax, 3     @+4 dead
            0xC3,                          // ret            @+9 dead
        };
        {
            dc::BinaryImage img = makeX64Image(0x7000, kHaltAfterRet);
            dc::ImageProgramView view(img);
            auto fnR = dc::buildFunction(
                view, x64Sym("haltret", 0x7000, kHaltAfterRet.size()));
            CHECK(fnR.ok);
            if (fnR.ok) {
                const dc::Function& fn = fnR.value;
                CHECK(fn.decodeHaltPc == 0x7003);
                CHECK(!fn.blocks.empty());
                for (const auto& b : fn.blocks)
                    CHECK(!b.term.decodeHalt);
            }
        }

        // A real ud2 inside the extent is a trap exit: trailing bytes are
        // decoded as leaders but pruned as unreachable, and the trap block
        // is not confused with the decodeHalt fallback above.
        const std::vector<uint8_t> kUd2Trap = {
            0xB8, 0x07, 0x00, 0x00, 0x00,  // mov eax, 7     @+0
            0x0F, 0x0B,                    // ud2            @+5
            0xB8, 0x03, 0x00, 0x00, 0x00,  // mov eax, 3     @+7 dead
            0xC3,                          // ret            @+12 dead
        };
        {
            dc::BinaryImage img = makeX64Image(0x7100, kUd2Trap);
            dc::ImageProgramView view(img);
            auto fnR = dc::buildFunction(
                view, x64Sym("ud2trap", 0x7100, kUd2Trap.size()));
            CHECK(fnR.ok);
            if (fnR.ok) {
                const dc::Function& fn = fnR.value;
                CHECK(fn.blocks.size() == 1);
                if (!fn.blocks.empty()) {
                    const dc::BasicBlock& b = fn.blocks[0];
                    CHECK(b.end == 0x7107);
                    CHECK(b.term.kind == dc::TermKind::Return);
                    CHECK(b.term.trap);
                    CHECK(!b.term.decodeHalt);
                }
            }
        }
    }

    // ---- x86Arch(), arm32Arch(), archById(), and IA-32 slice ----------
    {
        const dc::ArchInfo& x86 = dc::x86Arch();
        CHECK(x86.id == dc::ArchId::X86);
        CHECK(x86.addrBits == 32);
        CHECK(x86.name == "x86");
        CHECK(dc::archById(dc::ArchId::X86) == &x86);
        CHECK(x86.regs.size() == 16);
        CHECK(x86.regs.find(1) != nullptr && x86.regs.find(1)->name == "eax");
        CHECK(x86.regs.find(5) != nullptr && x86.regs.find(5)->name == "esp");
        CHECK(x86.conv.isCallerSaved(1));   // eax
        CHECK(x86.conv.isCalleeSaved(4));   // ebx
        CHECK(x86.conv.isCalleeSaved(6));   // ebp
        CHECK(x86.conv.isCalleeSaved(7));   // esi
        CHECK(x86.conv.isCalleeSaved(8));   // edi

        const dc::ArchInfo& arm32 = dc::arm32Arch();
        CHECK(arm32.id == dc::ArchId::ARM);
        CHECK(arm32.addrBits == 32);
        CHECK(arm32.name == "arm32");
        CHECK(dc::archById(dc::ArchId::ARM) == &arm32);
        CHECK(arm32.regs.size() == 16);
        CHECK(arm32.conv.intArgRegs.size() == 4);
        CHECK(arm32.conv.retReg == 1);      // r0
        CHECK(arm32.conv.stackPointer == 14); // sp
        CHECK(arm32.conv.linkRegister == 15); // lr
        CHECK(arm32.conv.isCallerSaved(1));
        CHECK(arm32.conv.isCalleeSaved(5)); // r4

        const dc::IArchBackend* be32 = dc::backendFor(dc::ArchId::X86);
        CHECK(be32 != nullptr);
        if (be32) {
            // nop (90)
            DecodedInsn dNop = dec(*be32, {0x90}, 0x1000);
            CHECK(be32->formatDecoded(dNop, nullptr) == "nop");
            LiftedInsn lNop = be32->liftDecoded(dNop);
            CHECK(lNop.stmts.empty() && lNop.term.kind == TermKind::Fall);

            // mov eax, 0x12345678 (B8 78 56 34 12)
            DecodedInsn dMov = dec(*be32, {0xB8, 0x78, 0x56, 0x34, 0x12}, 0x1000);
            LiftedInsn lMov = be32->liftDecoded(dMov);
            CHECK(!hasUnsupportedMarker(lMov));
            CHECK(lMov.stmts.size() == 1 && lMov.stmts[0].kind == StmtKind::Assign);
            CHECK(lMov.stmts[0].dst == 1);

            // push ebp (55) / pop ebp (5D)
            LiftedInsn lPush = be32->liftDecoded(dec(*be32, {0x55}, 0x1005));
            CHECK(!hasUnsupportedMarker(lPush) && lPush.stmts.size() == 2);
            CHECK(lPush.stmts[1].kind == StmtKind::Store);
            LiftedInsn lPop = be32->liftDecoded(dec(*be32, {0x5D}, 0x1006));
            CHECK(!hasUnsupportedMarker(lPop) && lPop.stmts.size() == 2);
            CHECK(lPop.stmts[0].kind == StmtKind::Assign && lPop.stmts[0].dst == 6);

            // add eax, ebx (01 D8)
            LiftedInsn lAdd = be32->liftDecoded(dec(*be32, {0x01, 0xD8}, 0x1007));
            CHECK(!hasUnsupportedMarker(lAdd) && !lAdd.stmts.empty());
            CHECK(lAdd.stmts[0].kind == StmtKind::Assign && lAdd.stmts[0].dst == 1);

            // cmp eax, 0 (83 F8 00) + je +4 (74 04)
            LiftedInsn lCmp = be32->liftDecoded(dec(*be32, {0x83, 0xF8, 0x00}, 0x1009));
            CHECK(!hasUnsupportedMarker(lCmp) && !lCmp.stmts.empty());
            LiftedInsn lJe = be32->liftDecoded(dec(*be32, {0x74, 0x04}, 0x100C));
            CHECK(!hasUnsupportedMarker(lJe));
            CHECK(lJe.term.kind == TermKind::CondJump);
            CHECK(lJe.term.target == 0x1012);
            CHECK(lJe.term.fallthrough == 0x100E);

            // lea eax, [ebp - 4] (8D 45 FC)
            LiftedInsn lLea = be32->liftDecoded(dec(*be32, {0x8D, 0x45, 0xFC}, 0x1010));
            CHECK(!hasUnsupportedMarker(lLea) && lLea.stmts.size() == 1);
            CHECK(lLea.stmts[0].dst == 1);

            // inc ecx (41) / dec ecx (49)
            LiftedInsn lInc = be32->liftDecoded(dec(*be32, {0x41}, 0x1013));
            CHECK(!hasUnsupportedMarker(lInc) && lInc.stmts[0].dst == 2);
            LiftedInsn lDec = be32->liftDecoded(dec(*be32, {0x49}, 0x1014));
            CHECK(!hasUnsupportedMarker(lDec) && lDec.stmts[0].dst == 2);

            // shl eax, 2 (C1 E0 02)
            LiftedInsn lShl = be32->liftDecoded(dec(*be32, {0xC1, 0xE0, 0x02}, 0x1015));
            CHECK(!hasUnsupportedMarker(lShl) && lShl.stmts[0].dst == 1);

            // call +0x10 (E8 10 00 00 00) -> target 0x102D
            LiftedInsn lCall = be32->liftDecoded(
                dec(*be32, {0xE8, 0x10, 0x00, 0x00, 0x00}, 0x1018));
            CHECK(!hasUnsupportedMarker(lCall));
            CHECK(lCall.stmts.size() == 1 && lCall.stmts[0].kind == StmtKind::Call);
            CHECK(lCall.stmts[0].callee->kind == dc::Expr::Kind::Imm);
            CHECK(lCall.stmts[0].callee->imm == 0x102D);

            // jmp +0x08 (EB 08) -> target 0x1027
            LiftedInsn lJmp = be32->liftDecoded(dec(*be32, {0xEB, 0x08}, 0x101D));
            CHECK(lJmp.term.kind == TermKind::Jump && lJmp.term.target == 0x1027);

            // ret (C3)
            LiftedInsn lRet = be32->liftDecoded(dec(*be32, {0xC3}, 0x101F));
            CHECK(lRet.term.kind == TermKind::Return);
            CHECK(lRet.term.retVal && lRet.term.retVal->kind == dc::Expr::Kind::Reg &&
                  lRet.term.retVal->reg == 1);
        }
    }

    // ---- x86-16 (real mode / BIOS / DOS / MBR) slice ----------------
    {
        // nop (90)
        {
            const std::vector<uint8_t> b = {0x90};
            CHECK(dc::x86_16::formatInstruction16(0x7C00, b) == "nop");
            LiftedInsn l = dc::x86_16::liftInstruction16(0x7C00, b);
            CHECK(l.stmts.empty() && l.term.kind == TermKind::Fall);
        }
        // mov ax, 0x1234 (B8 34 12)
        {
            const std::vector<uint8_t> b = {0xB8, 0x34, 0x12};
            LiftedInsn l = dc::x86_16::liftInstruction16(0x7C00, b);
            CHECK(!hasUnsupportedMarker(l) && l.stmts.size() == 1);
            CHECK(l.stmts[0].kind == StmtKind::Assign && l.stmts[0].dst == 1);
            CHECK(l.stmts[0].value && l.stmts[0].value->kind == dc::Expr::Kind::Imm &&
                  l.stmts[0].value->imm == 0x1234);
        }
        // push bp (55) / pop bp (5D) — 2-byte stack step in real mode
        {
            LiftedInsn lPush = dc::x86_16::liftInstruction16(0x7C03, std::vector<uint8_t>{0x55});
            CHECK(!hasUnsupportedMarker(lPush) && lPush.stmts.size() == 2);
            CHECK(lPush.stmts[1].kind == StmtKind::Store && lPush.stmts[1].width == 2);
            LiftedInsn lPop = dc::x86_16::liftInstruction16(0x7C04, std::vector<uint8_t>{0x5D});
            CHECK(!hasUnsupportedMarker(lPop) && lPop.stmts.size() == 2);
            CHECK(lPop.stmts[0].kind == StmtKind::Assign && lPop.stmts[0].dst == 6);
        }
        // add ax, bx (01 D8)
        {
            LiftedInsn l = dc::x86_16::liftInstruction16(0x7C05, std::vector<uint8_t>{0x01, 0xD8});
            CHECK(!hasUnsupportedMarker(l) && !l.stmts.empty());
            CHECK(l.stmts[0].kind == StmtKind::Assign && l.stmts[0].dst == 1);
        }
        // cmp ax, 0 (83 F8 00) + jz +4 (74 04)
        {
            LiftedInsn lCmp = dc::x86_16::liftInstruction16(0x7C07, std::vector<uint8_t>{0x83, 0xF8, 0x00});
            CHECK(!hasUnsupportedMarker(lCmp) && !lCmp.stmts.empty());
            LiftedInsn lJz = dc::x86_16::liftInstruction16(0x7C0A, std::vector<uint8_t>{0x74, 0x04});
            CHECK(lJz.term.kind == TermKind::CondJump && lJz.term.target == 0x7C10 &&
                  lJz.term.fallthrough == 0x7C0C);
        }
        // lea ax, [bp - 2] (8D 46 FE)
        {
            LiftedInsn l = dc::x86_16::liftInstruction16(0x7C0C, std::vector<uint8_t>{0x8D, 0x46, 0xFE});
            CHECK(!hasUnsupportedMarker(l) && l.stmts.size() == 1 && l.stmts[0].dst == 1);
        }
        // inc cx (41) / dec cx (49)
        {
            LiftedInsn lInc = dc::x86_16::liftInstruction16(0x7C0F, std::vector<uint8_t>{0x41});
            CHECK(!hasUnsupportedMarker(lInc) && lInc.stmts[0].dst == 2);
            LiftedInsn lDec = dc::x86_16::liftInstruction16(0x7C10, std::vector<uint8_t>{0x49});
            CHECK(!hasUnsupportedMarker(lDec) && lDec.stmts[0].dst == 2);
        }
        // shl ax, 1 (D1 E0)
        {
            LiftedInsn l = dc::x86_16::liftInstruction16(0x7C11, std::vector<uint8_t>{0xD1, 0xE0});
            CHECK(!hasUnsupportedMarker(l) && l.stmts[0].dst == 1);
        }
        // int 0x10 (CD 10)
        {
            LiftedInsn l = dc::x86_16::liftInstruction16(0x7C13, std::vector<uint8_t>{0xCD, 0x10});
            CHECK(!hasUnsupportedMarker(l) && l.stmts.size() == 1);
            CHECK(l.stmts[0].kind == StmtKind::Syscall && l.stmts[0].syscallNum == 0x10);
        }
        // call +0x0010 (E8 10 00) -> 0x7C28
        {
            LiftedInsn l = dc::x86_16::liftInstruction16(0x7C15, std::vector<uint8_t>{0xE8, 0x10, 0x00});
            CHECK(!hasUnsupportedMarker(l) && l.stmts.size() == 1);
            CHECK(l.stmts[0].kind == StmtKind::Call &&
                  l.stmts[0].callee->kind == dc::Expr::Kind::Imm &&
                  l.stmts[0].callee->imm == 0x7C28);
        }
        // jmp +0x06 (EB 06) -> 0x7C20
        {
            LiftedInsn l = dc::x86_16::liftInstruction16(0x7C18, std::vector<uint8_t>{0xEB, 0x06});
            CHECK(l.term.kind == TermKind::Jump && l.term.target == 0x7C20);
        }
        // ret (C3), iret (CF), hlt (F4)
        {
            LiftedInsn lRet = dc::x86_16::liftInstruction16(0x7C1A, std::vector<uint8_t>{0xC3});
            CHECK(lRet.term.kind == TermKind::Return && !lRet.term.trap);
            LiftedInsn lIret = dc::x86_16::liftInstruction16(0x7C1B, std::vector<uint8_t>{0xCF});
            CHECK(lIret.term.kind == TermKind::Return && !lIret.term.trap);
            LiftedInsn lHlt = dc::x86_16::liftInstruction16(0x7C1C, std::vector<uint8_t>{0xF4});
            CHECK(lHlt.term.kind == TermKind::Return && lHlt.term.trap);
        }
    }

    // ---- ebpf_helpers.hpp + X86CallConvInfo ---------------------------
    {
        CHECK(std::string(dc::ebpf::bpfHelperName(1)) == "bpf_map_lookup_elem");
        CHECK(std::string(dc::ebpf::bpfHelperName(2)) == "bpf_map_update_elem");
        CHECK(std::string(dc::ebpf::bpfHelperName(6)) == "bpf_trace_printk");
        CHECK(std::string(dc::ebpf::bpfHelperName(14)) == "bpf_get_current_pid_tgid");
        CHECK(std::string(dc::ebpf::bpfHelperName(25)) == "bpf_perf_event_output");
        CHECK(std::string(dc::ebpf::bpfHelperName(44)) == "bpf_xdp_adjust_head");
        CHECK(std::string(dc::ebpf::bpfHelperName(131)) == "bpf_ringbuf_reserve");
        CHECK(std::string(dc::ebpf::bpfHelperName(132)) == "bpf_ringbuf_submit");
        CHECK(std::string(dc::ebpf::bpfHelperName(133)) == "bpf_ringbuf_discard");
        CHECK(dc::ebpf::bpfHelperName(0) == nullptr);
        CHECK(dc::ebpf::bpfHelperName(9999) == nullptr);
        CHECK(dc::ebpf::formatHelperCall(1) == "bpf_map_lookup_elem");
        CHECK(dc::ebpf::formatHelperCall(9999) == "bpf_helper_9999");

        const auto cdeclInfo = dc::x86::x86CallConvInfo(dc::x86::X86CallConv::Cdecl);
        CHECK(std::string(cdeclInfo.name) == "cdecl");
        CHECK(cdeclInfo.intArgRegs.empty());
        CHECK(cdeclInfo.retReg == 1);
        CHECK(!cdeclInfo.calleeCleansStack);

        const auto stdc = dc::x86::x86CallConvInfo(dc::x86::X86CallConv::Stdcall);
        CHECK(std::string(stdc.name) == "stdcall");
        CHECK(stdc.intArgRegs.empty());
        CHECK(stdc.retReg == 1);
        CHECK(stdc.calleeCleansStack);

        const auto fastc = dc::x86::x86CallConvInfo(dc::x86::X86CallConv::Fastcall);
        CHECK(std::string(fastc.name) == "fastcall");
        CHECK(fastc.intArgRegs.size() == 2 &&
              fastc.intArgRegs[0] == 2 && fastc.intArgRegs[1] == 3);
        CHECK(fastc.retReg == 1);
        CHECK(fastc.calleeCleansStack);

        const auto thisc = dc::x86::x86CallConvInfo(dc::x86::X86CallConv::Thiscall);
        CHECK(std::string(thisc.name) == "thiscall");
        CHECK(thisc.intArgRegs.size() == 1 && thisc.intArgRegs[0] == 2);
        CHECK(thisc.retReg == 1);
        CHECK(thisc.calleeCleansStack);
    }

    // ---- Dalvik DEX + Lua 5.4 VM slices -------------------------------
    {
        // Dalvik:
        //   0x00: const/4 v0, #3           (12 30)
        //   0x02: const/16 v1, #4          (13 01 04 00)
        //   0x06: add-int v2, v0, v1       (90 02 00 01)
        //   0x0A: if-eq v2, v0, +3 units   (32 02 03 00) -> 0x10
        //   0x0E: return v2                (0F 02)
        //   0x10: invoke-static {v2}, m@7  (71 10 07 00 02 00)
        //   0x16: return-void              (0E 00)
        const std::vector<uint8_t> dex = {
            0x12, 0x30,
            0x13, 0x01, 0x04, 0x00,
            0x90, 0x02, 0x00, 0x01,
            0x32, 0x02, 0x03, 0x00,
            0x0F, 0x02,
            0x71, 0x10, 0x07, 0x00, 0x02, 0x00,
            0x0E, 0x00,
        };
        const auto d0 = dc::dalvik::decodeDalvik(dex.data(), dex.size());
        CHECK(d0.op == dc::dalvik::Op::Const4 && d0.dst == 0 && d0.imm == 3);
        CHECK(dc::dalvik::formatInsn(d0) == "const/4 v0, #3");
        const dc::Function dfn = dc::dalvik::liftDalvik(dex.data(), dex.size(), 0x100);
        CHECK(dfn.blocks.size() == 3);
        CHECK(!dfn.blocks.empty() && dfn.blocks[0].term.kind == TermKind::CondJump);
        CHECK(dfn.blocks[0].term.target == 0x110);
        CHECK(dfn.blocks[1].term.kind == TermKind::Return);
        CHECK(dfn.blocks[2].stmts.size() == 1 &&
              dfn.blocks[2].stmts[0].kind == StmtKind::Call);
        CHECK(dfn.blocks[2].term.kind == TermKind::Return);

        // Lua 5.4:
        //   0x00: LOADI R0 10
        //   0x04: LOADI R1 20
        //   0x08: ADD R2 R0 R1
        //   0x0C: CALL R2 2 2
        //   0x10: RETURN R2 2 0
        std::vector<uint8_t> lua;
        auto pushU32 = [&](uint32_t w) {
            lua.push_back(static_cast<uint8_t>(w & 0xFFu));
            lua.push_back(static_cast<uint8_t>((w >> 8) & 0xFFu));
            lua.push_back(static_cast<uint8_t>((w >> 16) & 0xFFu));
            lua.push_back(static_cast<uint8_t>((w >> 24) & 0xFFu));
        };
        pushU32(dc::luavm::encodeAsBx(1, 0, 10));      // LOADI R0 10
        pushU32(dc::luavm::encodeAsBx(1, 1, 20));      // LOADI R1 20
        pushU32(dc::luavm::encodeABC(34, 2, 0, 1));    // ADD R2 R0 R1
        pushU32(dc::luavm::encodeABC(68, 2, 2, 2));    // CALL R2 2 2
        pushU32(dc::luavm::encodeABC(70, 2, 2, 0));    // RETURN R2 2 0
        const auto l0 = dc::luavm::decodeLua54(lua.data(), 4);
        CHECK(l0.op == dc::luavm::Op::LoadI && l0.a == 0 && l0.sBx == 10);
        CHECK(dc::luavm::formatInsn(l0) == "LOADI R0 10");
        const dc::Function lfn = dc::luavm::liftLua54(lua.data(), lua.size(), 0x200);
        CHECK(lfn.blocks.size() == 1);
        CHECK(lfn.blocks[0].stmts.size() == 4);
        CHECK(lfn.blocks[0].stmts[3].kind == StmtKind::Call);
        CHECK(lfn.blocks[0].term.kind == TermKind::Return);
        CHECK(lfn.blocks[0].term.retVal &&
              lfn.blocks[0].term.retVal->kind == dc::Expr::Kind::Reg &&
              lfn.blocks[0].term.retVal->reg == dc::luavm::regId(2));
    }

    // ---- Unified VM dispatcher (dc::vm) -------------------------------
    {
        const auto targets = dc::vm::listVmTargets();
        CHECK(targets.size() == 8);
        std::string dis;
        dc::Function fn;

        // Unknown target returns false.
        CHECK(!dc::vm::disassembleVm("unknown", nullptr, 0, 0, dis));
        CHECK(!dc::vm::liftVm("unknown", nullptr, 0, 0, "fn", fn));

        // eBPF exit (0x95 00 00 00 00 00 00 00)
        const std::vector<uint8_t> bpfBytes = {0x95, 0, 0, 0, 0, 0, 0, 0};
        CHECK(dc::vm::disassembleVm("ebpf", bpfBytes.data(), bpfBytes.size(), 0, dis));
        CHECK(dis.find("exit") != std::string::npos);
        CHECK(dc::vm::liftVm("ebpf", bpfBytes.data(), bpfBytes.size(), 0, "bpf_fn", fn));
        CHECK(fn.blocks.size() == 1 && fn.blocks[0].term.kind == TermKind::Return);

        // Wasm i32.const 7; end (41 07 0B)
        const std::vector<uint8_t> wasmBytes = {0x41, 0x07, 0x0B};
        CHECK(dc::vm::disassembleVm("wasm", wasmBytes.data(), wasmBytes.size(), 0, dis));
        CHECK(dis.find("i32.const") != std::string::npos);
        CHECK(dc::vm::liftVm("wasm", wasmBytes.data(), wasmBytes.size(), 0, "wasm_fn", fn));
        CHECK(!fn.blocks.empty());

        // EVM PUSH1 0x2A; STOP (60 2A 00)
        const std::vector<uint8_t> evmBytes = {0x60, 0x2A, 0x00};
        CHECK(dc::vm::disassembleVm("evm", evmBytes.data(), evmBytes.size(), 0, dis));
        CHECK(dis.find("PUSH1") != std::string::npos);
        CHECK(dc::vm::liftVm("evm", evmBytes.data(), evmBytes.size(), 0, "evm_fn", fn));
        CHECK(!fn.blocks.empty());

        // JVM iconst_1; ireturn (04 AC)
        const std::vector<uint8_t> jvmBytes = {0x04, 0xAC};
        CHECK(dc::vm::disassembleVm("jvm", jvmBytes.data(), jvmBytes.size(), 0, dis));
        CHECK(dis.find("iconst_1") != std::string::npos);
        CHECK(dc::vm::liftVm("jvm", jvmBytes.data(), jvmBytes.size(), 0, "jvm_fn", fn));
        CHECK(!fn.blocks.empty() && fn.blocks[0].term.kind == TermKind::Return);

        // Dalvik const/4 v0, #1; return v0 (12 10 0F 00)
        const std::vector<uint8_t> dexBytes = {0x12, 0x10, 0x0F, 0x00};
        CHECK(dc::vm::disassembleVm("dalvik", dexBytes.data(), dexBytes.size(), 0, dis));
        CHECK(dis.find("const/4") != std::string::npos);
        CHECK(dc::vm::liftVm("dalvik", dexBytes.data(), dexBytes.size(), 0, "dex_fn", fn));
        CHECK(!fn.blocks.empty() && fn.blocks[0].term.kind == TermKind::Return);

        // Lua 5.4 LOADI R0 5; RETURN R0 2 0
        std::vector<uint8_t> luaBytes;
        auto pushW = [&](uint32_t w) {
            luaBytes.push_back(static_cast<uint8_t>(w & 0xFFu));
            luaBytes.push_back(static_cast<uint8_t>((w >> 8) & 0xFFu));
            luaBytes.push_back(static_cast<uint8_t>((w >> 16) & 0xFFu));
            luaBytes.push_back(static_cast<uint8_t>((w >> 24) & 0xFFu));
        };
        pushW(dc::luavm::encodeAsBx(1, 0, 5));
        pushW(dc::luavm::encodeABC(70, 0, 2, 0));
        CHECK(dc::vm::disassembleVm("luavm", luaBytes.data(), luaBytes.size(), 0, dis));
        CHECK(dis.find("LOADI") != std::string::npos);
        CHECK(dc::vm::liftVm("luavm", luaBytes.data(), luaBytes.size(), 0, "lua_fn", fn));
        CHECK(!fn.blocks.empty() && fn.blocks[0].term.kind == TermKind::Return);

        // .NET CIL: ldc.i4.1; ret (17 2A)
        const std::vector<uint8_t> cilBytes = {0x17, 0x2A};
        CHECK(dc::vm::disassembleVm("cil", cilBytes.data(), cilBytes.size(), 0, dis));
        CHECK(dis.find("ldc.i4 1") != std::string::npos);
        CHECK(dc::vm::liftVm("cil", cilBytes.data(), cilBytes.size(), 0, "cil_fn", fn));
        CHECK(!fn.blocks.empty() && fn.blocks[0].term.kind == TermKind::Return);

        // CPython .pyc: RETURN_CONST 0 (79 00)
        const std::vector<uint8_t> pycBytes = {0x79, 0x00};
        CHECK(dc::vm::disassembleVm("pyc", pycBytes.data(), pycBytes.size(), 0, dis));
        CHECK(dis.find("RETURN_CONST") != std::string::npos);
        CHECK(dc::vm::liftVm("pyc", pycBytes.data(), pycBytes.size(), 0, "pyc_fn", fn));
        CHECK(!fn.blocks.empty() && fn.blocks[0].term.kind == TermKind::Return);

        // detectVmContainer() magic sniffing + Mach-O fat negative control.
        const std::vector<uint8_t> wasmHdr = {0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00};
        CHECK(dc::vm::detectVmContainer(wasmHdr.data(), wasmHdr.size()) == "wasm");
        const std::vector<uint8_t> dexHdr = {'d', 'e', 'x', '\n', '0', '3', '9', 0x00};
        CHECK(dc::vm::detectVmContainer(dexHdr.data(), dexHdr.size()) == "dalvik");
        const std::vector<uint8_t> jvmHdr = {0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D};  // major 61 (Java 17)
        CHECK(dc::vm::detectVmContainer(jvmHdr.data(), jvmHdr.size()) == "jvm");
        const std::vector<uint8_t> machoFat = {0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x02};  // nfat_arch=2
        CHECK(dc::vm::detectVmContainer(machoFat.data(), machoFat.size()).empty());
        const std::vector<uint8_t> pyc311 = {0xA7, 0x0D, 0x0D, 0x0A};
        const std::vector<uint8_t> pyc312 = {0xCB, 0x0D, 0x0D, 0x0A};
        const std::vector<uint8_t> pyc313 = {0xF3, 0x0D, 0x0D, 0x0A};
        CHECK(dc::vm::detectVmContainer(pyc311.data(), pyc311.size()) == "pyc");
        CHECK(dc::vm::detectVmContainer(pyc312.data(), pyc312.size()) == "pyc");
        CHECK(dc::vm::detectVmContainer(pyc313.data(), pyc313.size()) == "pyc");
        std::vector<uint8_t> elfBpf(24, 0);
        elfBpf[0] = 0x7F; elfBpf[1] = 'E'; elfBpf[2] = 'L'; elfBpf[3] = 'F';
        elfBpf[5] = 1; elfBpf[18] = 247; elfBpf[19] = 0;  // ELFDATA2LSB, EM_BPF=247
        CHECK(dc::vm::detectVmContainer(elfBpf.data(), elfBpf.size()) == "ebpf");
        const std::vector<uint8_t> unknownHdr = {0xDE, 0xAD, 0xBE, 0xEF};
        CHECK(dc::vm::detectVmContainer(unknownHdr.data(), unknownHdr.size()).empty());
    }

    // ---- Bounded IA-32 emulator (dc::x86::emulateX86_32) --------------
    {
        // mov eax, 10; add eax, 32; ret
        const std::vector<uint8_t> code = {
            0xB8, 0x0A, 0x00, 0x00, 0x00,  // mov eax, 10
            0x83, 0xC0, 0x20,              // add eax, 32
            0xC3,                          // ret
        };
        std::vector<uint8_t> mem(256, 0);
        dc::x86::EmuState32 st;
        st.eip = 0x1000;
        st.gprs[4] = 0x10F0;  // esp (return address slot holds 0 -> halt)
        CHECK(dc::x86::emulateX86_32(code.data(), code.size(), 0x1000, st, mem));
        CHECK(st.halted);
        CHECK(st.gprs[0] == 42);
        CHECK(st.steps == 3);

        // push eax; pop ebx; cmp ebx, 7; je +5; mov eax, 99; ret
        const std::vector<uint8_t> branchCode = {
            0x50,                          // push eax
            0x5B,                          // pop ebx
            0x83, 0xFB, 0x07,              // cmp ebx, 7
            0x74, 0x05,                    // je skip (past mov eax, 99)
            0xB8, 0x63, 0x00, 0x00, 0x00,  // mov eax, 99
            0xC3,                          // ret
        };
        std::vector<uint8_t> mem2(256, 0);
        dc::x86::EmuState32 st2;
        st2.eip = 0x2000;
        st2.gprs[0] = 7;      // eax
        st2.gprs[4] = 0x20F0; // esp
        CHECK(dc::x86::emulateX86_32(branchCode.data(), branchCode.size(), 0x2000, st2, mem2));
        CHECK(st2.halted);
        CHECK(st2.gprs[0] == 7);   // mov eax, 99 skipped
        CHECK(st2.gprs[3] == 7);   // ebx popped from push eax

        // Bounds-checked stack fault returns false.
        std::vector<uint8_t> tinyMem(4, 0);
        dc::x86::EmuState32 bad;
        bad.eip = 0x1000;
        bad.gprs[4] = 0x1000;  // push decrements below baseAddr
        const std::vector<uint8_t> pushOnly = {0x50};
        CHECK(!dc::x86::emulateX86_32(pushOnly.data(), pushOnly.size(), 0x1000, bad, tinyMem));
    }

    // ---- VM container section extractors (dc::vm::extractVmCode) ------
    {
        // Minimal valid .wasm with Code section (id=10), 1 function, 0 locals,
        // body = i32.const 42; end (41 2A 0B).
        const std::vector<uint8_t> wasmMod = {
            0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00,  // header
            10, 6,                                        // Code section, size 6
            1,                                            // 1 function body
            4,                                            // body size = 4
            0,                                            // 0 local groups
            0x41, 0x2A, 0x0B,                             // i32.const 42; end
        };
        const auto wex = dc::vm::extractVmCode("wasm", wasmMod.data(), wasmMod.size());
        CHECK(wex.extracted);
        CHECK(wex.label == "wasm.code[0]");
        CHECK(wex.bytes.size() == 3 &&
              wex.bytes[0] == 0x41 && wex.bytes[1] == 0x2A && wex.bytes[2] == 0x0B);
        CHECK(wex.baseOffset == 13);

        // Minimal ELF64 LE EM_BPF object with SHN_UNDEF + .text + .shstrtab.
        const char shstr[] = "\0.text\0.shstrtab\0";
        const size_t codeOff = 64;
        const std::vector<uint8_t> bpfCode = {
            0xB7, 0x00, 0x00, 0x00, 0x2A, 0x00, 0x00, 0x00,  // mov64 r0, 42
            0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // exit
        };
        const size_t shstrOff = codeOff + bpfCode.size();
        const size_t shoff = shstrOff + sizeof(shstr);
        std::vector<uint8_t> elf(shoff + 3 * 64, 0);
        auto put16 = [&](size_t o, uint16_t v) {
            elf[o] = static_cast<uint8_t>(v & 0xFFu);
            elf[o + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        };
        auto put32 = [&](size_t o, uint32_t v) {
            for (size_t i = 0; i < 4; ++i)
                elf[o + i] = static_cast<uint8_t>((v >> (8u * i)) & 0xFFu);
        };
        auto put64 = [&](size_t o, uint64_t v) {
            for (size_t i = 0; i < 8; ++i)
                elf[o + i] = static_cast<uint8_t>((v >> (8u * i)) & 0xFFu);
        };
        elf[0] = 0x7F; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
        elf[4] = 2; elf[5] = 1;  // ELF64 LE
        put16(18, 247);          // EM_BPF
        put64(40, shoff);        // e_shoff
        put16(58, 64);           // e_shentsize
        put16(60, 3);            // e_shnum
        put16(62, 2);            // e_shstrndx
        std::memcpy(elf.data() + codeOff, bpfCode.data(), bpfCode.size());
        std::memcpy(elf.data() + shstrOff, shstr, sizeof(shstr));
        // Section 1: .text (SHT_PROGBITS, SHF_EXECINSTR | SHF_ALLOC)
        put32(shoff + 64 + 0, 1);           // sh_name = ".text"
        put32(shoff + 64 + 4, 1);           // sh_type = SHT_PROGBITS
        put64(shoff + 64 + 8, 6);           // sh_flags = SHF_ALLOC | SHF_EXECINSTR
        put64(shoff + 64 + 24, codeOff);    // sh_offset
        put64(shoff + 64 + 32, bpfCode.size());
        // Section 2: .shstrtab (SHT_STRTAB)
        put32(shoff + 128 + 0, 7);          // sh_name = ".shstrtab"
        put32(shoff + 128 + 4, 3);          // sh_type = SHT_STRTAB
        put64(shoff + 128 + 24, shstrOff);
        put64(shoff + 128 + 32, sizeof(shstr));

        const auto bex = dc::vm::extractVmCode("ebpf", elf.data(), elf.size());
        CHECK(bex.extracted);
        CHECK(bex.label == ".text");
        CHECK(bex.baseOffset == codeOff);
        CHECK(bex.bytes == bpfCode);

        // Raw buffer fallback returns extracted == false.
        const auto raw = dc::vm::extractVmCode("ebpf", bpfCode.data(), bpfCode.size());
        CHECK(!raw.extracted);

        // Minimal valid Java .class (Java 17, CP[1] = "Code", 1 method with Code attr).
        const std::vector<uint8_t> jvmClass = {
            0xCA, 0xFE, 0xBA, 0xBE,  // magic
            0x00, 0x00,              // minor = 0
            0x00, 0x3D,              // major = 61 (Java 17)
            0x00, 0x02,              // cp_count = 2 (slot 1)
            0x01, 0x00, 0x04, 'C', 'o', 'd', 'e',  // CP[1] Utf8 "Code"
            0x00, 0x01,              // access_flags
            0x00, 0x00,              // this_class
            0x00, 0x00,              // super_class
            0x00, 0x00,              // interfaces_count = 0
            0x00, 0x00,              // fields_count = 0
            0x00, 0x01,              // methods_count = 1
            0x00, 0x01,              // method access_flags
            0x00, 0x01,              // method name_index
            0x00, 0x01,              // method desc_index
            0x00, 0x01,              // method attributes_count = 1
            0x00, 0x01,              // attr_name_index = 1 ("Code")
            0x00, 0x00, 0x00, 0x0E,  // attr_length = 14 (2+2+4+2+2+2)
            0x00, 0x01,              // max_stack = 1
            0x00, 0x01,              // max_locals = 1
            0x00, 0x00, 0x00, 0x02,  // code_length = 2
            0x04, 0xAC,              // iconst_1; ireturn
            0x00, 0x00,              // exception_table_length = 0
            0x00, 0x00,              // code attributes_count = 0
        };
        const auto jex = dc::vm::extractVmCode("jvm", jvmClass.data(), jvmClass.size());
        CHECK(jex.extracted);
        CHECK(jex.label == "jvm.method[0].Code");
        CHECK(jex.bytes.size() == 2 && jex.bytes[0] == 0x04 && jex.bytes[1] == 0xAC);

        // Minimal synthetic DEX with 1 class_def -> class_data -> code_item.
        std::vector<uint8_t> dex(176, 0);
        auto putDexU32 = [&](size_t o, uint32_t v) {
            for (size_t i = 0; i < 4; ++i)
                dex[o + i] = static_cast<uint8_t>((v >> (8u * i)) & 0xFFu);
        };
        dex[0] = 'd'; dex[1] = 'e'; dex[2] = 'x'; dex[3] = '\n';
        dex[4] = '0'; dex[5] = '3'; dex[6] = '9'; dex[7] = 0;
        putDexU32(96, 1);    // class_defs_size = 1
        putDexU32(100, 112); // class_defs_off = 112
        putDexU32(112 + 24, 144); // class_data_off = 144
        // class_data_item at 144: 0 static, 0 instance, 1 direct, 0 virtual
        dex[144] = 0; dex[145] = 0; dex[146] = 1; dex[147] = 0;
        // method: diff=0, access=1, code_off=152
        dex[148] = 0; dex[149] = 1; dex[150] = 0x98; dex[151] = 0x01; // ULEB128(152) = 0x98, 0x01
        // code_item at 152: insns_size = 2 units (4 bytes) at 168
        putDexU32(152 + 12, 2);
        dex[168] = 0x12; dex[169] = 0x10; // const/4 v0, #1
        dex[170] = 0x0F; dex[171] = 0x00; // return v0
        const auto dexEx = dc::vm::extractVmCode("dalvik", dex.data(), dex.size());
        CHECK(dexEx.extracted);
        CHECK(dexEx.label == "dex.code[0]");
        CHECK(dexEx.baseOffset == 168);
        CHECK(dexEx.bytes.size() == 4 &&
              dexEx.bytes[0] == 0x12 && dexEx.bytes[2] == 0x0F);

        // Minimal synthetic CPython 3.12 .pyc with marshaled TYPE_CODE + co_code.
        std::vector<uint8_t> pyc(16, 0);
        pyc[0] = 0xCB; pyc[1] = 0x0D; pyc[2] = 0x0D; pyc[3] = 0x0A;
        pyc.push_back(static_cast<uint8_t>('c' | 0x80));  // TYPE_CODE | FLAG_REF
        pyc.resize(16 + 1 + 20, 0);                        // 5 x u32 header fields
        pyc.push_back('s');                                // TYPE_STRING (co_code)
        pyc.push_back(2); pyc.push_back(0); pyc.push_back(0); pyc.push_back(0); // len = 2
        pyc.push_back(0x79); pyc.push_back(0x00);          // RETURN_CONST 0
        const auto pycEx = dc::vm::extractVmCode("pyc", pyc.data(), pyc.size());
        CHECK(pycEx.extracted);
        CHECK(pycEx.label == "pyc.co_code[0]");
        CHECK(pycEx.bytes.size() == 2 && pycEx.bytes[0] == 0x79 && pycEx.bytes[1] == 0x00);

        // Malformed .pyc falls back cleanly (extracted == false).
        const std::vector<uint8_t> badPyc = {0xCB, 0x0D, 0x0D, 0x0A};
        CHECK(!dc::vm::extractVmCode("pyc", badPyc.data(), badPyc.size()).extracted);
    }

    if (failures == 0) {
        std::puts("dc_x86_tests: all checks passed");
        return 0;
    }
    std::fprintf(stderr, "dc_x86_tests: %d check(s) failed\n", failures);
    return 1;
}
