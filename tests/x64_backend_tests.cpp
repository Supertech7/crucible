// x86-64 IArchBackend tests (Phase 2, x86-64 slice): decode/format
// round-trips on hand-encoded bytes, lift smoke over the supported
// subset, unsupported-encoding rejection, and the backendFor()
// self-registration. Built as its own executable (dc_x86_tests) like
// dc_arch_tests so it does not disturb the shared dc_tests harness.

#include "dc/arch_backend.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int failures = 0;

#define CHECK(condition)                                                          \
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

    // Registry: the dc_x86 TU self-registers, so backendFor resolves.
    CHECK(dc::backendFor(dc::ArchId::X64) == &be);
    CHECK(dc::backendFor(dc::ArchId::X86) == nullptr);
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
        // ret (C3) and ret imm16 (C2 08 00)
        DecodedInsn r = dec(be, {0xC3}, 0x5000);
        CHECK(be.liftDecoded(r).term.kind == TermKind::Return);
        DecodedInsn r2 = dec(be, {0xC2, 0x08, 0x00}, 0x5001);
        const LiftedInsn l2 = be.liftDecoded(r2);
        CHECK(l2.term.kind == TermKind::Return);
        CHECK(l2.stmts.size() == 1);  // rsp += 8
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

    // ---- unsupported / invalid ---------------------------------------
    {
        // movaps xmm0, xmm1 (SSE) -> opaque marker + Fall.
        DecodedInsn d = dec(be, {0x0F, 0x28, 0xC1}, 0xD000);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(hasUnsupportedMarker(l));
        CHECK(l.term.kind == TermKind::Fall);
        // syscall -> unsupported (no syscall-number model yet).
        DecodedInsn sc = dec(be, {0x0F, 0x05}, 0xD003);
        CHECK(hasUnsupportedMarker(be.liftDecoded(sc)));
        // mul rax (F7 /4) -> unsupported.
        DecodedInsn mu = dec(be, {0x48, 0xF7, 0xE0}, 0xD005);
        CHECK(hasUnsupportedMarker(be.liftDecoded(mu)));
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

    if (failures == 0) {
        std::puts("dc_x86_tests: all checks passed");
        return 0;
    }
    std::fprintf(stderr, "dc_x86_tests: %d check(s) failed\n", failures);
    return 1;
}
