// IArchBackend unit tests (BUILD_PLAN Phase 2, WS1): verifies the RV32
// adapter round-trips through the existing decoder/assembler and that the
// registry answers correctly for implemented vs. not-yet-implemented
// architectures. Built as its own executable (dc_arch_tests) so it does
// not disturb the shared dc_tests harness.

#include "dc/arch_backend.hpp"
#include "dc/cil.hpp"
#include "dc/ebpf.hpp"
#include "dc/evm.hpp"
#include "dc/jvm.hpp"
#include "dc/pyc.hpp"
#include "dc/riscv_asm.hpp"
#include "dc/wasm.hpp"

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
using dc::ArchId;
using dc::DecodedInsn;
using dc::Insn;
using dc::InsnId;

// Assembles `text` at `pc`, feeds the bytes to both backend->decode and
// decodeInsn, and checks the two decoded forms agree field-for-field.
void checkRoundTrip(const dc::IArchBackend& be, const char* text, Addr pc) {
    auto bytes = dc::assembleInsn(text, pc);
    CHECK(bytes.ok);
    if (!bytes.ok) return;

    auto viaBackend = be.decode(std::span<const uint8_t>(*bytes), pc);
    CHECK(viaBackend.ok);
    if (!viaBackend.ok) {
        std::fprintf(stderr, "  decode of '%s' failed: %s\n", text, viaBackend.error.c_str());
        return;
    }

    // Reference decode: same word the cfg.cpp loop would build.
    uint32_t word = 0;
    const size_t n = bytes->size() < 4 ? bytes->size() : 4;
    for (size_t i = 0; i < n; ++i) word |= static_cast<uint32_t>((*bytes)[i]) << (8 * i);
    Insn ref;
    CHECK(dc::decodeInsn(pc, word, ref).ok);

    const Insn& got = viaBackend->insn;
    CHECK(got.pc == ref.pc);
    CHECK(got.id == ref.id);
    CHECK(got.rd == ref.rd);
    CHECK(got.rs1 == ref.rs1);
    CHECK(got.rs2 == ref.rs2);
    CHECK(got.funct3 == ref.funct3);
    CHECK(got.funct7 == ref.funct7);
    CHECK(got.imm == ref.imm);
    CHECK(got.length == ref.length);
    CHECK(viaBackend->bytes.size() == bytes->size());
    CHECK(viaBackend->bytes == *bytes);

    // formatInsn must produce non-empty text and agree with disasmText.
    const std::string fmt = be.formatInsn(got);
    CHECK(!fmt.empty());
    CHECK(fmt == dc::disasmText(got));

    // lift() must bridge to liftInsn without crashing (terminator kind
    // varies: Fall for ALU ops, CondJump/Jump/TailCall for control flow).
    const dc::LiftedInsn lifted = be.lift(got);
    (void)lifted;
}

}  // namespace

int main() {
    const dc::IArchBackend& be = dc::rv32Backend();

    // Identity / descriptor.
    CHECK(be.archId() == ArchId::RV32);
    CHECK(be.archInfo().id == ArchId::RV32);
    CHECK(be.archInfo().addrBits == 32);
    CHECK(be.archInfo().name == "rv32");
    CHECK(be.registerFile().size() == 64);   // 32 int + 32 FP
    CHECK(be.callingConventions().intArgRegs.size() == 8);
    CHECK(be.callingConventions().retReg == dc::rv::A0);
    CHECK(be.callingConventions().isCallerSaved(dc::rv::RA));
    CHECK(be.callingConventions().isCalleeSaved(dc::rv::S0));
    CHECK(be.stepBackend() == nullptr);      // hook lands in Phase 5

    // Registry.
    CHECK(dc::backendFor(ArchId::RV32) == &be);
    CHECK(dc::backendFor(ArchId::RV64) == &dc::rv64Backend());
    CHECK(dc::backendFor(ArchId::X86) == nullptr);
    CHECK(dc::backendFor(ArchId::X64) == nullptr);
    CHECK(dc::backendFor(ArchId::ARM) == nullptr);
    CHECK(dc::backendFor(ArchId::AARCH64) == nullptr);
    CHECK(dc::backendFor(ArchId::SLEIGH) == nullptr);

    // Decode round-trips: 4-byte base forms and 2-byte compressed forms.
    checkRoundTrip(be, "add a0, a1, a2", 0x1000);
    checkRoundTrip(be, "lw a0, 4(sp)", 0x1004);
    checkRoundTrip(be, "addi sp, sp, -16", 0x1008);
    checkRoundTrip(be, "beq a0, a1, 0x1010", 0x100c);
    checkRoundTrip(be, "jal ra, 0x2000", 0x1010);
    checkRoundTrip(be, "mul a0, a1, a2", 0x1014);
    checkRoundTrip(be, "c.nop", 0x1018);
    checkRoundTrip(be, "c.addi a0, 1", 0x101a);
    checkRoundTrip(be, "c.li a1, -1", 0x101c);

    // Hand-encoded sanity: c.nop is halfword 0x0001 -> length 2.
    {
        const uint8_t buf[2] = {0x01, 0x00};
        auto d = be.decode(buf, 0x3000);
        CHECK(d.ok);
        if (d.ok) {
            CHECK(d->insn.length == 2);
            CHECK(d->insn.id == InsnId::Addi);
            CHECK(d->bytes.size() == 2);
        }
    }

    // Error paths: short buffer, reserved encoding, bad asm text.
    {
        const uint8_t one[1] = {0x13};
        CHECK(!be.decode(one, 0x4000).ok);
        // 32-bit insn marker (low bits 11) with only 2 bytes present.
        const uint8_t two[2] = {0x37, 0x00};  // lui a0, ... -> needs 4 bytes
        CHECK(!be.decode(two, 0x4002).ok);
        // Reserved compressed encoding: quadrant 0, funct3 = 1 (c.fld space
        // on RV32) -> expandRvc rejects it.
        const uint8_t rvcBad[2] = {0x00, 0x20};
        CHECK(!be.decode(rvcBad, 0x4004).ok);
    }

    // Assemble: backend->assemble must round-trip through backend->decode.
    CHECK(be.canAssemble());
    {
        auto enc = be.assemble("add a0, a1, a2", 0x5000);
        CHECK(enc.ok);
        if (enc.ok) {
            auto d = be.decode(*enc, 0x5000);
            CHECK(d.ok);
            if (d.ok) {
                CHECK(d->insn.id == InsnId::Add);
                CHECK(d->insn.rd == dc::rv::A0);
                CHECK(d->insn.rs1 == dc::rv::A1);
                CHECK(d->insn.rs2 == dc::rv::A2);
            }
        }
        // Multi-line block support (assembleBlock semantics).
        auto blk = be.assemble("addi a0, zero, 1\naddi a1, zero, 2", 0x6000);
        CHECK(blk.ok);
        if (blk.ok) CHECK(blk->size() == 8);
        // Unsupported mnemonic -> clean error, not a crash.
        CHECK(!be.assemble("definitely_not_an_insn", 0x7000).ok);
    }

    // ---------------- RV64 backend ----------------
    const dc::IArchBackend& be64 = dc::rv64Backend();
    CHECK(be64.archId() == ArchId::RV64);
    CHECK(be64.archInfo().id == ArchId::RV64);
    CHECK(be64.archInfo().addrBits == 64);
    CHECK(be64.archInfo().name == "rv64");
    CHECK(be64.registerFile().size() == 64);
    CHECK(be64.callingConventions().intArgRegs.size() == 8);
    CHECK(be64.callingConventions().retReg == dc::rv::A0);
    CHECK(be64.canAssemble());   // RV64 assembler landed (rv64_asm.cpp)

    // Helper: decode a little-endian instruction image and check the
    // decoded fields. rs2/rd are only meaningful for the register-register
    // forms; pass the actual extracted values (immediate bits alias the
    // unused register fields on I/S-type encodings).
    const auto dec64 = [&](const char* what, const uint8_t* bytes, size_t n,
                           Addr pc, dc::InsnId wantId, uint32_t wantRd,
                           uint32_t wantRs1, uint32_t wantRs2, int32_t wantImm,
                           uint32_t wantLen) {
        auto d = be64.decode(std::span<const uint8_t>(bytes, n), pc);
        if (!d.ok) {
            std::fprintf(stderr, "  RV64 decode of %s failed: %s\n", what,
                         d.error.c_str());
            ++failures;
            return;
        }
        const dc::Insn& i = d->insn;
        CHECK(i.id == wantId);
        CHECK(i.rd == wantRd);
        CHECK(i.rs1 == wantRs1);
        CHECK(i.rs2 == wantRs2);
        CHECK(i.imm == wantImm);
        CHECK(i.length == wantLen);
        CHECK(d->bytes.size() == wantLen);
        CHECK(!be64.formatInsn(i).empty());
        // Lift smoke: ALU/memory ops produce statements and fall through.
        const dc::LiftedInsn l = be64.lift(i);
        CHECK(l.term.kind == dc::TermKind::Fall);
    };

    // 32-bit encodings (hand-assembled; the RV64 backend has no assembler).
    {
        // ld a0, 8(a1): op=0x03 f3=3 (rs2 field aliases imm[4:0] = 8)
        const uint8_t b[4] = {0x03, 0xb5, 0x85, 0x00};
        dec64("ld", b, 4, 0x8000, InsnId::Ld, dc::rv::A0, dc::rv::A1, 8, 8, 4);
        auto d = be64.decode(b, 0x8000);
        CHECK(d.ok);
        if (d.ok) CHECK(be64.formatInsn(d->insn) == "ld a0, 8(a1)");
    }
    {
        // sd a0, 16(a1): op=0x23 f3=3, immS=16 (rd field aliases imm[4:0])
        const uint8_t b[4] = {0x23, 0xb8, 0xa5, 0x00};
        dec64("sd", b, 4, 0x8004, InsnId::Sd, 16, dc::rv::A1, dc::rv::A0,
              16, 4);
        auto d = be64.decode(b, 0x8004);
        CHECK(d.ok);
        if (d.ok) CHECK(be64.formatInsn(d->insn) == "sd a0, 16(a1)");
    }
    {
        // lwu a0, 4(a1): op=0x03 f3=6 (rs2 field aliases imm[4:0] = 4)
        const uint8_t b[4] = {0x03, 0xe5, 0x45, 0x00};
        dec64("lwu", b, 4, 0x8008, InsnId::Lwu, dc::rv::A0, dc::rv::A1, 4,
              4, 4);
    }
    {
        // addw a0, a1, a2: op=0x3b f7=0 f3=0
        const uint8_t b[4] = {0x3b, 0x85, 0xc5, 0x00};
        dec64("addw", b, 4, 0x800c, InsnId::Addw, dc::rv::A0, dc::rv::A1,
              dc::rv::A2, 0, 4);
        auto d = be64.decode(b, 0x800c);
        CHECK(d.ok);
        if (d.ok) CHECK(be64.formatInsn(d->insn) == "addw a0, a1, a2");
    }
    {
        // subw a0, a1, a2: op=0x3b f7=0x20 f3=0
        const uint8_t b[4] = {0x3b, 0x85, 0xc5, 0x40};
        dec64("subw", b, 4, 0x8010, InsnId::Subw, dc::rv::A0, dc::rv::A1,
              dc::rv::A2, 0, 4);
    }
    {
        // mulw a0, a1, a2: op=0x3b f7=0x01 f3=0
        const uint8_t b[4] = {0x3b, 0x85, 0xc5, 0x02};
        dec64("mulw", b, 4, 0x8014, InsnId::Mulw, dc::rv::A0, dc::rv::A1,
              dc::rv::A2, 0, 4);
    }
    {
        // div a0, a1, a2 (64-bit M): op=0x33 f7=0x01 f3=4
        const uint8_t b[4] = {0x33, 0xc5, 0xc5, 0x02};
        dec64("div", b, 4, 0x8018, InsnId::Div, dc::rv::A0, dc::rv::A1,
              dc::rv::A2, 0, 4);
    }
    {
        // addiw a0, a1, -1: op=0x1b f3=0 immI=-1 (rs2 field aliases
        // imm[4:0] = 0x1f = 31)
        const uint8_t b[4] = {0x1b, 0x85, 0xf5, 0xff};
        dec64("addiw", b, 4, 0x801c, InsnId::Addiw, dc::rv::A0, dc::rv::A1,
              31, -1, 4);
    }
    {
        // slliw a5, s0, 1: OP-IMM-32 f3=1 funct7=0, 5-bit shamt.
        const uint8_t b[4] = {0x9b, 0x17, 0x14, 0x00};
        dec64("slliw", b, 4, 0x8020, InsnId::Slliw, dc::rv::A5, dc::rv::S0,
              1, 1, 4);
        auto d = be64.decode(b, 0x8020);
        CHECK(d.ok);
        if (d.ok) CHECK(be64.formatInsn(d->insn) == "slliw a5, s0, 1");
    }
    {
        // srliw a5, s0, 1 / sraiw a0, a1, 5 share f3=5 and differ in funct7.
        const uint8_t b[4] = {0x9b, 0x57, 0x14, 0x00};
        dec64("srliw", b, 4, 0x8024, InsnId::Srliw, dc::rv::A5, dc::rv::S0,
              1, 1, 4);
    }
    {
        const uint8_t b[4] = {0x1b, 0xd5, 0x55, 0x40};
        dec64("sraiw", b, 4, 0x8028, InsnId::Sraiw, dc::rv::A0, dc::rv::A1,
              5, 5, 4);
    }
    {
        // slli a0, a1, 40: op=0x13 f3=1 funct6=0 shamt=40 (6-bit shamt;
        // rs2 field aliases shamt[4:0] = 8)
        const uint8_t b[4] = {0x13, 0x95, 0x85, 0x02};
        dec64("slli", b, 4, 0x8020, InsnId::Slli, dc::rv::A0, dc::rv::A1,
              8, 40, 4);
        auto d = be64.decode(b, 0x8020);
        CHECK(d.ok);
        if (d.ok) CHECK(be64.formatInsn(d->insn) == "slli a0, a1, 40");
    }
    {
        // jal a0, +8: op=0x6f rd=a0 immJ=8 — control flow, not Fall.
        const uint8_t b[4] = {0x6f, 0x05, 0x80, 0x00};
        auto d = be64.decode(b, 0x8024);
        CHECK(d.ok);
        if (d.ok) {
            CHECK(d->insn.id == InsnId::Jal);
            CHECK(d->insn.rd == dc::rv::A0);
            CHECK(d->insn.imm == 8);
            CHECK(d->insn.length == 4);
            const dc::LiftedInsn l = be64.lift(d->insn);
            CHECK(l.term.kind == dc::TermKind::Jump);
        }
    }

    // RVV opaque fallback: vector-configuration and vector-memory encodings
    // decode successfully so scalar control flow survives, while their
    // unmodeled vector semantics remain explicit opaque side effects.
    {
        // vsetvli a4, a2, e8, m1, ta, ma = 0x0c067757.
        const uint8_t b[4] = {0x57, 0x77, 0x06, 0x0c};
        auto d = be64.decode(b, 0x8030);
        CHECK(d.ok);
        if (d.ok) {
            CHECK(d->insn.id == InsnId::Vector);
            CHECK(d->insn.rd == dc::rv::A4);
            CHECK(d->insn.rs1 == dc::rv::A2);
            CHECK(d->insn.funct3 == 7);
            const dc::LiftedInsn l = be64.lift(d->insn);
            CHECK(l.term.kind == dc::TermKind::Fall);
            bool sawMarker = false;
            bool sawOpaqueA4 = false;
            for (const dc::Stmt& s : l.stmts) {
                if (s.kind == dc::StmtKind::Syscall &&
                    s.syscallNum == dc::kScVector) sawMarker = true;
                if (s.kind == dc::StmtKind::Assign && s.dst == dc::rv::A4 &&
                    s.value && s.value->kind == dc::Expr::Kind::Opaque)
                    sawOpaqueA4 = true;
            }
            CHECK(sawMarker);
            CHECK(sawOpaqueA4);
        }
    }
    {
        // vse8.v v1, (a5) = 0x020780a7 (STORE-FP space, vector width 0).
        const uint8_t b[4] = {0xa7, 0x80, 0x07, 0x02};
        auto d = be64.decode(b, 0x8034);
        CHECK(d.ok);
        if (d.ok) {
            CHECK(d->insn.id == InsnId::Vector);
            CHECK(d->insn.rs1 == dc::rv::A5);
            CHECK(d->insn.funct3 == 0);
            const dc::LiftedInsn l = be64.lift(d->insn);
            CHECK(l.stmts.size() == 1);
            CHECK(!l.stmts.empty() &&
                  l.stmts[0].kind == dc::StmtKind::Syscall &&
                  l.stmts[0].syscallNum == dc::kScVector);
        }
    }

    // Compressed RV64C forms (2-byte): hand-encoded halfwords, LE bytes.
    {
        // c.ld a0, 16(a1) = 0x6988 -> expands to ld a0, 16(a1)
        // (rs2 field aliases imm[4:0] = 16)
        const uint8_t b[2] = {0x88, 0x69};
        dec64("c.ld", b, 2, 0x8030, InsnId::Ld, dc::rv::A0, dc::rv::A1, 16,
              16, 2);
        auto d = be64.decode(b, 0x8030);
        CHECK(d.ok);
        if (d.ok) CHECK(be64.formatInsn(d->insn) == "ld a0, 16(a1)");
    }
    {
        // c.sd a0, 16(a1) = 0xe988 -> expands to sd a0, 16(a1)
        const uint8_t b[2] = {0x88, 0xe9};
        dec64("c.sd", b, 2, 0x8032, InsnId::Sd, 16, dc::rv::A1, dc::rv::A0,
              16, 2);
    }
    {
        // c.addiw a0, 1 = 0x2505 -> addiw a0, a0, 1
        // (rs2 field aliases imm[4:0] = 1)
        const uint8_t b[2] = {0x05, 0x25};
        dec64("c.addiw", b, 2, 0x8034, InsnId::Addiw, dc::rv::A0, dc::rv::A0,
              1, 1, 2);
        auto d = be64.decode(b, 0x8034);
        CHECK(d.ok);
        if (d.ok) CHECK(be64.formatInsn(d->insn) == "addiw a0, a0, 1");
    }
    {
        // c.addw a0, a0, a1 = 0x9d2d -> addw a0, a0, a1
        const uint8_t b[2] = {0x2d, 0x9d};
        dec64("c.addw", b, 2, 0x8036, InsnId::Addw, dc::rv::A0, dc::rv::A0,
              dc::rv::A1, 0, 2);
        auto d = be64.decode(b, 0x8036);
        CHECK(d.ok);
        if (d.ok) CHECK(be64.formatInsn(d->insn) == "addw a0, a0, a1");
    }

    // Scalar F/D forms decode and lift; narrower/quad FP forms remain rejected.
    {
        // fld f10, 0(a1): op=0x07 f3=3
        const uint8_t b[4] = {0x07, 0xb5, 0x05, 0x00};
        auto dfld = be64.decode(b, 0x8040);
        CHECK(dfld.ok);
        if (dfld.ok) CHECK(dfld->insn.id == InsnId::Fld);
        // fsd f10, 0(a1): op=0x27 f3=3
        const uint8_t b2[4] = {0x27, 0xb0, 0xa5, 0x00};
        auto dfsd = be64.decode(b2, 0x8044);
        CHECK(dfsd.ok);
        if (dfsd.ok) CHECK(dfsd->insn.id == InsnId::Fsd);
        // fadd.s f10, f10, f12: op=0x53 f7=0 f3=0
        const uint8_t b3[4] = {0x53, 0x05, 0xc5, 0x00};
        auto dfadd = be64.decode(b3, 0x8048);
        CHECK(dfadd.ok);
        if (dfadd.ok) {
            CHECK(dfadd->insn.id == InsnId::FpArith);
            const dc::LiftedInsn l = be64.lift(dfadd->insn);
            CHECK(!l.stmts.empty());
        }
        // Zfa fli.d materializes the exact double constant selected by rs1;
        // index 22 is 3.0. fmv.d.x is the RV64 integer-bit-container move.
        const uint8_t flid[4] = {0x53, 0x05, 0x1b, 0xf2};
        auto dfli = be64.decode(flid, 0x8049);
        CHECK(dfli.ok);
        if (dfli.ok) {
            CHECK(dfli->insn.id == InsnId::FpArith);
            const dc::LiftedInsn l = be64.lift(dfli->insn);
            CHECK(l.stmts.size() == 1);
            if (!l.stmts.empty()) {
                CHECK(l.stmts[0].dst == dc::rv::fpRegAt(10));
                CHECK(l.stmts[0].value &&
                      l.stmts[0].value->kind == dc::Expr::Kind::FImm);
                if (l.stmts[0].value &&
                    l.stmts[0].value->kind == dc::Expr::Kind::FImm)
                    CHECK(l.stmts[0].value->imm == 0x4008000000000000ll);
            }
        }
        const uint8_t fmvdx[4] = {0x53, 0x87, 0x05, 0xf2};
        auto dfmv = be64.decode(fmvdx, 0x804a);
        CHECK(dfmv.ok);
        if (dfmv.ok) {
            const dc::LiftedInsn l = be64.lift(dfmv->insn);
            CHECK(!l.stmts.empty());
            if (!l.stmts.empty())
                CHECK(l.stmts[0].value &&
                      l.stmts[0].value->kind == dc::Expr::Kind::Un &&
                      l.stmts[0].value->unOp == dc::UnOp::FMvDX);
        }
        // flh/fsh and flq widths are outside the implemented F/D subset.
        const uint8_t flh[4] = {0x07, 0x95, 0x05, 0x00};
        CHECK(!be64.decode(flh, 0x8040).ok);
        const uint8_t fsh[4] = {0x27, 0x95, 0x05, 0x00};
        CHECK(!be64.decode(fsh, 0x8044).ok);
        const uint8_t flq[4] = {0x07, 0xc5, 0x05, 0x00};
        CHECK(!be64.decode(flq, 0x8048).ok);
        // amoadd.d a0, a1, a2: valid RV64A .d atomics decode as real
        // Atomic instructions (funct3 == 3 selects the width-8 cell).
        const uint8_t b4[4] = {0x2f, 0xb5, 0xc5, 0x00};
        auto d4 = be64.decode(b4, 0x804c);
        CHECK(d4.ok);
        if (d4.ok) {
            CHECK(d4->insn.id == InsnId::Atomic);
            CHECK(d4->insn.funct3 == 3);
            // Lift shape: a width-8 non-sign-extending load result
            // assignment followed by a width-8 atomic store.
            const dc::LiftedInsn l = be64.lift(d4->insn);
            bool sawLoad8 = false, sawStore8 = false;
            for (const dc::Stmt& s : l.stmts) {
                if (s.kind == dc::StmtKind::Assign && s.value &&
                    s.value->kind == dc::Expr::Kind::Load &&
                    s.value->width == 8 && !s.value->signExt)
                    sawLoad8 = true;
                if (s.kind == dc::StmtKind::Store && s.atomic &&
                    s.width == 8 && s.atomicOp == dc::AtomicOp::Add)
                    sawStore8 = true;
            }
            CHECK(sawLoad8);
            CHECK(sawStore8);
        }
        // lr.d/sc.d encodings decode too (lr.d requires rs2 == 0).
        {
            // lr.d a0, (a1) = 0x1005B52F.
            const uint8_t lrd[4] = {0x2f, 0xb5, 0x05, 0x10};
            auto dl = be64.decode(lrd, 0x8050);
            CHECK(dl.ok);
            if (dl.ok) {
                CHECK(dl->insn.id == InsnId::Atomic);
                CHECK(dl->insn.funct3 == 3);
                CHECK(dl->insn.funct7 == 0x08);
            }
            // lr.d with nonzero rs2 remains reserved — decode rejects.
            const uint8_t lrbad[4] = {0x2f, 0xb5, 0x55, 0x10};
            auto dbad = be64.decode(lrbad, 0x8054);
            CHECK(!dbad.ok);
        }
        // Zbb word forms clzw/ctzw/cpopw: OP-IMM-32 space, count width 32.
        {
            const struct {
                uint8_t b[4];
                InsnId id;
                dc::UnOp un;
            } forms[3] = {
                {{0x1b, 0x95, 0x05, 0x60}, InsnId::ClzW, dc::UnOp::Clz},
                {{0x1b, 0x95, 0x15, 0x60}, InsnId::CtzW, dc::UnOp::Ctz},
                {{0x1b, 0x95, 0x25, 0x60}, InsnId::CPopW, dc::UnOp::CPop},
            };
            for (const auto& f : forms) {
                auto dw = be64.decode(f.b, 0x8058);
                CHECK(dw.ok);
                if (!dw.ok) continue;
                CHECK(dw->insn.id == f.id);
                const dc::LiftedInsn l = be64.lift(dw->insn);
                bool sawCount32 = false;
                for (const dc::Stmt& s : l.stmts) {
                    if (s.kind == dc::StmtKind::Assign && s.value &&
                        s.value->kind == dc::Expr::Kind::Un &&
                        s.value->unOp == f.un &&
                        dc::countOpWidth(s.value) == 32)
                        sawCount32 = true;
                }
                CHECK(sawCount32);
            }
            // The XLEN forms keep width 64 (no narrowing regression).
            const uint8_t clz64[4] = {0x13, 0x95, 0x05, 0x60};
            auto dc64 = be64.decode(clz64, 0x805c);
            CHECK(dc64.ok);
            if (dc64.ok) {
                CHECK(dc64->insn.id == InsnId::Clz);
                const dc::LiftedInsn l = be64.lift(dc64->insn);
                bool sawCount64 = false;
                for (const dc::Stmt& s : l.stmts) {
                    if (s.kind == dc::StmtKind::Assign && s.value &&
                        s.value->kind == dc::Expr::Kind::Un &&
                        s.value->unOp == dc::UnOp::Clz &&
                        dc::countOpWidth(s.value) == 64)
                        sawCount64 = true;
                }
                CHECK(sawCount64);
            }
        }
        // clmul a0, a1, a2: op=0x33 f7=0x05 f3=1 -> Zbc rejection
        const uint8_t b5[4] = {0x33, 0x95, 0xc5, 0x0a};
        CHECK(!be64.decode(b5, 0x8050).ok);
        // Reserved opcode 0x0b.
        const uint8_t b6[4] = {0x0b, 0x00, 0x00, 0x00};
        CHECK(!be64.decode(b6, 0x8054).ok);
        // Reserved compressed Zcb memory encoding: quadrant-0 funct3=4,
        // zcb=3 with bit6 set is outside c.lbu/c.lhu/c.lh/c.sb/c.sh.
        const uint8_t b7[2] = {0x40, 0x8c};
        CHECK(!be64.decode(b7, 0x8056).ok);
        // Short buffer.
        const uint8_t one[1] = {0x03};
        CHECK(!be64.decode(one, 0x8058).ok);
    }

    // Lift smoke on the 64-bit-specific nodes: ld produces a width-8 load
    // and addw produces Extract+SignExt; both fall through.
    {
        const uint8_t ld[4] = {0x03, 0xb5, 0x85, 0x00};
        auto d = be64.decode(ld, 0x9000);
        CHECK(d.ok);
        if (d.ok) {
            const dc::LiftedInsn l = be64.lift(d->insn);
            CHECK(l.stmts.size() == 1);
            CHECK(l.term.kind == dc::TermKind::Fall);
        }
        const uint8_t aw[4] = {0x3b, 0x85, 0xc5, 0x00};
        auto d2 = be64.decode(aw, 0x9004);
        CHECK(d2.ok);
        if (d2.ok) {
            const dc::LiftedInsn l = be64.lift(d2->insn);
            CHECK(l.stmts.size() == 1);
            CHECK(l.term.kind == dc::TermKind::Fall);
        }
    }

    // ---- Standalone header-only eBPF decode / format / lift slice ----------
    {
        auto encode = [](uint8_t code, uint8_t dst, uint8_t src, int16_t off,
                         int32_t imm, std::vector<uint8_t>& out) {
            out.push_back(code);
            out.push_back(static_cast<uint8_t>((dst & 0x0fu) | ((src & 0x0fu) << 4u)));
            const uint16_t uoff = static_cast<uint16_t>(off);
            out.push_back(static_cast<uint8_t>(uoff & 0xffu));
            out.push_back(static_cast<uint8_t>((uoff >> 8u) & 0xffu));
            const uint32_t uimm = static_cast<uint32_t>(imm);
            out.push_back(static_cast<uint8_t>(uimm & 0xffu));
            out.push_back(static_cast<uint8_t>((uimm >> 8u) & 0xffu));
            out.push_back(static_cast<uint8_t>((uimm >> 16u) & 0xffu));
            out.push_back(static_cast<uint8_t>((uimm >> 24u) & 0xffu));
        };

        // Program:
        //   0x00: lddw r1, 0x0000000100000002 (16 bytes)
        //   0x10: mov64 r0, r1
        //   0x18: add32 r0, 5
        //   0x20: stx dw [r10-8], r0
        //   0x28: ldx dw r2, [r10-8]
        //   0x30: jeq r2, 0, +1  (skip call -> 0x40)
        //   0x38: call 1
        //   0x40: exit
        std::vector<uint8_t> prog;
        encode(dc::ebpf::kOpLdImm64, 1, 0, 0, 2, prog);
        encode(0x00, 0, 0, 0, 1, prog);
        encode(dc::ebpf::kClassAlu64 | dc::ebpf::kAluMov | dc::ebpf::kSrcX, 0, 1, 0, 0, prog);
        encode(dc::ebpf::kClassAlu | dc::ebpf::kAluAdd | dc::ebpf::kSrcK, 0, 0, 0, 5, prog);
        encode(dc::ebpf::kClassStx | dc::ebpf::kSizeDw | dc::ebpf::kModeMem, 10, 0, -8, 0, prog);
        encode(dc::ebpf::kClassLdx | dc::ebpf::kSizeDw | dc::ebpf::kModeMem, 2, 10, -8, 0, prog);
        encode(dc::ebpf::kClassJmp | dc::ebpf::kJmpJeq | dc::ebpf::kSrcK, 2, 0, 1, 0, prog);
        encode(dc::ebpf::kClassJmp | dc::ebpf::kJmpCall, 0, 0, 0, 1, prog);
        encode(dc::ebpf::kClassJmp | dc::ebpf::kJmpExit, 0, 0, 0, 0, prog);

        auto d0 = dc::ebpf::decodeEbpf(prog.data(), prog.size());
        CHECK(d0.valid && d0.length == 16 && d0.dst == 1 &&
              d0.imm64 == 0x0000000100000002ull);
        CHECK(dc::ebpf::formatInsn(d0) == "lddw r1, 0x100000002");

        auto dCall = dc::ebpf::decodeEbpf(prog.data() + 0x38, prog.size() - 0x38);
        CHECK(dCall.valid && dc::ebpf::formatInsn(dCall) == "call 1");

        auto dExit = dc::ebpf::decodeEbpf(prog.data() + 0x40, prog.size() - 0x40);
        CHECK(dExit.valid && dc::ebpf::formatInsn(dExit) == "exit");

        dc::Function fn = dc::ebpf::liftEbpf(prog.data(), prog.size(), 0x1000, "test_bpf");
        CHECK(fn.name == "test_bpf");
        CHECK(fn.blocks.size() == 3);
        if (fn.blocks.size() == 3) {
            CHECK(fn.blocks[0].stmts.size() == 5);
            CHECK(fn.blocks[0].term.kind == dc::TermKind::CondJump);
            CHECK(fn.blocks[0].term.target == 0x1040);
            CHECK(fn.blocks[0].term.fallthrough == 0x1038);
            CHECK(fn.blocks[1].stmts.size() == 1 &&
                  fn.blocks[1].stmts[0].kind == dc::StmtKind::Call);
            CHECK(fn.blocks[2].term.kind == dc::TermKind::Return);
        }
    }

    // ---- Standalone header-only WebAssembly decode / format / lift slice ---
    {
        // LEB128 helpers: u32 (624485 = E5 8E 26), i32 (-123456 = C0 BB 78), i64 (-1 = 7F).
        const uint8_t u32Bytes[] = {0xe5, 0x8e, 0x26};
        uint32_t uv = 0;
        size_t n = 0;
        CHECK(dc::wasm::readLeb128U32(u32Bytes, sizeof(u32Bytes), uv, n) &&
              uv == 624485u && n == 3);

        const uint8_t i32Bytes[] = {0xc0, 0xbb, 0x78};
        int32_t iv = 0;
        CHECK(dc::wasm::readLeb128I32(i32Bytes, sizeof(i32Bytes), iv, n) &&
              iv == -123456 && n == 3);

        const uint8_t i64Bytes[] = {0x7f};
        int64_t lv = 0;
        CHECK(dc::wasm::readLeb128I64(i64Bytes, sizeof(i64Bytes), lv, n) &&
              lv == -1 && n == 1);

        // Function body:
        //   local.get 0         (20 00)
        //   local.get 0         (20 00)
        //   i32.const 42        (41 2a)
        //   i32.add             (6a)
        //   i32.store align=2 offset=4  (36 02 04)
        //   call 3              (10 03)
        //   return              (0f)
        //   end                 (0b)
        const uint8_t body[] = {
            0x20, 0x00,
            0x20, 0x00,
            0x41, 0x2a,
            0x6a,
            0x36, 0x02, 0x04,
            0x10, 0x03,
            0x0f,
            0x0b,
        };

        auto dGet = dc::wasm::decodeWasm(body, sizeof(body));
        CHECK(dGet.valid && dGet.op == dc::wasm::Op::LocalGet && dGet.index == 0);
        CHECK(dc::wasm::formatInsn(dGet) == "local.get 0");

        auto dConst = dc::wasm::decodeWasm(body + 4, sizeof(body) - 4);
        CHECK(dConst.valid && dConst.op == dc::wasm::Op::I32Const && dConst.imm64 == 42);
        CHECK(dc::wasm::formatInsn(dConst) == "i32.const 42");

        auto dStore = dc::wasm::decodeWasm(body + 7, sizeof(body) - 7);
        CHECK(dStore.valid && dStore.op == dc::wasm::Op::I32Store &&
              dStore.align == 2 && dStore.offset == 4);
        CHECK(dc::wasm::formatInsn(dStore) == "i32.store offset=4 align=2");

        auto dCall = dc::wasm::decodeWasm(body + 10, sizeof(body) - 10);
        CHECK(dCall.valid && dCall.op == dc::wasm::Op::Call && dCall.index == 3);
        CHECK(dc::wasm::formatInsn(dCall) == "call 3");

        dc::Function wfn = dc::wasm::liftWasm(body, sizeof(body), 0x2000, "test_wasm");
        CHECK(wfn.name == "test_wasm");
        CHECK(wfn.blocks.size() == 1);
        if (wfn.blocks.size() == 1) {
            CHECK(wfn.blocks[0].stmts.size() == 2);
            CHECK(wfn.blocks[0].stmts[0].kind == dc::StmtKind::Store);
            CHECK(wfn.blocks[0].stmts[1].kind == dc::StmtKind::Call);
            CHECK(wfn.blocks[0].term.kind == dc::TermKind::Return);
            CHECK(wfn.blocks[0].term.retVal != nullptr);
        }
    }

    // ---- Standalone header-only EVM decode / format / lift slice -----------
    {
        // 0x00: PUSH1 0x03  (60 03)
        // 0x02: PUSH1 0x04  (60 04)
        // 0x04: ADD         (01)
        // 0x05: PUSH1 0x00  (60 00)
        // 0x07: MSTORE      (52)
        // 0x08: PUSH1 0x0b  (60 0b)  -> jump to JUMPDEST at +0x0b
        // 0x0a: JUMP        (56)
        // 0x0b: JUMPDEST    (5b)
        // 0x0c: STOP        (00)
        const uint8_t evmCode[] = {
            0x60, 0x03,
            0x60, 0x04,
            0x01,
            0x60, 0x00,
            0x52,
            0x60, 0x0b,
            0x56,
            0x5b,
            0x00,
        };
        auto dp = dc::evm::decodeEvm(evmCode, sizeof(evmCode));
        CHECK(dp.valid && dp.op == dc::evm::Op::Push && dp.pushWidth == 1 &&
              dp.imm64 == 3 && dp.length == 2);
        CHECK(dc::evm::formatInsn(dp) == "PUSH1 0x3");

        auto dd = dc::evm::decodeEvm(evmCode + 11, sizeof(evmCode) - 11);
        CHECK(dd.valid && dd.op == dc::evm::Op::Jumpdest &&
              dc::evm::formatInsn(dd) == "JUMPDEST");

        const uint8_t dupSwap[] = {0x80, 0x91};
        CHECK(dc::evm::formatInsn(dc::evm::decodeEvm(dupSwap, 2)) == "DUP1");
        CHECK(dc::evm::formatInsn(dc::evm::decodeEvm(dupSwap + 1, 1)) == "SWAP2");

        dc::Function efn = dc::evm::liftEvm(evmCode, sizeof(evmCode), 0x0, "test_evm");
        CHECK(efn.name == "test_evm");
        CHECK(efn.blocks.size() == 2);
        if (efn.blocks.size() == 2) {
            CHECK(efn.blocks[0].stmts.size() == 1 &&
                  efn.blocks[0].stmts[0].kind == dc::StmtKind::Store);
            CHECK(efn.blocks[0].term.kind == dc::TermKind::Jump &&
                  efn.blocks[0].term.target == 0x0b);
            CHECK(efn.blocks[1].term.kind == dc::TermKind::Return);
        }
    }

    // ---- Standalone header-only JVM decode / format / lift slice -----------
    {
        // 0: iload_0         (1a)
        // 1: bipush 10       (10 0a)
        // 3: iadd            (60)
        // 4: istore_1        (3c)
        // 5: iload_1         (1b)
        // 6: ifeq +7         (99 00 07 -> target 13)
        // 9: invokestatic #5 (b8 00 05)
        // 12: ireturn        (ac)
        // 13: iconst_0       (03)
        // 14: ireturn        (ac)
        const uint8_t jvmCode[] = {
            0x1a,
            0x10, 0x0a,
            0x60,
            0x3c,
            0x1b,
            0x99, 0x00, 0x07,
            0xb8, 0x00, 0x05,
            0xac,
            0x03,
            0xac,
        };
        auto dbip = dc::jvm::decodeJvm(jvmCode + 1, sizeof(jvmCode) - 1);
        CHECK(dbip.valid && dbip.op == dc::jvm::Op::Bipush && dbip.imm == 10 &&
              dc::jvm::formatInsn(dbip) == "bipush 10");

        auto dinv = dc::jvm::decodeJvm(jvmCode + 9, sizeof(jvmCode) - 9);
        CHECK(dinv.valid && dinv.op == dc::jvm::Op::InvokeStatic &&
              dinv.index == 5 && dc::jvm::formatInsn(dinv) == "invokestatic #5");

        dc::Function jfn = dc::jvm::liftJvm(jvmCode, sizeof(jvmCode), 0x100, "test_jvm");
        CHECK(jfn.name == "test_jvm");
        CHECK(jfn.blocks.size() == 3);
        if (jfn.blocks.size() == 3) {
            CHECK(jfn.blocks[0].stmts.size() == 1 &&
                  jfn.blocks[0].stmts[0].kind == dc::StmtKind::Assign);
            CHECK(jfn.blocks[0].term.kind == dc::TermKind::CondJump &&
                  jfn.blocks[0].term.target == 0x10d);
            CHECK(jfn.blocks[1].stmts.size() == 1 &&
                  jfn.blocks[1].stmts[0].kind == dc::StmtKind::Call);
            CHECK(jfn.blocks[1].term.kind == dc::TermKind::Return);
            CHECK(jfn.blocks[2].term.kind == dc::TermKind::Return);
        }
    }

    // ---- Standalone header-only .NET CIL decode / format / lift slice ------
    {
        // 0: ldarg.0            (02)
        // 1: ldc.i4.s 10        (1f 0a)
        // 3: add                (58)
        // 4: stloc.0            (0a)
        // 5: ldloc.0            (06)
        // 6: brfalse.s +6       (2c 06 -> target 14)
        // 8: call 0x06000001    (28 01 00 00 06)
        // 13: ret               (2a)
        // 14: ldc.i4.0          (16)
        // 15: ret               (2a)
        const uint8_t cilCode[] = {
            0x02,
            0x1f, 0x0a,
            0x58,
            0x0a,
            0x06,
            0x2c, 0x06,
            0x28, 0x01, 0x00, 0x00, 0x06,
            0x2a,
            0x16,
            0x2a,
        };
        auto dCeq = dc::cil::decodeCil(std::vector<uint8_t>{0xfe, 0x01}.data(), 2);
        CHECK(dCeq.valid && dCeq.op == dc::cil::Op::Ceq &&
              dc::cil::formatInsn(dCeq) == "ceq");

        auto dCall = dc::cil::decodeCil(cilCode + 8, sizeof(cilCode) - 8);
        CHECK(dCall.valid && dCall.op == dc::cil::Op::Call &&
              dCall.index == 0x06000001u && dCall.length == 5);

        dc::Function cfn = dc::cil::liftCil(cilCode, sizeof(cilCode), 0x400, "test_cil");
        CHECK(cfn.name == "test_cil");
        CHECK(cfn.blocks.size() == 3);
        if (cfn.blocks.size() == 3) {
            CHECK(cfn.blocks[0].stmts.size() == 1 &&
                  cfn.blocks[0].stmts[0].kind == dc::StmtKind::Assign);
            CHECK(cfn.blocks[0].term.kind == dc::TermKind::CondJump &&
                  cfn.blocks[0].term.target == 0x40e);
            CHECK(cfn.blocks[1].stmts.size() == 1 &&
                  cfn.blocks[1].stmts[0].kind == dc::StmtKind::Call);
            CHECK(cfn.blocks[1].term.kind == dc::TermKind::Return);
            CHECK(cfn.blocks[2].term.kind == dc::TermKind::Return);
        }
    }

    // ---- Standalone header-only Python .pyc (3.11-3.13) slice --------------
    {
        // 0:  RESUME 0             (97 00)
        // 2:  LOAD_FAST 0          (7c 00)
        // 4:  LOAD_CONST 1         (64 01)
        // 6:  BINARY_OP 0 (+)      (7a 00)
        // 8:  STORE_FAST 1         (7d 01)
        // 10: LOAD_FAST 1          (7c 01)
        // 12: POP_JUMP_IF_FALSE 3  (72 03 -> fall=14, target=20)
        // 14: LOAD_GLOBAL 0        (74 00)
        // 16: CALL 0               (ab 00)
        // 18: RETURN_VALUE         (53 00)
        // 20: RETURN_CONST 0       (79 00)
        const uint8_t pycCode[] = {
            151, 0,
            124, 0,
            100, 1,
            122, 0,
            125, 1,
            124, 1,
            114, 3,
            116, 0,
            171, 0,
            83,  0,
            121, 0,
        };
        auto dBin = dc::pyc::decodePyc(pycCode + 6, 2);
        CHECK(dBin.valid && dBin.op == dc::pyc::Op::BinaryOp &&
              dc::pyc::formatInsn(dBin) == "BINARY_OP 0 (+)");

        dc::Function pfn = dc::pyc::liftPyc(pycCode, sizeof(pycCode), 0x800, "test_pyc");
        CHECK(pfn.name == "test_pyc");
        CHECK(pfn.blocks.size() == 3);
        if (pfn.blocks.size() == 3) {
            CHECK(pfn.blocks[0].stmts.size() == 1 &&
                  pfn.blocks[0].stmts[0].kind == dc::StmtKind::Assign);
            CHECK(pfn.blocks[0].term.kind == dc::TermKind::CondJump &&
                  pfn.blocks[0].term.target == 0x814);
            CHECK(pfn.blocks[1].stmts.size() == 1 &&
                  pfn.blocks[1].stmts[0].kind == dc::StmtKind::Call);
            CHECK(pfn.blocks[1].term.kind == dc::TermKind::Return);
            CHECK(pfn.blocks[2].term.kind == dc::TermKind::Return);
        }
    }

    if (failures == 0) {
        std::puts("dc_arch_tests: all checks passed");
        return 0;
    }
    std::fprintf(stderr, "dc_arch_tests: %d check(s) failed\n", failures);
    return 1;
}
