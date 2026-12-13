// RV64 end-to-end CFG-build tests (IArchBackend dispatch in cfg.cpp):
// a hand-built BinaryImage with arch=RV64 viewed through ImageProgramView
// must buildFunction()/discoverFunctions() through the RV64 backend —
// addw/ld/addiw/jal/jalr + a compressed insn — while an arch with no
// backend fails cleanly. No fixture required; registered as
// dc_rv64_cfg_tests.
#include "dc/cfg.hpp"
#include "dc/emit.hpp"
#include "dc/image.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

using namespace dc;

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

// One R+X segment + matching .text section at `base` carrying `code`.
BinaryImage makeImage(ArchId arch, Addr base,
                      const std::vector<uint8_t>& code) {
    BinaryImage img;
    img.setArch(arch);
    img.setImageBase(base);
    img.entryPoints.push_back(base);
    ImageSegment seg;
    seg.vaddr = base;
    seg.memsz = code.size();
    seg.filesz = code.size();
    seg.perms = Perm::Read | Perm::Exec;
    seg.space = AddrSpace::Ram;
    img.addSegment(seg, std::span<const uint8_t>(code.data(), code.size()));
    ImageSection sec;
    sec.name = ".text";
    sec.addr = base;
    sec.size = code.size();
    sec.perms = Perm::Read | Perm::Exec;
    sec.fileBacked = true;
    img.sections.push_back(sec);
    return img;
}

ElfSymbol fnSym(const char* name, Addr addr, Addr size) {
    ElfSymbol s;
    s.name = name;
    s.value = addr;
    s.size = size;
    s.info = 0x12;  // STB_GLOBAL | STT_FUNC
    return s;
}

bool disasmHas(const BasicBlock& b, const char* needle) {
    for (const auto& line : b.disasm) {
        if (line.find(needle) != std::string::npos) return true;
    }
    return false;
}

// addw a0, a1, a2 / ld a0, 8(a1) / addiw a0, a1, -1 / jalr x0, 0(ra)
// (ret). Encodings cross-checked against the RV64 backend decode tests.
const std::vector<uint8_t> kAlu = {
    0x3b, 0x85, 0xc5, 0x00,  // addw a0, a1, a2
    0x03, 0xb5, 0x85, 0x00,  // ld a0, 8(a1)
    0x1b, 0x85, 0xf5, 0xff,  // addiw a0, a1, -1
    0x67, 0x80, 0x00, 0x00,  // jalr x0, 0(ra) == ret
};

// jal x0, +8 (skip the addw) / addw (dead) / c.addiw a0, 1 / ret.
const std::vector<uint8_t> kJump = {
    0x6f, 0x00, 0x80, 0x00,  // jal x0, 0x2008
    0x3b, 0x85, 0xc5, 0x00,  // addw a0, a1, a2  (unreachable)
    0x05, 0x25,              // c.addiw a0, 1     (2-byte)
    0x67, 0x80, 0x00, 0x00,  // jalr x0, 0(ra) == ret
};

void testRv64BuildFunction() {
    BinaryImage img = makeImage(ArchId::RV64, 0x1000, kAlu);
    ImageProgramView view(img);
    CHECK(view.arch() == ArchId::RV64);

    auto fnR = buildFunction(view, fnSym("alu64", 0x1000, kAlu.size()));
    if (!fnR) {
        std::fprintf(stderr, "  buildFunction failed: %s\n",
                     fnR.error.c_str());
    }
    CHECK(fnR.ok);
    if (!fnR) return;
    const Function& fn = fnR.value;
    CHECK(fn.decodeHaltPc == 0);
    CHECK(fn.blocks.size() == 1);
    if (fn.blocks.empty()) return;
    const BasicBlock& b = fn.blocks.front();
    CHECK(b.disasm.size() == 4);
    CHECK(disasmHas(b, "addw a0, a1, a2"));
    CHECK(disasmHas(b, "ld a0, 8(a1)"));
    CHECK(disasmHas(b, "addiw a0, a1, -1"));
    CHECK(disasmHas(b, "jalr zero, 0(ra)"));
    CHECK(b.term.kind == TermKind::Return);
    CHECK(b.end == 0x1000 + kAlu.size());
    // RV64 lift must produce statements (width-8 load, W-op sign-extend).
    CHECK(!b.stmts.empty());
}

void testRv64BranchAndCompressed() {
    BinaryImage img = makeImage(ArchId::RV64, 0x2000, kJump);
    ImageProgramView view(img);

    auto fnR = buildFunction(view, fnSym("jump64", 0x2000, kJump.size()));
    CHECK(fnR.ok);
    if (!fnR) {
        std::fprintf(stderr, "  buildFunction failed: %s\n",
                     fnR.error.c_str());
        return;
    }
    const Function& fn = fnR.value;
    CHECK(fn.decodeHaltPc == 0);
    // jal splits the flow: entry block jumps over the dead addw to the
    // compressed-insn tail. The unreachable addw forms no block.
    CHECK(fn.blocks.size() == 2);
    if (fn.blocks.size() != 2) return;
    CHECK(fn.blocks[0].term.kind == TermKind::Jump);
    CHECK(fn.blocks[0].term.target == 0x2008);
    CHECK(disasmHas(fn.blocks[0], "jal"));
    CHECK(fn.blocks[1].disasm.size() == 2);
    CHECK(disasmHas(fn.blocks[1], "addiw a0, a0, 1"));
    CHECK(disasmHas(fn.blocks[1], "jalr zero, 0(ra)"));
    CHECK(fn.blocks[1].term.kind == TermKind::Return);
}

void testRv64Discovery() {
    BinaryImage img = makeImage(ArchId::RV64, 0x3000, kJump);
    ImageProgramView view(img);

    auto disc = discoverFunctions(view);
    CHECK(disc.ok);
    if (!disc) {
        std::fprintf(stderr, "  discoverFunctions failed: %s\n",
                     disc.error.c_str());
        return;
    }
    CHECK(!disc.value.empty());
    if (disc.value.empty()) return;
    CHECK(disc.value.front().value == 0x3000);
    CHECK(disc.value.front().name == "sub_3000");
}

// add a0, a1, a2 (64-bit add, opcode OP) / ret.
const std::vector<uint8_t> kAdd64 = {
    0x33, 0x85, 0xc5, 0x00,  // add a0, a1, a2
    0x67, 0x80, 0x00, 0x00,  // jalr x0, 0(ra) == ret
};

// ld a0, 8(a1) / ret — a1 is used purely as a load base.
const std::vector<uint8_t> kLoad64 = {
    0x03, 0xb5, 0x85, 0x00,  // ld a0, 8(a1)
    0x67, 0x80, 0x00, 0x00,  // jalr x0, 0(ra) == ret
};

// divu a0, a1, a2 (M extension, unsigned) / ret.
const std::vector<uint8_t> kDivu64 = {
    0x33, 0xd5, 0xc5, 0x02,  // divu a0, a1, a2
    0x67, 0x80, 0x00, 0x00,  // jalr x0, 0(ra) == ret
};

// emitFunction must derive the RV64 ArchInfo from the view itself
// (ProgramView::arch() -> archById), so a default-arch call emits
// 64-bit word types and 64-bit address masking end-to-end.
void testRv64EmitTypes() {
    // add64: word-width ALU -> int64_t params and return.
    {
        BinaryImage img = makeImage(ArchId::RV64, 0x5000, kAdd64);
        ImageProgramView view(img);
        auto fnR = buildFunction(view, fnSym("add64", 0x5000, kAdd64.size()));
        CHECK(fnR.ok);
        if (!fnR) return;
        Function fn = std::move(fnR.value);
        const std::string out = emitFunction(fn, view).text;
        CHECK(out.find("int64_t add64(") != std::string::npos);
        CHECK(out.find("int64_t a1") != std::string::npos);
        CHECK(out.find("int64_t a2") != std::string::npos);
        CHECK(out.find("int32_t") == std::string::npos);
    }
    // load64: a1 is only ever a load base -> int64_t * parameter.
    {
        BinaryImage img = makeImage(ArchId::RV64, 0x6000, kLoad64);
        ImageProgramView view(img);
        auto fnR = buildFunction(view, fnSym("load64", 0x6000, kLoad64.size()));
        CHECK(fnR.ok);
        if (!fnR) return;
        Function fn = std::move(fnR.value);
        const std::string out = emitFunction(fn, view).text;
        CHECK(out.find("int64_t *") != std::string::npos);
        CHECK(out.find("int64_t * a1") != std::string::npos ||
              out.find("int64_t *a1") != std::string::npos ||
              out.find("int64_t* a1") != std::string::npos);
    }
    // divu64: unsigned word op -> uint64_t types.
    {
        BinaryImage img = makeImage(ArchId::RV64, 0x7000, kDivu64);
        ImageProgramView view(img);
        auto fnR = buildFunction(view, fnSym("divu64", 0x7000, kDivu64.size()));
        CHECK(fnR.ok);
        if (!fnR) return;
        Function fn = std::move(fnR.value);
        const std::string out = emitFunction(fn, view).text;
        CHECK(out.find("uint64_t") != std::string::npos);
    }
}

// Mid-extent decode failure (the x86 `into`/Zydis-reject scenario,
// arch-agnostic): decoding stops at the first undecodable insn, the
// fall-off tail block is synthesized as Return, and that Return must
// carry Terminator::decodeHalt so IR consumers can tell it apart from
// a real ret — the machine faults fetching the bad bytes instead of
// returning.
const std::vector<uint8_t> kDecodeHalt = {
    0x33, 0x85, 0xc5, 0x00,  // add a0, a1, a2      @0x8000
    0xff, 0xff, 0xff, 0xff,  // undecodable         @0x8004 (opcode 0x7f)
    0x67, 0x80, 0x00, 0x00,  // jalr x0, 0(ra)=ret  @0x8008 (never decoded)
};

// Same halt, but a REAL ret is the last decoded insn: decodeHaltPc
// still lands on the bad bytes yet the Return terminator is genuine —
// decodeHalt must stay false (block.end == decodeHaltPc alone would
// false-positive here).
const std::vector<uint8_t> kDecodeHaltAfterRet = {
    0x33, 0x85, 0xc5, 0x00,  // add a0, a1, a2      @0x8010
    0x67, 0x80, 0x00, 0x00,  // jalr x0, 0(ra)=ret  @0x8014
    0xff, 0xff, 0xff, 0xff,  // undecodable         @0x8018
};

// Single decodable insn, extent ends right after it: the classic
// Fall -> Return rewrite on a FULLY decoded function — decodeHaltPc
// is 0 and the flag must be false.
const std::vector<uint8_t> kFallOff = {
    0x33, 0x85, 0xc5, 0x00,  // add a0, a1, a2      @0x8020
};

// ebreak is a real trap exit rather than a decode halt: trailing bytes in
// the symbol extent decode as leaders but are unreachable and pruned.
const std::vector<uint8_t> kEbreakTrap = {
    0x33, 0x85, 0xc5, 0x00,  // add a0, a1, a2      @0x8030
    0x73, 0x00, 0x10, 0x00,  // ebreak              @0x8034
    0x33, 0x85, 0x75, 0x00,  // add a0, a1, a3      @0x8038 dead
    0x67, 0x80, 0x00, 0x00,  // ret                 @0x803c dead
};

void testDecodeHaltFlag() {
    {   // Undecodable insn mid-extent.
        BinaryImage img = makeImage(ArchId::RV64, 0x8000, kDecodeHalt);
        ImageProgramView view(img);
        auto fnR = buildFunction(view, fnSym("halt", 0x8000, kDecodeHalt.size()));
        CHECK(fnR.ok);
        if (!fnR) {
            std::fprintf(stderr, "  buildFunction failed: %s\n",
                         fnR.error.c_str());
            return;
        }
        const Function& fn = fnR.value;
        CHECK(fn.decodeHaltPc == 0x8004);
        CHECK(!fn.blocks.empty());
        if (fn.blocks.empty()) return;
        // Decoding covered [0x8000, 0x8004) only; the tail block ends
        // at the halt pc and its synthesized Return is flagged.
        Addr maxEnd = 0;
        const BasicBlock* tail = nullptr;
        for (const auto& b : fn.blocks) {
            if (b.end > maxEnd) { maxEnd = b.end; tail = &b; }
        }
        CHECK(maxEnd == 0x8004);
        CHECK(tail != nullptr);
        if (tail) {
            CHECK(tail->end == 0x8004);
            CHECK(tail->term.kind == TermKind::Return);
            CHECK(tail->term.decodeHalt);
        }
        // No earlier block may carry the flag.
        for (const auto& b : fn.blocks) {
            if (&b != tail) CHECK(!b.term.decodeHalt);
        }
    }
    {   // Real ret last decoded; halt lies past it.
        BinaryImage img = makeImage(ArchId::RV64, 0x8010,
                                    kDecodeHaltAfterRet);
        ImageProgramView view(img);
        auto fnR = buildFunction(
            view, fnSym("haltret", 0x8010, kDecodeHaltAfterRet.size()));
        CHECK(fnR.ok);
        if (!fnR) return;
        const Function& fn = fnR.value;
        CHECK(fn.decodeHaltPc == 0x8018);
        CHECK(!fn.blocks.empty());
        // The single block holds add+ret; its Return is the REAL ret
        // terminator — decodeHalt must be false even though
        // block.end == decodeHaltPc would hold for the tail... it does
        // not here (ret ends at 0x8018 == haltPc, but term is genuine).
        for (const auto& b : fn.blocks) {
            CHECK(!b.term.decodeHalt);
            if (b.term.kind == TermKind::Return)
                CHECK(b.term.insnAddr == 0x8014 || b.term.insnAddr == 0);
        }
    }
    {   // Fully decoded extent fall-off: plain synthesized Return.
        BinaryImage img = makeImage(ArchId::RV64, 0x8020, kFallOff);
        ImageProgramView view(img);
        auto fnR = buildFunction(view, fnSym("falloff", 0x8020, kFallOff.size()));
        CHECK(fnR.ok);
        if (!fnR) return;
        const Function& fn = fnR.value;
        CHECK(fn.decodeHaltPc == 0);
        CHECK(fn.blocks.size() == 1);
        if (fn.blocks.size() != 1) return;
        CHECK(fn.blocks[0].term.kind == TermKind::Return);
        CHECK(!fn.blocks[0].term.decodeHalt);
    }
    {   // ebreak terminates the CFG as a trap; dead trailing bytes vanish.
        BinaryImage img = makeImage(ArchId::RV64, 0x8030, kEbreakTrap);
        ImageProgramView view(img);
        auto fnR = buildFunction(
            view, fnSym("ebreaktrap", 0x8030, kEbreakTrap.size()));
        CHECK(fnR.ok);
        if (!fnR) return;
        const Function& fn = fnR.value;
        CHECK(fn.decodeHaltPc == 0);
        CHECK(fn.blocks.size() == 1);
        if (fn.blocks.size() != 1) return;
        const BasicBlock& b = fn.blocks[0];
        CHECK(b.end == 0x8038);
        CHECK(b.term.kind == TermKind::Return);
        CHECK(b.term.trap);
        CHECK(!b.term.decodeHalt);
        bool sawEbreakMarker = false;
        for (const auto& s : b.stmts)
            if (s.kind == StmtKind::Syscall &&
                s.syscallNum == kScRvEbreak)
                sawEbreakMarker = true;
        CHECK(sawEbreakMarker);
    }
}

void testUnsupportedArch() {
    // X86 has no backend: both entry points must fail cleanly, not decode
    // garbage through the wrong ISA.
    BinaryImage img = makeImage(ArchId::X86, 0x4000, kAlu);
    ImageProgramView view(img);
    CHECK(view.arch() == ArchId::X86);

    auto fnR = buildFunction(view, fnSym("x86fn", 0x4000, kAlu.size()));
    CHECK(!fnR.ok);
    if (!fnR.ok) {
        CHECK(fnR.error.find("unsupported") != std::string::npos);
        CHECK(fnR.error.find("arch") != std::string::npos);
    }

    auto disc = discoverFunctions(view);
    CHECK(!disc.ok);
    if (!disc.ok) {
        CHECK(disc.error.find("unsupported") != std::string::npos);
    }
}

}  // namespace

int main() {
    testRv64BuildFunction();
    testRv64BranchAndCompressed();
    testRv64Discovery();
    testRv64EmitTypes();
    testDecodeHaltFlag();
    testUnsupportedArch();

    if (failures == 0) {
        std::puts("dc_rv64_cfg_tests: all checks passed");
        return 0;
    }
    std::fprintf(stderr, "dc_rv64_cfg_tests: %d check(s) failed\n", failures);
    return 1;
}
